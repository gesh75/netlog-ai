"""Semantic network configuration diffing & change-to-incident forensics.

Parses before/after device configurations into vendor-aware semantic blocks
(interfaces, BGP, OSPF, route-maps, prefix-lists, VRFs, ACLs/security policies,
VPN/IPsec, HA/MLAG/vPC) across Cisco IOS/NX-OS, Arista EOS, FortiOS, Junos
(both hierarchical ``{ ... }`` and flat ``set ...``), and PAN-OS (``set ...``).

Scores every changed block against active incident entities (IPs, interfaces,
ASNs, VRFs, tunnels) and timestamps to surface the **Probable Triggering Change**
with exact added/removed lines and vendor-aware rollback snippets.
"""
from __future__ import annotations

import difflib
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from ai_log_analyzer.adapters.file import parse_lines
from ai_log_analyzer.parsers.entities import extract_asn, extract_interface, extract_vrf, valid_ip
from ai_log_analyzer.sanitize import sanitize

MAX_CONFIG_BYTES = 4 * 1024 * 1024  # 4 MiB bound per config

_IPV4_RE = re.compile(r"\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?\b")
_TUNNEL_RE = re.compile(r"\b(?:tunnel[-_ ]?[\w.-]+|vpntunnel\s+\"[\w.-]+\"|phase[12]-interface\s+\"[\w.-]+\")", re.IGNORECASE)
_JUNOS_SET_RE = re.compile(r"^set\s+(?P<path>.+)$")
_PANOS_SET_RE = re.compile(r"^set\s+(?:network|rulebase|deviceconfig|vsys|zone|address|service)\s+", re.IGNORECASE)

# Intrinsic risk weight by semantic block kind.
_KIND_RISK = {
    "bgp": 35,
    "ospf": 32,
    "route_map": 34,
    "prefix_list": 30,
    "vrf": 30,
    "acl_policy": 32,
    "vpn": 32,
    "ha": 38,
    "interface": 28,
    "other": 12,
}


@dataclass(frozen=True)
class ConfigBlock:
    kind: str
    name: str
    vendor: str
    start_line: int
    end_line: int
    lines: tuple[str, ...]
    entities: dict[str, tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class ConfigBlockDiff:
    change_type: str  # added | removed | modified
    kind: str
    block_name: str
    vendor: str
    added_lines: list[dict[str, Any]]
    removed_lines: list[dict[str, Any]]
    entities: dict[str, list[str]]
    risk_score: int
    confidence: str  # high | medium | low
    matched_entities: list[str]
    correlation_reasons: list[str]
    rollback_snippet: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _scrub(line: str) -> str:
    return sanitize(line, mask_pii=False)[0]


def detect_config_vendor(text: str, hint: str = "") -> str:
    if hint and hint.strip():
        return hint.strip().lower()
    head = text[:40_000]
    lines = [ln.strip() for ln in head.splitlines() if ln.strip()][:80]
    if any(ln.startswith("config system ") or ln.startswith("config router ") or ln.startswith("config firewall ") for ln in lines):
        return "fortinet_fortios"
    if any(_PANOS_SET_RE.match(ln) for ln in lines):
        return "paloalto_panos"
    if any(ln.startswith(("set interfaces ", "set protocols ", "set routing-instances ", "set security ", "set policy-options ")) for ln in lines):
        return "juniper_junos"
    if any(ln.startswith(("interfaces {", "protocols {", "routing-instances {", "security {", "policy-options {")) for ln in lines):
        return "juniper_junos"
    low = head.lower()
    if "mlag configuration" in low or "transceiver qsfp" in low or "interface ethernet" in low and "vxlan1" in low:
        return "arista_eos"
    if "feature bgp" in low or "feature vpc" in low or "vrf context " in low:
        return "cisco_nxos"
    return "cisco_ios"


def _classify_header(header: str) -> str:
    low = header.strip().lower()
    if low.startswith(("interface ", "interfaces ", "config system interface", "set interfaces ", "set network interface")):
        return "interface"
    if "router bgp" in low or "protocols bgp" in low or "config router bgp" in low or "protocol bgp" in low:
        return "bgp"
    if "router ospf" in low or "protocols ospf" in low or "config router ospf" in low or "protocol ospf" in low:
        return "ospf"
    if low.startswith(("route-map ", "policy-options", "set policy-options", "config router route-map")):
        return "route_map"
    if "prefix-list" in low:
        return "prefix_list"
    if low.startswith(("vrf ", "ip vrf ", "routing-instances", "set routing-instances", "set network virtual-router")):
        return "vrf"
    if any(k in low for k in ("access-list", "firewall policy", "security policies", "rulebase security", "policy-map")):
        return "acl_policy"
    if any(k in low for k in ("crypto ", "vpn ipsec", "security ike", "security ipsec", "network ike", "tunnel")):
        return "vpn"
    if any(k in low for k in ("config system ha", "high-availability", "chassis cluster", "mlag", "vpc domain", "redundancy", "failover")):
        return "ha"
    return "other"


def _extract_block_entities(lines: tuple[str, ...]) -> dict[str, tuple[str, ...]]:
    ips: set[str] = set()
    intfs: set[str] = set()
    asns: set[str] = set()
    vrfs: set[str] = set()
    tunnels: set[str] = set()

    for ln in lines:
        for m in _IPV4_RE.finditer(ln):
            ip = valid_ip(m.group("ip"))
            if ip:
                ips.add(ip)
        intf = extract_interface(ln)
        if intf:
            intfs.add(intf)
        asn = extract_asn(ln)
        if not asn:
            m_as = re.search(r"\b(?:router\s+bgp|local-as|peer-as|remote-as|autonomous-system)\s+(\d{1,10})\b", ln, re.IGNORECASE)
            if m_as:
                asn = m_as.group(1)
        if asn:
            asns.add(asn)
        vrf = extract_vrf(ln)
        if not vrf:
            m_vrf = re.search(r"\b(?:vrf\s+(?:definition|context|instance|forwarding)|routing-instances|virtual-router)\s+([A-Za-z0-9_.-]{1,64})", ln, re.IGNORECASE)
            if m_vrf:
                vrf = m_vrf.group(1)
        if vrf:
            vrfs.add(vrf)
        tm = _TUNNEL_RE.search(ln)
        if tm:
            tunnels.add(tm.group(0).strip('"'))

    return {
        "ips": tuple(sorted(ips)),
        "interfaces": tuple(sorted(intfs)),
        "asns": tuple(sorted(asns)),
        "vrfs": tuple(sorted(vrfs)),
        "tunnels": tuple(sorted(tunnels)),
    }


def _flat_directive_key(line: str) -> str:
    """Group key for single-line Cisco/EOS global directives (prefix-lists, ACLs, NTP, etc.)."""
    parts = line.split()
    if not parts:
        return line
    p0 = parts[0].lower()
    if p0 == "ip" and len(parts) >= 3 and parts[1].lower() in ("prefix-list", "access-list", "community-list", "as-path"):
        return " ".join(parts[:3])
    if p0 == "ipv6" and len(parts) >= 3 and parts[1].lower() in ("prefix-list", "access-list"):
        return " ".join(parts[:3])
    if p0 == "access-list" and len(parts) >= 2:
        return " ".join(parts[:2])
    if p0 in ("ntp", "logging", "snmp-server", "tacacs-server", "radius-server", "ip", "ipv6"):
        return " ".join(parts[:2]) if len(parts) >= 2 else parts[0]
    return line


def _parse_indented_blocks(text: str, vendor: str) -> list[ConfigBlock]:
    """Parse Cisco IOS / NX-OS / Arista EOS indentation-delimited stanzas."""
    raw_lines = text.splitlines()
    blocks: list[ConfigBlock] = []
    flat_groups: dict[str, tuple[int, int, list[str]]] = {}
    cur_header = ""
    cur_start = 1
    cur_lines: list[str] = []

    def _flush(end_line: int) -> None:
        nonlocal cur_header, cur_lines
        if cur_header and cur_lines:
            if len(cur_lines) == 1:
                key = _flat_directive_key(cur_header)
                if key in flat_groups:
                    s0, _, lines0 = flat_groups[key]
                    lines0.append(cur_lines[0])
                    flat_groups[key] = (s0, end_line, lines0)
                else:
                    flat_groups[key] = (cur_start, end_line, [cur_lines[0]])
            else:
                tup = tuple(cur_lines)
                blocks.append(ConfigBlock(
                    kind=_classify_header(cur_header),
                    name=cur_header,
                    vendor=vendor,
                    start_line=cur_start,
                    end_line=end_line,
                    lines=tup,
                    entities=_extract_block_entities(tup),
                ))
        cur_header = ""
        cur_lines = []

    for idx, raw in enumerate(raw_lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped == "!" or stripped.startswith("#"):
            if stripped == "!":
                _flush(idx - 1)
            continue
        if not raw[0].isspace():
            _flush(idx - 1)
            cur_header = stripped
            cur_start = idx
            cur_lines = [stripped]
        elif cur_header:
            cur_lines.append(raw.rstrip())
    _flush(len(raw_lines))

    for key, (start_ln, end_ln, lines) in flat_groups.items():
        tup = tuple(lines)
        blocks.append(ConfigBlock(
            kind=_classify_header(key),
            name=key,
            vendor=vendor,
            start_line=start_ln,
            end_line=end_ln,
            lines=tup,
            entities=_extract_block_entities(tup),
        ))
    blocks.sort(key=lambda b: b.start_line)
    return blocks


def _parse_fortios_blocks(text: str) -> list[ConfigBlock]:
    """Parse FortiOS `config ...` / `edit ...` / `next` / `end` hierarchy."""
    raw_lines = text.splitlines()
    blocks: list[ConfigBlock] = []
    cur_section = ""
    section_stack: list[str] = []
    cur_edit = ""
    cur_start = 1
    cur_lines: list[str] = []

    def _flush(end_line: int) -> None:
        nonlocal cur_edit, cur_lines
        if cur_lines and (cur_edit or cur_section):
            name = f"{cur_section} :: {cur_edit}" if cur_edit else cur_section
            tup = tuple(cur_lines)
            blocks.append(ConfigBlock(
                kind=_classify_header(cur_section or name),
                name=name,
                vendor="fortinet_fortios",
                start_line=cur_start,
                end_line=end_line,
                lines=tup,
                entities=_extract_block_entities(tup),
            ))
        cur_edit = ""
        cur_lines = []

    for idx, raw in enumerate(raw_lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("config "):
            _flush(idx - 1)
            section_stack.append(s)
            cur_section = " / ".join(section_stack)
            cur_start = idx
            cur_lines = [s]
        elif s.startswith("edit "):
            if cur_edit:
                _flush(idx - 1)
            cur_edit = s
            cur_start = idx
            cur_lines = [section_stack[-1], s] if section_stack else [s]
        elif s == "next":
            cur_lines.append(s)
            _flush(idx)
        elif s == "end":
            cur_lines.append(s)
            _flush(idx)
            if section_stack:
                section_stack.pop()  # keep the parent so `config neighbor` stays under `config router bgp`
            cur_section = " / ".join(section_stack)
            cur_start = idx + 1
        elif cur_section or cur_edit:
            cur_lines.append(raw.rstrip())
    _flush(len(raw_lines))
    return blocks


def _parse_set_blocks(text: str, vendor: str) -> list[ConfigBlock]:
    """Group flat Junos or PAN-OS `set ...` commands by logical stanza prefix."""
    grouped: dict[str, list[tuple[int, str]]] = {}
    for idx, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 3 and parts[0].lower() == "set":
            key_len = 4 if len(parts) >= 4 and parts[1].lower() in ("rulebase", "network", "protocols", "routing-instances", "security", "policy-options") else 3
            key = " ".join(parts[:min(key_len, len(parts))])
        else:
            key = " ".join(parts[:2]) or "global"
        grouped.setdefault(key, []).append((idx, s))

    blocks: list[ConfigBlock] = []
    for key, entries in grouped.items():
        tup = tuple(ln for _, ln in entries)
        blocks.append(ConfigBlock(
            kind=_classify_header(key),
            name=key,
            vendor=vendor,
            start_line=entries[0][0],
            end_line=entries[-1][0],
            lines=tup,
            entities=_extract_block_entities(tup),
        ))
    return blocks


def _parse_junos_brace_blocks(text: str) -> list[ConfigBlock]:
    """Parse Junos hierarchical `{ ... }` top-level / second-level blocks."""
    raw_lines = text.splitlines()
    blocks: list[ConfigBlock] = []
    depth = 0
    cur_header = ""
    cur_start = 1
    cur_lines: list[str] = []

    for idx, raw in enumerate(raw_lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        opens = s.count("{")
        closes = s.count("}")
        if depth == 0 and opens > 0:
            cur_header = s.rstrip("{").strip()
            cur_start = idx
            cur_lines = [raw.rstrip()]
        elif cur_header:
            cur_lines.append(raw.rstrip())
        depth = max(0, depth + opens - closes)
        if depth == 0 and cur_header:
            tup = tuple(cur_lines)
            blocks.append(ConfigBlock(
                kind=_classify_header(cur_header),
                name=cur_header,
                vendor="juniper_junos",
                start_line=cur_start,
                end_line=idx,
                lines=tup,
                entities=_extract_block_entities(tup),
            ))
            cur_header = ""
            cur_lines = []
    return blocks


def parse_config_blocks(text: str, *, vendor_hint: str = "") -> tuple[str, list[ConfigBlock]]:
    vendor = detect_config_vendor(text, hint=vendor_hint)
    if vendor == "fortinet_fortios":
        return vendor, _parse_fortios_blocks(text)
    if vendor == "paloalto_panos":
        return vendor, _parse_set_blocks(text, vendor)
    if vendor == "juniper_junos":
        non_empty = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if any(ln.startswith("set ") for ln in non_empty[:20]):
            return vendor, _parse_set_blocks(text, vendor)
        return vendor, _parse_junos_brace_blocks(text)
    return vendor, _parse_indented_blocks(text, vendor)


def _generate_rollback(vendor: str, block_name: str, change_type: str, added: list[str], removed: list[str]) -> list[str]:
    if vendor in ("juniper_junos", "paloalto_panos"):
        out: list[str] = []
        for ln in added[:12]:
            s = ln.strip()
            if s.startswith("set "):
                out.append("delete " + s[4:])
        for ln in removed[:12]:
            s = ln.strip()
            if s.startswith("set "):
                out.append(s)
        if not out:
            out.append("rollback 1" if vendor == "juniper_junos" else "# Revert via Panorama/PAN-OS candidate config revert")
        return out

    if vendor == "fortinet_fortios":
        out = [f"# Revert block: {block_name}"]
        for ln in added[:10]:
            s = ln.strip()
            if s.startswith("set "):
                key = s.split()[1] if len(s.split()) > 1 else ""
                if key:
                    out.append(f"  unset {key}")
        for ln in removed[:10]:
            s = ln.strip()
            if s.startswith("set "):
                out.append(f"  {s}")
        return out

    # Cisco IOS / NX-OS / Arista EOS stanza rollback.
    out = []
    if change_type == "added":
        out.append(f"no {block_name}")
        return out
    out.append(block_name)
    for ln in added[:12]:
        s = ln.strip()
        if s == block_name or not s:
            continue
        if s.startswith("no "):
            out.append(f" {s[3:]}")
        else:
            out.append(f" no {s}")
    for ln in removed[:12]:
        s = ln.strip()
        if s == block_name or not s:
            continue
        out.append(f" {s}")
    return out


def _parse_ts(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


def _extract_incident_entities(
    incident_log: str = "",
    incident: Mapping[str, Any] | None = None,
) -> dict[str, set[str]]:
    ents: dict[str, set[str]] = {"ips": set(), "interfaces": set(), "asns": set(), "vrfs": set(), "tunnels": set()}
    if incident_log:
        for ev in parse_lines(incident_log.splitlines()):
            if ev.peer_ip:
                ents["ips"].add(ev.peer_ip)
            if ev.interface:
                ents["interfaces"].add(ev.interface.lower())
            if ev.asn:
                ents["asns"].add(ev.asn)
            if ev.vrf:
                ents["vrfs"].add(ev.vrf.lower())
            if ev.tunnel_id:
                ents["tunnels"].add(ev.tunnel_id.lower())
            for m in _IPV4_RE.finditer(ev.message):
                ip = valid_ip(m.group("ip"))
                if ip:
                    ents["ips"].add(ip)

    if incident:
        for key, bucket in (
            ("ips", "ips"), ("peer_ips", "ips"), ("interfaces", "interfaces"),
            ("asns", "asns"), ("vrfs", "vrfs"), ("tunnels", "tunnels"),
        ):
            for val in incident.get(key) or ():
                if val:
                    ents[bucket].add(str(val).lower() if bucket != "ips" else str(val))
        rc = incident.get("root_cause")
        if isinstance(rc, Mapping):
            if rc.get("peer_ip"):
                ents["ips"].add(str(rc["peer_ip"]))
            if rc.get("interface"):
                ents["interfaces"].add(str(rc["interface"]).lower())
            if rc.get("asn"):
                ents["asns"].add(str(rc["asn"]))
            if rc.get("vrf"):
                ents["vrfs"].add(str(rc["vrf"]).lower())
            if rc.get("tunnel_id"):
                ents["tunnels"].add(str(rc["tunnel_id"]).lower())
    return ents


def diff_configs(
    before_text: str,
    after_text: str,
    *,
    vendor_hint: str = "",
    incident_log: str = "",
    incident: Mapping[str, Any] | None = None,
    change_timestamp: str = "",
    incident_timestamp: str = "",
) -> dict[str, Any]:
    """Compute semantic block diffs and rank probable triggering changes against incident context."""
    for label, txt in (("before", before_text), ("after", after_text)):
        if not isinstance(txt, str):
            raise ValueError(f"{label} config must be a string")
        if len(txt.encode("utf-8", errors="ignore")) > MAX_CONFIG_BYTES:
            raise ValueError(f"{label} config exceeds {MAX_CONFIG_BYTES // (1024 * 1024)} MiB limit")

    vendor, before_blocks = parse_config_blocks(before_text, vendor_hint=vendor_hint)
    _, after_blocks = parse_config_blocks(after_text, vendor_hint=vendor)

    before_map = {b.name: b for b in before_blocks}
    after_map = {b.name: b for b in after_blocks}
    inc_ents = _extract_incident_entities(incident_log=incident_log, incident=incident)

    # Timestamp proximity bonus (change shortly before incident = strong causal signal).
    ts_bonus = 0
    ts_reason = ""
    c_dt = _parse_ts(change_timestamp)
    i_dt = _parse_ts(incident_timestamp)
    if c_dt is not None and i_dt is not None:
        delta_min = (i_dt - c_dt).total_seconds() / 60.0
        if -5.0 <= delta_min <= 30.0:
            ts_bonus = 20
            ts_reason = f"Change occurred {round(delta_min, 1)} min before incident"
        elif 30.0 < delta_min <= 120.0:
            ts_bonus = 10
            ts_reason = f"Change occurred {round(delta_min, 1)} min before incident"

    diffs: list[ConfigBlockDiff] = []
    all_names = list(dict.fromkeys([*before_map.keys(), *after_map.keys()]))

    for name in all_names:
        b = before_map.get(name)
        a = after_map.get(name)
        if b is not None and a is not None and b.lines == a.lines:
            continue

        if b is None and a is not None:
            ctype = "added"
            kind = a.kind
            added = [{"line": a.start_line + i, "text": _scrub(ln)} for i, ln in enumerate(a.lines)]
            removed: list[dict[str, Any]] = []
            raw_added = list(a.lines)
            raw_removed: list[str] = []
            merged_ents = {k: list(v) for k, v in a.entities.items()}
        elif a is None and b is not None:
            ctype = "removed"
            kind = b.kind
            added = []
            removed = [{"line": b.start_line + i, "text": _scrub(ln)} for i, ln in enumerate(b.lines)]
            raw_added = []
            raw_removed = list(b.lines)
            merged_ents = {k: list(v) for k, v in b.entities.items()}
        else:
            assert b is not None and a is not None
            ctype = "modified"
            kind = a.kind
            added = []
            removed = []
            raw_added = []
            raw_removed = []
            sm = difflib.SequenceMatcher(a=b.lines, b=a.lines)
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag in ("replace", "delete"):
                    for idx in range(i1, i2):
                        raw_removed.append(b.lines[idx])
                        removed.append({"line": b.start_line + idx, "text": _scrub(b.lines[idx])})
                if tag in ("replace", "insert"):
                    for idx in range(j1, j2):
                        raw_added.append(a.lines[idx])
                        added.append({"line": a.start_line + idx, "text": _scrub(a.lines[idx])})
            # Only entities on lines that actually changed — unchanged lines in
            # the same stanza must not inflate the incident correlation score.
            merged_ents = {
                k: sorted(v)
                for k, v in _extract_block_entities(tuple(raw_added + raw_removed)).items()
            }

        # Score against incident entities.
        matched: list[str] = []
        reasons: list[str] = []
        match_score = 0
        for bucket, label, weight in (
            ("ips", "IP/peer", 28),
            ("interfaces", "interface", 26),
            ("vrfs", "VRF", 22),
            ("asns", "ASN", 20),
            ("tunnels", "tunnel", 24),
        ):
            inc_vals = inc_ents[bucket]
            if not inc_vals:
                continue
            for val in merged_ents[bucket]:
                cmp = val if bucket == "ips" else val.lower()
                if cmp in inc_vals:
                    matched.append(f"{label}:{val}")
                    reasons.append(f"Changed {kind} block references incident {label} `{val}`")
                    match_score += weight

        # High-risk keyword boost inside added/removed lines.
        changed_blob = " ".join(raw_added + raw_removed).lower()
        if any(k in changed_blob for k in ("shutdown", "deny ", "maximum-prefix", "route-map", "prefix-list", "mtu ", "reject", "disable")):
            match_score += 12
            reasons.append("Contains high-impact forwarding/control-plane directive")
        if ts_bonus:
            match_score += ts_bonus
            reasons.append(ts_reason)

        risk_score = min(100, _KIND_RISK.get(kind, 12) + match_score)
        if matched and risk_score >= 65:
            confidence = "high"
        elif matched or risk_score >= 55:
            confidence = "medium"
        else:
            confidence = "low"

        rollback = [_scrub(r) for r in _generate_rollback(vendor, name, ctype, raw_added, raw_removed)]
        diffs.append(ConfigBlockDiff(
            change_type=ctype,
            kind=kind,
            block_name=_scrub(name),
            vendor=vendor,
            added_lines=added,
            removed_lines=removed,
            entities=merged_ents,
            risk_score=risk_score,
            confidence=confidence,
            matched_entities=matched,
            correlation_reasons=reasons,
            rollback_snippet=rollback,
        ))

    diffs.sort(key=lambda d: (-d.risk_score, -len(d.matched_entities), d.block_name))
    probable = diffs[0].to_dict() if diffs and (diffs[0].matched_entities or diffs[0].risk_score >= 45) else None

    return {
        "vendor": vendor,
        "total_changed_blocks": len(diffs),
        "changed_blocks": [d.to_dict() for d in diffs],
        "probable_triggering_change": probable,
        "incident_entities": {k: sorted(v) for k, v in inc_ents.items() if v},
    }
