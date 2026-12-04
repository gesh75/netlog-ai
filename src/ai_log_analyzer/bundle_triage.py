"""Instant offline `show tech-support` & support-bundle triage.

Accepts raw pasted or uploaded multi-section network support bundles:
- Cisco IOS-XE / IOS-XR / NX-OS / ASA / FTD ``show tech-support``
- Juniper Junos ``request support information``
- Arista EOS ``show tech-support``
- Fortinet FortiOS ``diagnose`` / ``get system`` captures
- Palo Alto PAN-OS tech-support / CLI captures
- Raw SecureCRT terminal session captures (``HH:MM:SS.ss §...``)

Auto-detects vendor/OS, splits into logical sections with exact 1-based line
ranges, flags concrete operational anomalies with exact line citations, and
emits a Health & Root-Cause Summary, impact-ranked Top Anomalies, and a
TAC-ready Markdown/JSON case brief.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ai_log_analyzer.adapters.file import parse_lines
from ai_log_analyzer.classifier import classify_events
from ai_log_analyzer.parsers.entities import extract_interface, valid_ip
from ai_log_analyzer.sanitize import sanitize

MAX_BUNDLE_BYTES = 5 * 1024 * 1024  # 5 MiB safety bound

# SecureCRT timestamp/delimiter prefix.
_SCRT_PREFIX_RE = re.compile(r"^\d{1,2}:\d{2}:\d{2}\.\d{2}\s*§\s*")

# Section header matchers (ReDoS-safe, bounded).
_DASH_HDR_RE = re.compile(r"^-{3,30}\s+(?P<cmd>(?:show|get|diagnose|request)\s+[^-\n]{2,100}?)\s+-{3,30}$", re.IGNORECASE)
_TICK_HDR_RE = re.compile(r"^`(?P<cmd>(?:show|get|diagnose)\s+[^`\n]{2,100})`$", re.IGNORECASE)
_PROMPT_HDR_RE = re.compile(
    r"^(?P<host>[A-Za-z0-9_.-]{1,64})(?:\([^)]{1,32}\))?[>#$]\s*(?P<cmd>(?:show|get|diagnose|request)\s+.{2,100})$",
    re.IGNORECASE,
)
_JUNOS_PROMPT_RE = re.compile(
    r"^[A-Za-z0-9_.-]{1,32}@(?P<host>[A-Za-z0-9_.-]{1,64})[>#]\s*(?P<cmd>(?:show|request)\s+.{2,100})$",
    re.IGNORECASE,
)
_BARE_CMD_RE = re.compile(r"^(?:===+\s*)?(?P<cmd>(?:show|get|diagnose)\s+[A-Za-z0-9_ ./:-]{2,90})(?:\s*===+)?$", re.IGNORECASE)

# Hostname extraction.
# Separator between a key and its value: either ``:``/``=`` (with optional blanks)
# or plain blanks. Single alternation (no adjacent overlapping quantifiers) → linear time.
_KV_SEP = r"(?:[ \t]*[:=][ \t]*|[ \t]+)"
_HOSTNAME_RE = re.compile(
    r"^[ \t]*(?:hostname|set[ \t]+system[ \t]+host-name|Device[ \t]+name)" + _KV_SEP
    + r"\"?(?P<h>[A-Za-z0-9_.-]{2,64})\"?",
    re.IGNORECASE,
)

# Anomaly matchers (linear-time, bounded quantifiers).
_CPU_UTIL_RE = re.compile(
    r"(?:CPU\s+utilization\s+for\s+five\s+seconds:\s*(?P<pct1>\d{1,3})%|"
    r"CPU\s+states?:\s*(?P<pct2>\d{1,3}(?:\.\d+)?)\s*%\s*user|"
    r"CPU\s+usage\s*[:=]\s*(?P<pct3>\d{1,3}(?:\.\d+)?)\s*%|"
    r"Idle\s+(?P<idle>\d{1,3}(?:\.\d+)?)\s*%)",
    re.IGNORECASE,
)
_MEM_UTIL_RE = re.compile(
    r"(?:Memory\s+(?:usage|utilization)\s*[:=]\s*(?P<pct>\d{1,3}(?:\.\d+)?)\s*%|"
    r"conserve\s+mode|out\s+of\s+memory|mallocfail|memory\s+exhaust)",
    re.IGNORECASE,
)
_CRASH_RE = re.compile(
    r"\b(?:last[ \t]+reload[ \t]+reason" + _KV_SEP
    + r"(?!normal|admin|reload[ \t]+command)(?P<reason>\S[^\n]{2,79})|"
    r"(?:core[ \t]+dump|crashinfo|kernel[ \t]+panic|watchdog[ \t]+timeout|unexpected[ \t]+reboot)\b)",
    re.IGNORECASE,
)
_INTF_ERR_RE = re.compile(
    r"\b(?P<cnt>[1-9]\d{0,9})\s+(?P<kind>CRC|input\s+errors?|output\s+drops?|frame|overrun|ignored|FCS\s+errors?)\b"
    r"|\b(?P<kind2>CRC|input[-_ ]?errors?|fcs[-_ ]?errors?)\s*[:=]\s*(?P<cnt2>[1-9]\d{0,9})\b",
    re.IGNORECASE,
)
_ERR_DISABLED_RE = re.compile(r"\berr-?disabled\b|\bline\s+protocol\s+is\s+down\b|\bdown/down\b", re.IGNORECASE)
_OPTICS_ALARM_RE = re.compile(
    r"\b(?:high[- ]?alarm|low[- ]?alarm|rx\s+los|tx\s+fault|optical\s+power\s+alarm|"
    r"transceiver\s+fault|dom\s+alarm|signal\s+lost)\b",
    re.IGNORECASE,
)
_BGP_BAD_RE = re.compile(
    r"\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\d+\s+(?P<asn>\d{1,10})\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\S+\s+"
    r"(?P<state>Idle(?:\s*\(Admin\))?|Active|Connect|OpenSent|OpenConfirm)\b"
    r"|\bBGP\s+(?:peer|neighbor)\s+(?P<ip2>\d{1,3}(?:\.\d{1,3}){3}).{0,50}\b(?P<state2>Idle|Active|Down|Notification|Hold\s+Timer)\b",
    re.IGNORECASE,
)
_OSPF_BAD_RE = re.compile(
    r"\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\d+\s+(?P<state>INIT|EXSTART|EXCHANGE|ATTEMPT|DOWN)\b"
    r"|\bOSPF\s+(?:neighbor|nbr)\s+(?P<ip2>\d{1,3}(?:\.\d{1,3}){3}).{0,40}\b(?P<state2>DOWN|EXSTART|INIT|DEAD)\b",
    re.IGNORECASE,
)
_EVPN_MLAG_BAD_RE = re.compile(
    r"\b(?:mlag\s+(?:state\s*[:=]\s*)?(?:inactive|disabled|disconnected)|"
    r"peer[- ]?link\s+(?:status\s*[:=]\s*)?down|"
    r"vpc\s+peer[- ]?link\s+is\s+down|"
    r"vtep\s+\d{1,3}(?:\.\d{1,3}){3}.{0,30}\bdown\b|"
    r"nve\s+peer.{0,30}\bdown\b)",
    re.IGNORECASE,
)
_HA_BAD_RE = re.compile(
    r"\b(?:split[- ]?brain|not[- ]?synchronized|out[- ]?of[- ]?sync|sync[ \t]+failed|"
    r"failover[ \t]+state" + _KV_SEP + r"(?:failed|lost)|"
    r"ha[ \t]+state" + _KV_SEP + r"(?:suspended|non-functional)|"
    r"redundancy[ \t]+group[ \t]+\d{1,4}(?!\d)[^\n]{0,30}\b(?:lost|ineligible|failed)\b)",
    re.IGNORECASE,
)
_VPN_BAD_RE = re.compile(
    r"\b(?:ipsec|ike|tunnel)\b.{0,50}\b(?:down|dpd\s+timeout|phase\s*[12]\s*fail\w*|negotiation\s+failed|no\s+proposal\s+chosen)\b",
    re.IGNORECASE,
)
_FW_DROP_RE = re.compile(
    r"\b(?:asp\s+drop|drop\s+rate|flow_policy_deny|packet\s+drops?|session\s+table\s+full|"
    r"reverse-path\s+verify\s+failed|no-route|acl-drop|nat-xlate-failed)\b.{0,40}(?P<cnt>\d{1,12})?",
    re.IGNORECASE,
)

_SEV_WEIGHT = {"critical": 90, "high": 72, "medium": 48, "low": 20}


@dataclass(frozen=True)
class BundleSection:
    kind: str  # system_cpu_memory | interfaces_optics | routing | vpn_ha_firewall | recent_syslog | general
    command: str
    start_line: int
    end_line: int
    line_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BundleAnomaly:
    id: str
    severity: str
    impact_score: int
    section: str
    category: str
    title: str
    detail: str
    evidence_lines: list[dict[str, Any]]
    entities: dict[str, list[str]] = field(default_factory=dict)
    recommended_next_step: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _scrub(text: str) -> str:
    return sanitize(text, mask_pii=False)[0]


# Raw-syslog signatures (no CLI headers). All patterns are linear-time.
_FORTI_LOG_RE = re.compile(r'\bdevname="|\blogid="?\d{10}\b')
_PANOS_CSV_RE = re.compile(r",(?:TRAFFIC|THREAT|SYSTEM|CONFIG|GLOBALPROTECT|HIPMATCH|USERID),[A-Za-z0-9_-]{1,32},")
_JUNOS_LOG_RE = re.compile(r"\b(?:mgd|rpd|chassisd|mib2d|dcd|kernel|eventd|pfed)\[\d{1,7}\]:|\b(?:RPD|UI|SNMP_TRAP|CHASSISD)_[A-Z_]{3,40}\b")
_ARISTA_LOG_RE = re.compile(r"\b(?:Ebra|ConfigAgent|XcvrAgent|Mlag|Aaa|Lag|Stp|Bgp|Rib): %")
_NXOS_LOG_RE = re.compile(r"%(?:ETHPORT|VPC|NVE|VSHD)-\d-")
_CISCO_MNEMONIC_RE = re.compile(r"%[A-Z][A-Z0-9_]{1,20}-\d-[A-Z][A-Z0-9_]{1,30}:")


def detect_bundle_vendor(text: str, hint: str = "") -> str:
    if hint and hint.strip():
        return hint.strip().lower()
    head = text[:50_000]
    low = head.lower()
    if "fortigate" in low or "fortios" in low or "diagnose sys " in low or "get router info " in low \
            or _FORTI_LOG_RE.search(head):
        return "fortinet_fortios"
    if "pan-os" in low or "show high-availability" in low or "show counter global" in low or "palo alto" in low \
            or _PANOS_CSV_RE.search(head):
        return "paloalto_panos"
    if "junos" in low or "request support information" in low or "show chassis cluster" in low or "rpd[" in low \
            or _JUNOS_LOG_RE.search(head):
        return "juniper_junos"
    if "arista" in low or "eos" in low and ("show mlag" in low or "show bgp evpn" in low or "veos" in low) \
            or _ARISTA_LOG_RE.search(head):
        return "arista_eos"
    if "cisco adaptive security appliance" in low or "show asp drop" in low or "%asa-" in low:
        return "cisco_asa"
    if "firepower threat defense" in low or "%ftd-" in low:
        return "cisco_ftd"
    if "cisco nexus" in low or "nx-os" in low or "show vpc" in low or "show nve peers" in low \
            or _NXOS_LOG_RE.search(head):
        return "cisco_nxos"
    if "cisco ios" in low or "ios-xe" in low or "show tech-support" in low or "%bgp-" in low or "%lineproto-" in low \
            or _CISCO_MNEMONIC_RE.search(head):
        return "cisco_ios"
    return "generic"


# Hostname from raw syslog: RFC3164 / RFC5424-style header or FortiGate ``devname=``.
_SYSLOG_HOST_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?:\d )?"
    r"(?:[A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})?)"
    r" (?P<h>[A-Za-z0-9][A-Za-z0-9_.-]{1,63}) "
)
_FORTI_DEVNAME_RE = re.compile(r'\bdevname="?(?P<h>[A-Za-z0-9][A-Za-z0-9_.-]{1,63})"?')
_HOST_SCAN_LINES = 200


def _hostname_from_syslog(lines: list[str]) -> str:
    for raw in lines[:_HOST_SCAN_LINES]:
        clean = _SCRT_PREFIX_RE.sub("", raw).strip()
        fm = _FORTI_DEVNAME_RE.search(clean)
        if fm:
            return fm.group("h")
        hm = _SYSLOG_HOST_RE.match(clean)
        if hm:
            return hm.group("h")
    return ""


def _classify_section(cmd: str) -> str:
    low = cmd.lower()
    if any(k in low for k in ("log", "syslog", "messages", "buffer")):
        return "recent_syslog"
    if any(k in low for k in ("bgp", "ospf", "evpn", "vxlan", "nve", "route", "mlag", "vpc", "bfd", "isis")):
        return "routing"
    if any(k in low for k in ("interface", "transceiver", "optic", "dom", "counter", "ether", "port")):
        return "interfaces_optics"
    if any(k in low for k in ("ha", "high-availability", "failover", "redundancy", "cluster", "vpn", "ipsec", "ike", "asp drop", "counter global", "firewall", "session")):
        return "vpn_ha_firewall"
    if any(k in low for k in ("version", "process", "cpu", "memory", "system", "chassis", "env", "hardware", "reload", "crash", "tech-support", "support information")):
        return "system_cpu_memory"
    return "general"


def _split_sections(lines: list[str]) -> tuple[list[BundleSection], str]:
    sections: list[BundleSection] = []
    hostname = ""
    cur_cmd = "preamble"
    cur_kind = "general"
    cur_start = 1

    for idx, raw in enumerate(lines, start=1):
        clean = _SCRT_PREFIX_RE.sub("", raw).strip()
        if not hostname:
            hm = _HOSTNAME_RE.match(clean)
            if hm:
                hostname = hm.group("h")

        matched_cmd = ""
        for rx in (_DASH_HDR_RE, _TICK_HDR_RE, _JUNOS_PROMPT_RE, _PROMPT_HDR_RE, _BARE_CMD_RE):
            m = rx.match(clean)
            if m:
                matched_cmd = m.group("cmd").strip()
                if not hostname and "host" in m.groupdict() and m.group("host"):
                    hostname = m.group("host")
                break

        if matched_cmd:
            if idx > cur_start:
                sections.append(BundleSection(cur_kind, cur_cmd, cur_start, idx - 1, idx - cur_start))
            cur_cmd = matched_cmd
            cur_kind = _classify_section(matched_cmd)
            cur_start = idx

    if lines:
        sections.append(BundleSection(cur_kind, cur_cmd, cur_start, len(lines), len(lines) - cur_start + 1))
    return sections, hostname


def _anomaly_id(section: str, title: str) -> str:
    return "BND-" + hashlib.sha1(f"{section}|{title}".encode()).hexdigest()[:8].upper()


def _mk_evidence(line_no: int, raw: str) -> dict[str, Any]:
    return {"line": line_no, "text": _scrub(raw.strip())[:240]}


def _scan_section(
    sec: BundleSection,
    lines: list[str],
    anomalies: list[BundleAnomaly],
) -> None:
    cpu_hits: list[dict[str, Any]] = []
    mem_hits: list[dict[str, Any]] = []
    crash_hits: list[dict[str, Any]] = []
    err_hits: list[dict[str, Any]] = []
    err_intfs: set[str] = set()
    err_disabled_hits: list[dict[str, Any]] = []
    optics_hits: list[dict[str, Any]] = []
    optics_intfs: set[str] = set()
    bgp_hits: list[dict[str, Any]] = []
    bgp_peers: set[str] = set()
    ospf_hits: list[dict[str, Any]] = []
    ospf_peers: set[str] = set()
    evpn_mlag_hits: list[dict[str, Any]] = []
    ha_hits: list[dict[str, Any]] = []
    vpn_hits: list[dict[str, Any]] = []
    fw_drop_hits: list[dict[str, Any]] = []
    cur_intf = ""

    for line_no in range(sec.start_line, sec.end_line + 1):
        raw = _SCRT_PREFIX_RE.sub("", lines[line_no - 1])
        stripped = raw.strip()
        if not stripped:
            continue

        # Track active interface header inside `show interfaces` sections.
        if sec.kind in ("interfaces_optics", "general") and not raw.startswith(" "):
            maybe_if = extract_interface(stripped.split()[0])
            if maybe_if:
                cur_intf = maybe_if

        # 1. System / CPU / Memory / Crash checks.
        if sec.kind in ("system_cpu_memory", "general"):
            cm = _CPU_UTIL_RE.search(stripped)
            if cm:
                val = cm.group("pct1") or cm.group("pct2") or cm.group("pct3")
                idle = cm.group("idle")
                pct = float(val) if val else (100.0 - float(idle) if idle else 0.0)
                if pct >= 80.0 and len(cpu_hits) < 5:
                    cpu_hits.append(_mk_evidence(line_no, stripped))
            mm = _MEM_UTIL_RE.search(stripped)
            if mm:
                pct_s = mm.group("pct")
                if (pct_s is None or float(pct_s) >= 85.0) and len(mem_hits) < 5:
                    mem_hits.append(_mk_evidence(line_no, stripped))
            if _CRASH_RE.search(stripped) and len(crash_hits) < 5:
                crash_hits.append(_mk_evidence(line_no, stripped))

        # 2. Interface errors, err-disabled, optical DOM alarms.
        if sec.kind in ("interfaces_optics", "general", "system_cpu_memory"):
            em = _INTF_ERR_RE.search(stripped)
            if em:
                cnt = int(em.group("cnt") or em.group("cnt2") or "0")
                if cnt >= 10:
                    intf = extract_interface(stripped) or cur_intf
                    if intf:
                        err_intfs.add(intf)
                    if len(err_hits) < 6:
                        err_hits.append(_mk_evidence(line_no, stripped))
            if _ERR_DISABLED_RE.search(stripped) and len(err_disabled_hits) < 6:
                intf = extract_interface(stripped) or cur_intf
                if intf:
                    err_intfs.add(intf)
                err_disabled_hits.append(_mk_evidence(line_no, stripped))
            if _OPTICS_ALARM_RE.search(stripped):
                intf = extract_interface(stripped) or cur_intf
                if intf:
                    optics_intfs.add(intf)
                if len(optics_hits) < 6:
                    optics_hits.append(_mk_evidence(line_no, stripped))

        # 3. Routing: BGP, OSPF, EVPN / VXLAN / MLAG.
        if sec.kind in ("routing", "general"):
            bm = _BGP_BAD_RE.search(stripped)
            if bm:
                ip = valid_ip(bm.group("ip") or bm.group("ip2"))
                if ip:
                    bgp_peers.add(ip)
                if len(bgp_hits) < 8:
                    bgp_hits.append(_mk_evidence(line_no, stripped))
            om = _OSPF_BAD_RE.search(stripped)
            if om:
                ip = valid_ip(om.group("ip") or om.group("ip2"))
                if ip:
                    ospf_peers.add(ip)
                if len(ospf_hits) < 8:
                    ospf_hits.append(_mk_evidence(line_no, stripped))
            if _EVPN_MLAG_BAD_RE.search(stripped) and len(evpn_mlag_hits) < 6:
                evpn_mlag_hits.append(_mk_evidence(line_no, stripped))

        # 4. VPN / HA / Firewall drops.
        if sec.kind in ("vpn_ha_firewall", "general", "system_cpu_memory"):
            if _HA_BAD_RE.search(stripped) and len(ha_hits) < 6:
                ha_hits.append(_mk_evidence(line_no, stripped))
            if _VPN_BAD_RE.search(stripped) and len(vpn_hits) < 6:
                vpn_hits.append(_mk_evidence(line_no, stripped))
            if _FW_DROP_RE.search(stripped) and len(fw_drop_hits) < 6:
                fw_drop_hits.append(_mk_evidence(line_no, stripped))

    def _add(
        severity: str,
        category: str,
        title: str,
        detail: str,
        evidence: list[dict[str, Any]],
        entities: dict[str, list[str]] | None = None,
        next_step: str = "",
        bonus: int = 0,
    ) -> None:
        if not evidence:
            return
        score = min(100, _SEV_WEIGHT[severity] + min(10, len(evidence) * 2) + bonus)
        anomalies.append(BundleAnomaly(
            id=_anomaly_id(sec.kind, title),
            severity=severity,
            impact_score=score,
            section=sec.kind,
            category=category,
            title=title,
            detail=detail,
            evidence_lines=evidence,
            entities=entities or {},
            recommended_next_step=next_step,
        ))

    _add("critical", "ha_failover", "HA / Redundancy Split or Sync Failure",
         f"Detected {len(ha_hits)} HA/redundancy fault indicator(s) in `{sec.command}`.",
         ha_hits, next_step="Verify HA control/data link status and peer synchronization state before failing back.", bonus=6)
    _add("critical", "system", "Unexpected Reload / Crash / Watchdog Event",
         f"Detected {len(crash_hits)} crash/reload indicator(s) in `{sec.command}`.",
         crash_hits, next_step="Collect crashinfo/core files and open a TAC case referencing exact reload reason.", bonus=5)
    _add("critical", "system", "Memory Exhaustion / Conserve Mode",
         f"Detected {len(mem_hits)} critical memory/conserve-mode indicator(s) in `{sec.command}`.",
         mem_hits, next_step="Inspect top memory consumers and active session counts immediately.", bonus=4)
    _add("high", "system", "High CPU Utilization (>= 80%)",
         f"Detected {len(cpu_hits)} high-CPU sample(s) in `{sec.command}`.",
         cpu_hits, next_step="Check control-plane policing (CoPP), routing churn, and top CPU processes.")
    _add("critical", "routing", "BGP Peers Not Established",
         f"Detected {len(bgp_hits)} non-Established BGP peer indicator(s) ({len(bgp_peers)} unique peer(s)).",
         bgp_hits, entities={"peers": sorted(bgp_peers)},
         next_step="Check TCP/179 reachability, BGP notifications, and underlay interface/MTU state.", bonus=4)
    _add("high", "routing", "OSPF Adjacencies Stuck or Down",
         f"Detected {len(ospf_hits)} non-FULL OSPF neighbor indicator(s) ({len(ospf_peers)} unique neighbor(s)).",
         ospf_hits, entities={"peers": sorted(ospf_peers)},
         next_step="Verify MTU match, OSPF area/authentication parameters, and interface errors.")
    _add("high", "fabric", "EVPN / VXLAN / MLAG / vPC Fault",
         f"Detected {len(evpn_mlag_hits)} fabric control/peer-link fault indicator(s).",
         evpn_mlag_hits, next_step="Verify MLAG/vPC peer-link, keepalive reachability, and VTEP underlay routes.")
    _add("high", "hardware", "Optical Transceiver / DOM Alarm",
         f"Detected {len(optics_hits)} optical DOM alarm(s) across {len(optics_intfs) or 'unknown'} interface(s).",
         optics_hits, entities={"interfaces": sorted(optics_intfs)},
         next_step="Inspect fiber patch/SFP seating, clean connectors, and replace degraded optic.")
    _add("high", "interface", "Interface CRC / Input Errors",
         f"Detected {len(err_hits)} elevated CRC/input error counter line(s).",
         err_hits, entities={"interfaces": sorted(err_intfs)},
         next_step="Correlate with DOM Rx power and swap patch cable/transceiver if errors increment.")
    _add("medium", "interface", "Interfaces Down / Err-Disabled",
         f"Detected {len(err_disabled_hits)} down or err-disabled interface indicator(s).",
         err_disabled_hits, entities={"interfaces": sorted(err_intfs)},
         next_step="Check err-disable cause (BPDU guard, UDLD, link-flap) before re-enabling.")
    _add("high", "vpn", "IPsec / IKE Tunnel Down or Negotiation Failure",
         f"Detected {len(vpn_hits)} VPN/IKE fault indicator(s).",
         vpn_hits, next_step="Verify Phase 1/2 crypto proposals, peer reachability, and DPD timers.")
    _add("medium", "firewall", "Firewall / ASP / Session Drop Indicators",
         f"Detected {len(fw_drop_hits)} firewall drop counter/deny indicator(s).",
         fw_drop_hits, next_step="Inspect top ASP/global drop counters and matching security/NAT rules.")


def _scan_syslog_section(sec: BundleSection, lines: list[str], anomalies: list[BundleAnomaly]) -> None:
    slice_lines = [
        (line_no, _SCRT_PREFIX_RE.sub("", lines[line_no - 1]).strip())
        for line_no in range(sec.start_line, sec.end_line + 1)
    ]
    non_empty = [(ln, txt) for ln, txt in slice_lines if txt]
    if not non_empty:
        return
    parsed = list(parse_lines(txt for _, txt in non_empty))
    if not parsed:
        return
    classified, _, _ = classify_events(parsed)
    by_desc: dict[str, list[tuple[int, Any]]] = {}
    # Map each event to its own source line: every event claims the next
    # not-yet-cited line containing its message, so repeats cite distinct lines.
    used: set[int] = set()
    cursor = 0
    for ev in classified:
        if ev.severity not in ("critical", "high"):
            continue
        key = (ev.message or "")[:40]
        matched_ln = 0
        if key:
            order = [*range(cursor, len(non_empty)), *range(cursor)]
            for pos in order:
                ln, txt = non_empty[pos]
                if ln not in used and key in txt:
                    matched_ln = ln
                    used.add(ln)
                    cursor = pos + 1
                    break
            if not matched_ln:  # more events than distinct lines: reuse the first match
                matched_ln = next((ln for ln, txt in non_empty if key in txt), 0)
        by_desc.setdefault(ev.description, []).append((matched_ln or sec.start_line, ev))

    for desc, hits in by_desc.items():
        sev = hits[0][1].severity
        evidence = [_mk_evidence(ln, ev.message) for ln, ev in hits[:5]]
        peers = sorted({ev.peer_ip for _, ev in hits if ev.peer_ip})
        intfs = sorted({ev.interface for _, ev in hits if ev.interface})
        entities: dict[str, list[str]] = {}
        if peers:
            entities["peers"] = peers
        if intfs:
            entities["interfaces"] = intfs
        anomalies.append(BundleAnomaly(
            id=_anomaly_id("recent_syslog", desc),
            severity=sev,
            impact_score=min(100, _SEV_WEIGHT.get(sev, 50) + min(10, len(hits))),
            section="recent_syslog",
            category=hits[0][1].category or "syslog",
            title=f"Syslog: {desc}",
            detail=f"{len(hits)} matching {sev}-severity event(s) in `{sec.command}`.",
            evidence_lines=evidence,
            entities=entities,
            recommended_next_step="Correlate syslog timestamps with interface, routing, and change windows.",
        ))


def render_tac_markdown(report: dict[str, Any]) -> str:
    """Render a copy-pasteable TAC-ready Markdown case brief from a bundle triage dict."""
    health = report.get("health_summary", {})
    lines = [
        f"# TAC Support-Bundle Triage Summary — {report.get('device_hostname') or 'unknown-device'}",
        "",
        f"- **Detected Vendor/OS:** `{report.get('vendor', 'generic')}`",
        f"- **Bundle Size:** {report.get('total_lines', 0):,} lines across {len(report.get('sections_detected', []))} section(s)",
        f"- **Health Grade:** `{health.get('grade', 'A')}` ({health.get('score', 100)}/100 — {health.get('status', 'Healthy')})",
        f"- **Root-Cause Summary:** {health.get('root_cause_summary', 'No critical anomalies detected.')}",
        "",
        "## Top Anomalies (Ranked by Operational Impact)",
        "",
    ]
    anomalies = report.get("top_anomalies") or []
    if not anomalies:
        lines.append("_No high-impact anomalies detected in the supplied support bundle._")
    else:
        for idx, item in enumerate(anomalies, start=1):
            lines.append(
                f"### {idx}. [{str(item['severity']).upper()}] {item['title']} "
                f"(Impact {item['impact_score']}/100 · `{item['section']}`)"
            )
            lines.append(f"- **Finding:** {item['detail']}")
            if item.get("entities"):
                ent_str = ", ".join(f"{k}={', '.join(v)}" for k, v in item["entities"].items() if v)
                if ent_str:
                    lines.append(f"- **Entities:** {ent_str}")
            if item.get("recommended_next_step"):
                lines.append(f"- **Next Step:** {item['recommended_next_step']}")
            lines.append("- **Evidence Citations:**")
            for ev in item.get("evidence_lines", [])[:5]:
                lines.append(f"  - `L{ev['line']}`: `{ev['text']}`")
            lines.append("")
    return "\n".join(lines).strip() + "\n"


def triage_bundle(text: str, *, vendor_hint: str = "") -> dict[str, Any]:
    """Analyze a raw multi-section support bundle offline and return structured triage + TAC Markdown."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("support bundle text is required")
    if len(text.encode("utf-8", errors="ignore")) > MAX_BUNDLE_BYTES:
        raise ValueError(f"support bundle exceeds maximum size of {MAX_BUNDLE_BYTES // (1024 * 1024)} MiB")

    raw_lines = text.splitlines()
    vendor = detect_bundle_vendor(text, hint=vendor_hint)
    sections, hostname = _split_sections(raw_lines)
    if not hostname:
        hostname = _hostname_from_syslog(raw_lines)

    anomalies: list[BundleAnomaly] = []
    for sec in sections:
        if sec.kind == "recent_syslog":
            _scan_syslog_section(sec, raw_lines, anomalies)
        else:
            _scan_section(sec, raw_lines, anomalies)

    # Deduplicate identical anomaly IDs keeping highest impact score.
    deduped: dict[str, BundleAnomaly] = {}
    for a in anomalies:
        prev = deduped.get(a.id)
        if prev is None or a.impact_score > prev.impact_score:
            deduped[a.id] = a

    ranked = sorted(deduped.values(), key=lambda a: (-a.impact_score, a.severity, a.title))

    crit = sum(1 for a in ranked if a.severity == "critical")
    high = sum(1 for a in ranked if a.severity == "high")
    med = sum(1 for a in ranked if a.severity == "medium")
    score = max(0, 100 - min(crit * 25, 60) - min(high * 12, 30) - min(med * 5, 15))
    if score >= 90:
        grade, status = "A", "Healthy"
    elif score >= 75:
        grade, status = "B", "Good"
    elif score >= 60:
        grade, status = "C", "Attention Needed"
    elif score >= 40:
        grade, status = "D", "Degraded"
    else:
        grade, status = "F", "Critical"

    if ranked:
        top = ranked[0]
        rc_summary = (
            f"Primary suspect: {top.title} ({top.severity}, section={top.section}, "
            f"cited at L{top.evidence_lines[0]['line']}). "
            f"{len(ranked)} total anomaly group(s) detected ({crit} critical, {high} high, {med} medium)."
        )
    else:
        rc_summary = "No critical or high-impact network anomalies detected in the support bundle."

    report: dict[str, Any] = {
        "vendor": vendor,
        "device_hostname": hostname or "unknown",
        "total_lines": len(raw_lines),
        "sections_detected": [s.to_dict() for s in sections],
        "health_summary": {
            "score": score,
            "grade": grade,
            "status": status,
            "anomaly_counts": {"critical": crit, "high": high, "medium": med, "total": len(ranked)},
            "root_cause_summary": rc_summary,
        },
        "top_anomalies": [a.to_dict() for a in ranked[:25]],
    }
    report["tac_summary_markdown"] = render_tac_markdown(report)
    return report
