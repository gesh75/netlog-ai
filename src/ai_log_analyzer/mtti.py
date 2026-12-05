"""Mean Time to Innocence (MTTI) Proof Pack & Blast-Radius Brief.

Evaluates deterministic network health evidence across ingested/provided events,
incident state, and optional NetBox/topology context for an investigation scope
(time window, site, device, src/dst IP, VRF, or incident ID).

Produces:
- Verdict: ``NETWORK_CLEAN`` (objective innocence proof), ``NETWORK_DEGRADED``,
  or ``NETWORK_ROOT_CAUSE``.
- Structured proof checks (link flaps, interface CRC/DOM errors, routing
  stability, VPN/HA stability, firewall deny spikes).
- Blast-Radius summary (affected devices, sites, VRFs, peer ASNs, circuits).
- Ready-to-paste Bridge Update Templates:
  1. ``executive_bridge_update`` (3-line bridge/war-room status)
  2. ``technical_handoff`` (engineer-to-engineer handoff brief)
  3. ``servicenow_work_note`` (ITSM work note)
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ai_log_analyzer.adapters.file import parse_lines
from ai_log_analyzer.causal import event_time
from ai_log_analyzer.classifier import ClassifiedEvent, LogEvent, classify_events
from ai_log_analyzer.hostnames import short_host
from ai_log_analyzer.sanitize import sanitize

_ROUTING_TYPES = frozenset({"bgp_session", "bgp_max_prefix", "ospf_adjacency", "isis_adjacency", "bfd_session", "evpn"})
_LINK_TYPES = frozenset({"interface_link", "lag_member"})
_ERROR_TYPES = frozenset({"interface_errors", "optical_dom", "hardware_alert"})
_VPN_HA_TYPES = frozenset({"ha_state", "mlag_state", "ipsec_tunnel", "ike_phase1", "ike_phase2", "sdwan_sla", "conserve_mode"})
_ERROR_KEYWORDS = ("crc", "input error", "rx power", "tx fault", "dom alarm", "transceiver")
_FW_DROP_TYPES = frozenset({"firewall_drop", "traffic"})

_DENY_SPIKE_THRESHOLD = 5


def _parse_iso(raw: str | None) -> datetime | None:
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


_IP_TOKEN_RE = re.compile(r"[0-9A-Fa-f:.]{3,45}")


def _parse_ip(token: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    tok = token.strip().strip(".:")
    if tok.count(":") == 1 and "." in tok:  # ipv4:port
        tok = tok.split(":", 1)[0]
    try:
        return ipaddress.ip_address(tok)
    except ValueError:
        return None


def _extract_ips(text: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Every parseable IP in ``text`` — exact address values, never substrings."""
    found = set()
    for tok in _IP_TOKEN_RE.findall(text):
        ip = _parse_ip(tok)
        if ip is not None:
            found.add(ip)
    return found


def _matches_scope(
    ev: ClassifiedEvent,
    *,
    device: str = "",
    site_devices: set[str] | None = None,
    src_ip: str = "",
    dst_ip: str = "",
    vrf: str = "",
    win_start: datetime | None = None,
    win_end: datetime | None = None,
) -> bool:
    if device:
        if short_host(ev.hostname) != short_host(device):
            return False
    if site_devices is not None:  # fail closed: an empty set matches no device
        if short_host(ev.hostname) not in site_devices:
            return False
    if vrf:
        ev_vrf = (ev.vrf or "").strip().lower()
        if ev_vrf and ev_vrf != vrf.strip().lower():
            return False
        if not ev_vrf and vrf.strip().lower() not in (ev.message or "").lower():
            return False
    if src_ip or dst_ip:
        blob = f"{ev.peer_ip} {ev.attrs.get('src_ip', '')} {ev.attrs.get('dst_ip', '')} {ev.attrs.get('srcip', '')} {ev.attrs.get('dstip', '')} {ev.message}"
        present = _extract_ips(blob)
        for want in (src_ip, dst_ip):
            if want:
                wanted = _parse_ip(want)
                if wanted is None or wanted not in present:
                    return False
    if win_start is not None or win_end is not None:
        et = event_time(ev)
        if et is None:  # cannot prove the event is inside the requested window
            return False
        if win_start is not None and et < win_start:
            return False
        if win_end is not None and et > win_end:
            return False
    return True


def _site_devices_from_context(
    site: str,
    netbox: Mapping[str, Any] | None,
    topology: Mapping[str, Any] | None,
) -> set[str]:
    if not site:
        return set()
    want = site.strip().lower()
    out: set[str] = set()
    if isinstance(netbox, Mapping):
        for host, meta in netbox.items():
            if isinstance(meta, Mapping) and str(meta.get("site") or "").strip().lower() == want:
                out.add(short_host(str(host)))
    if isinstance(topology, Mapping):
        topo_site = str(topology.get("site") or topology.get("name") or "").strip().lower()
        devs = topology.get("devices") or {}
        if isinstance(devs, Mapping):
            for host, meta in devs.items():
                msite = str(meta.get("site") or topo_site).strip().lower() if isinstance(meta, Mapping) else topo_site
                if msite == want:
                    out.add(short_host(str(host)))
        elif isinstance(devs, list):
            for meta in devs:
                if isinstance(meta, Mapping):
                    msite = str(meta.get("site") or topo_site).strip().lower()
                    h = meta.get("hostname") or meta.get("name")
                    if h and msite == want:
                        out.add(short_host(str(h)))
    return out


def _is_planned_maintenance(ev: ClassifiedEvent) -> bool:
    return str(ev.attrs.get("planned_maintenance", "")).lower() in ("1", "true", "yes")


def _extract_blast_radius(
    fault_events: list[ClassifiedEvent],
    *,
    site: str = "",
    netbox: Mapping[str, Any] | None = None,
    topology: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    devices = sorted({ev.hostname for ev in fault_events if ev.hostname})
    vrfs = sorted({ev.vrf for ev in fault_events if ev.vrf})
    asns = sorted({ev.asn for ev in fault_events if ev.asn})
    peers = sorted({ev.peer_ip for ev in fault_events if ev.peer_ip})
    sites: set[str] = {site} if site else set()
    circuits: set[str] = set()

    for dev in devices:
        sh = short_host(dev)
        if isinstance(netbox, Mapping):
            meta = netbox.get(dev) or netbox.get(sh)
            if isinstance(meta, Mapping):
                if meta.get("site"):
                    sites.add(str(meta["site"]))
                for circ in meta.get("circuits") or ():
                    circuits.add(str(circ))
                if meta.get("circuit"):
                    circuits.add(str(meta["circuit"]))
        if isinstance(topology, Mapping):
            devs = topology.get("devices")
            if isinstance(devs, Mapping):
                meta = devs.get(dev) or devs.get(sh)
                if isinstance(meta, Mapping):
                    if meta.get("site"):
                        sites.add(str(meta["site"]))
                    for circ in meta.get("circuits") or ():
                        circuits.add(str(circ))
            for link in topology.get("links") or ():
                if isinstance(link, Mapping):
                    a = short_host(str(link.get("source") or link.get("a") or ""))
                    b = short_host(str(link.get("target") or link.get("b") or ""))
                    if sh in (a, b) and link.get("circuit"):
                        circuits.add(str(link["circuit"]))

    return {
        "affected_devices": devices,
        "affected_device_count": len(devices),
        "affected_sites": sorted(s for s in sites if s),
        "affected_vrfs": vrfs,
        "affected_peers": peers,
        "affected_asns": asns,
        "affected_circuits": sorted(circuits),
    }


def _build_templates(
    *,
    verdict: str,
    scope_label: str,
    proof_checks: dict[str, dict[str, Any]],
    blast: dict[str, Any],
    top_evidence: list[str],
    generated_at: str,
) -> dict[str, str]:
    flaps = proof_checks["link_flaps"]["count"]
    errs = proof_checks["interface_crc_optics"]["count"]
    routing = proof_checks["routing_stability"]["count"]
    vpn_ha = proof_checks["vpn_ha_stability"]["count"]
    fw_denies = proof_checks["firewall_deny_spike"]["count"]

    if verdict == "NETWORK_CLEAN":
        headline = f"Network infrastructure verified CLEAN for {scope_label}."
        impact = "0 link flaps, 0 CRC/optics faults, BGP/OSPF/VPN/HA stable, no firewall deny spike."
        next_action = "Recommend pivoting investigation to application, host, DNS, or upstream service layer."
    elif verdict == "INCONCLUSIVE":
        headline = f"Network health INCONCLUSIVE for {scope_label}: site has no device mapping."
        impact = "No NetBox/topology device mapping resolved for the requested site, so no events were evaluated."
        next_action = "Provide NetBox/topology data covering this site (or scope by device) and re-run before claiming innocence."
    elif verdict == "NETWORK_DEGRADED":
        headline = f"Network DEGRADED for {scope_label} ({blast['affected_device_count']} device(s) impacted)."
        impact = f"Observed flaps={flaps}, CRC/optics={errs}, routing={routing}, VPN/HA={vpn_ha}, fw_denies={fw_denies}."
        next_action = "Network team investigating active warnings/errors; application owners keep monitoring retries."
    else:
        headline = f"NETWORK ROOT CAUSE confirmed for {scope_label} ({blast['affected_device_count']} device(s) impacted)."
        impact = f"Active network fault(s): flaps={flaps}, CRC/optics={errs}, routing={routing}, VPN/HA={vpn_ha}, fw_denies={fw_denies}."
        next_action = "Network engineering actively mitigating; next bridge update in 15 minutes."

    exec_3line = "\n".join([
        f"1. Status [{verdict}]: {headline}",
        f"2. Evidence & Blast Radius: {impact}",
        f"3. Next Action: {next_action}",
    ])

    handoff_lines = [
        f"## Technical Engineer Handoff — {verdict}",
        f"- **Timestamp (UTC):** {generated_at}",
        f"- **Scope:** {scope_label}",
        f"- **Affected Devices ({blast['affected_device_count']}):** {', '.join(blast['affected_devices']) or 'none'}",
        f"- **Sites:** {', '.join(blast['affected_sites']) or 'n/a'} | **VRFs:** {', '.join(blast['affected_vrfs']) or 'n/a'} | **ASNs:** {', '.join(blast['affected_asns']) or 'n/a'}",
        f"- **Circuits:** {', '.join(blast['affected_circuits']) or 'n/a'}",
        "- **Proof Checks:**",
    ]
    for name, chk in proof_checks.items():
        handoff_lines.append(f"  - `{name}`: {chk['status']} (count={chk['count']}) — {chk['detail']}")
    if top_evidence:
        handoff_lines.append("- **Sample Evidence:**")
        for line in top_evidence[:5]:
            handoff_lines.append(f"  - {line}")
    technical_handoff = "\n".join(handoff_lines)

    snow_lines = [
        f"[NetOps MTTI Update | {generated_at}]",
        f"Verdict: {verdict}",
        f"Scope: {scope_label}",
        f"Checks: link_flaps={flaps}, crc_optics={errs}, routing_faults={routing}, vpn_ha_faults={vpn_ha}, fw_denies={fw_denies}",
        f"Blast Radius: devices={', '.join(blast['affected_devices']) or 'none'}; sites={', '.join(blast['affected_sites']) or 'n/a'}; vrfs={', '.join(blast['affected_vrfs']) or 'n/a'}; circuits={', '.join(blast['affected_circuits']) or 'n/a'}",
        f"Recommendation: {next_action}",
    ]
    if top_evidence:
        snow_lines.append("Key Evidence: " + " | ".join(top_evidence[:3]))
    servicenow_work_note = "\n".join(snow_lines)

    return {
        "executive_bridge_update": exec_3line,
        "technical_handoff": technical_handoff,
        "servicenow_work_note": servicenow_work_note,
    }


def generate_mtti_proof(
    events: Iterable[LogEvent | ClassifiedEvent] | None = None,
    *,
    log_text: str = "",
    site: str = "",
    device: str = "",
    src_ip: str = "",
    dst_ip: str = "",
    vrf: str = "",
    incident_id: str = "",
    window_start: str = "",
    window_end: str = "",
    netbox: Mapping[str, Any] | None = None,
    topology: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate deterministic MTTI network health proof and blast-radius brief."""
    raw_events: list[LogEvent | ClassifiedEvent] = list(events or ())
    if log_text:
        raw_events.extend(parse_lines(log_text.splitlines()))

    classified: list[ClassifiedEvent] = []
    unclassified: list[LogEvent] = []
    for item in raw_events:
        if isinstance(item, ClassifiedEvent):
            classified.append(item)
        else:
            unclassified.append(item)
    if unclassified:
        c_new, _, _ = classify_events(unclassified)
        classified.extend(c_new)

    site = site.strip()
    site_devs = _site_devices_from_context(site, netbox, topology)
    site_unresolved = bool(site) and not site_devs
    win_s = _parse_iso(window_start)
    win_e = _parse_iso(window_end)

    scoped = [
        ev for ev in classified
        if _matches_scope(
            ev,
            device=device,
            site_devices=site_devs if site else None,
            src_ip=src_ip,
            dst_ip=dst_ip,
            vrf=vrf,
            win_start=win_s,
            win_end=win_e,
        )
    ]

    active_scoped = [ev for ev in scoped if not _is_planned_maintenance(ev)]
    maint_count = len(scoped) - len(active_scoped)

    link_flaps = [
        ev for ev in active_scoped
        if (ev.event_type in _LINK_TYPES or "link down" in ev.description.lower())
        and ev.state != "up" and ev.severity in ("critical", "high", "medium")
    ]
    crc_optics = [
        ev for ev in active_scoped
        if (
            ev.event_type in _ERROR_TYPES
            or any(k in (ev.message or "").lower() for k in _ERROR_KEYWORDS)
        ) and ev.severity in ("critical", "high", "medium")
    ]
    routing_faults = [
        ev for ev in active_scoped
        if ev.event_type in _ROUTING_TYPES and ev.state != "up"
        and ev.severity in ("critical", "high", "medium")
    ]
    vpn_ha_faults = [
        ev for ev in active_scoped
        if ev.event_type in _VPN_HA_TYPES and ev.state != "up"
        and ev.severity in ("critical", "high", "medium")
    ]
    fw_denies = [
        ev for ev in active_scoped
        if (ev.event_type in _FW_DROP_TYPES or ev.action in ("drop", "deny", "reset-both"))
        and any(w in f"{ev.action} {ev.message}".lower() for w in ("deny", "drop", "blocked", "reset-both"))
    ]

    fault_events = list({id(ev): ev for ev in (link_flaps + crc_optics + routing_faults + vpn_ha_faults)}.values())
    if len(fw_denies) >= _DENY_SPIKE_THRESHOLD:
        fault_events = list({id(ev): ev for ev in (fault_events + fw_denies)}.values())

    crit_high = [ev for ev in fault_events if ev.severity in ("critical", "high")]

    if site_unresolved:
        # Never prove innocence for a site we cannot map to devices.
        verdict = "INCONCLUSIVE"
    elif crit_high or len(fw_denies) >= _DENY_SPIKE_THRESHOLD * 2:
        verdict = "NETWORK_ROOT_CAUSE"
    elif fault_events or len(fw_denies) >= _DENY_SPIKE_THRESHOLD:
        verdict = "NETWORK_DEGRADED"
    else:
        verdict = "NETWORK_CLEAN"

    proof_checks = {
        "link_flaps": {
            "status": "pass" if not link_flaps else "fail",
            "count": len(link_flaps),
            "detail": "0 link/LAG flaps in scope" if not link_flaps else f"{len(link_flaps)} link/LAG down/flap event(s)",
        },
        "interface_crc_optics": {
            "status": "pass" if not crc_optics else "fail",
            "count": len(crc_optics),
            "detail": "0 CRC/input/optical DOM faults in scope" if not crc_optics else f"{len(crc_optics)} CRC/optics/hardware error(s)",
        },
        "routing_stability": {
            "status": "pass" if not routing_faults else "fail",
            "count": len(routing_faults),
            "detail": "BGP/OSPF/BFD/EVPN stable (0 faults)" if not routing_faults else f"{len(routing_faults)} routing session fault(s)",
        },
        "vpn_ha_stability": {
            "status": "pass" if not vpn_ha_faults else "fail",
            "count": len(vpn_ha_faults),
            "detail": "VPN/IPsec/HA/SD-WAN stable (0 faults)" if not vpn_ha_faults else f"{len(vpn_ha_faults)} VPN/HA fault(s)",
        },
        "firewall_deny_spike": {
            "status": "pass" if len(fw_denies) < _DENY_SPIKE_THRESHOLD else "fail",
            "count": len(fw_denies),
            "detail": (
                f"No firewall deny spike ({len(fw_denies)} deny/drop event(s), threshold={_DENY_SPIKE_THRESHOLD})"
                if len(fw_denies) < _DENY_SPIKE_THRESHOLD
                else f"Firewall deny spike detected ({len(fw_denies)} drops >= {_DENY_SPIKE_THRESHOLD})"
            ),
        },
    }

    blast = _extract_blast_radius(fault_events, site=site, netbox=netbox, topology=topology)
    blast["scope_event_count"] = len(scoped)
    blast["fault_event_count"] = len(fault_events)
    blast["planned_maintenance_events"] = maint_count

    scope_parts = [
        f"incident={incident_id}" if incident_id else "",
        f"site={site}" if site else "",
        f"device={device}" if device else "",
        f"vrf={vrf}" if vrf else "",
        f"src={src_ip}" if src_ip else "",
        f"dst={dst_ip}" if dst_ip else "",
        f"window={window_start or '*'}..{window_end or '*'}" if (window_start or window_end) else "",
    ]
    scope_label = ", ".join(p for p in scope_parts if p) or "all ingested events"

    top_evidence = [
        f"[{ev.severity.upper()}] {ev.hostname or 'unknown'}: {sanitize(ev.message, mask_pii=False)[0][:180]}"
        for ev in fault_events[:6]
    ]
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    templates = _build_templates(
        verdict=verdict,
        scope_label=scope_label,
        proof_checks=proof_checks,
        blast=blast,
        top_evidence=top_evidence,
        generated_at=generated_at,
    )

    return {
        "verdict": verdict,
        "scope_warning": (
            f"site {site!r} has no NetBox/topology device mapping; scope matched no events"
            if site_unresolved else ""
        ),
        "generated_at": generated_at,
        "scope": {
            "incident_id": incident_id,
            "site": site,
            "device": device,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "vrf": vrf,
            "window_start": window_start,
            "window_end": window_end,
            "label": scope_label,
        },
        "proof_checks": proof_checks,
        "blast_radius": blast,
        "sample_evidence": top_evidence,
        "bridge_templates": templates,
    }
