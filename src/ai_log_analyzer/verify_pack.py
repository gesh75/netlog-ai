"""Closed-loop strictly read-only Live Verification Command Pack generator.

For any correlated root cause or action item, builds a concrete, vendor-tailored,
strictly read-only **Live Verification Command Pack** pre-filled with actual
extracted entities (peer IPs, interfaces, VRFs, tunnels) — never emitting generic
``<ip>`` or ``<interface>`` placeholders when real values are present.

Every generated command is validated through ``live_probe.validate_readonly_command``
and paired with concrete healthy vs. unhealthy output indicators plus an optional
fail-closed read-only execution hook via ``live_probe.run_read_only_probe``.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from ai_log_analyzer import live_probe

_SAFE_ENTITY_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,64}$")

_VENDOR_MAP = {
    "cisco": "cisco_ios",
    "cisco_ios": "cisco_ios",
    "cisco_asa": "cisco_ios",
    "cisco_ftd": "cisco_ios",
    "ios": "cisco_ios",
    "iosxe": "cisco_ios",
    "cisco_nxos": "cisco_nxos",
    "nxos": "cisco_nxos",
    "arista": "arista_eos",
    "arista_eos": "arista_eos",
    "eos": "arista_eos",
    "juniper": "juniper_junos",
    "juniper_junos": "juniper_junos",
    "junos": "juniper_junos",
    "fortinet": "fortinet_fortios",
    "fortinet_fortios": "fortinet_fortios",
    "fortios": "fortinet_fortios",
    "paloalto": "paloalto_panos",
    "paloalto_panos": "paloalto_panos",
    "panos": "paloalto_panos",
    "frr": "frr",
    "generic": "generic",
}


@dataclass(frozen=True)
class VerificationCommand:
    command: str
    purpose: str
    expected_healthy: str
    expected_unhealthy: str
    allowlisted: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationPack:
    vendor: str
    device: str
    category: str
    root_cause: str
    entities: dict[str, str] = field(default_factory=dict)
    commands: list[VerificationCommand] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "device": self.device,
            "category": self.category,
            "root_cause": self.root_cause,
            "entities": dict(self.entities),
            "commands": [c.to_dict() for c in self.commands],
        }


def _safe_val(val: str) -> str:
    s = (val or "").strip()
    return s if s and _SAFE_ENTITY_RE.fullmatch(s) else ""


def _canon_vendor(vendor: str) -> str:
    return _VENDOR_MAP.get((vendor or "generic").strip().lower(), "generic")


def _mk_cmd(
    cmd: str,
    *,
    vendor: str,
    purpose: str,
    healthy: str,
    unhealthy: str,
) -> VerificationCommand:
    try:
        validated = live_probe.validate_readonly_command(cmd, vendor=vendor)
        return VerificationCommand(
            command=validated,
            purpose=purpose,
            expected_healthy=healthy,
            expected_unhealthy=unhealthy,
            allowlisted=True,
        )
    except live_probe.UnsafeProbeCommandError:
        # Fall back to safe base prefix without extra args if arg count exceeded allowlist.
        base = " ".join(cmd.split()[:4])
        try:
            validated = live_probe.validate_readonly_command(base, vendor=vendor)
            return VerificationCommand(
                command=validated,
                purpose=purpose,
                expected_healthy=healthy,
                expected_unhealthy=unhealthy,
                allowlisted=True,
            )
        except live_probe.UnsafeProbeCommandError:
            return VerificationCommand(
                command=cmd,
                purpose=purpose,
                expected_healthy=healthy,
                expected_unhealthy=unhealthy,
                allowlisted=False,
            )


def build_verification_pack(
    *,
    category: str,
    root_cause: str = "",
    vendor: str = "generic",
    device: str = "",
    peer_ip: str = "",
    interface: str = "",
    vrf: str = "",
    tunnel_id: str = "",
) -> VerificationPack:
    """Build a strictly read-only, entity-filled verification command pack."""
    v = _canon_vendor(vendor)
    p_ip = _safe_val(peer_ip)
    intf = _safe_val(interface)
    vrf_s = _safe_val(vrf)
    tun = _safe_val(tunnel_id)
    topic = f"{category} {root_cause}".lower()

    entities = {k: val for k, val in (
        ("peer_ip", p_ip), ("interface", intf), ("vrf", vrf_s), ("tunnel_id", tun),
    ) if val}
    cmds: list[VerificationCommand] = []

    # 1. BGP / EVPN verification commands
    if "bgp" in topic or "evpn" in topic or "routing" in topic or p_ip:
        if v == "juniper_junos":
            cmds.append(_mk_cmd(
                f"show bgp neighbor {p_ip}" if p_ip else "show bgp summary",
                vendor=v,
                purpose=f"Verify BGP session state for {p_ip or 'all peers'}",
                healthy="State: Established, non-zero active/received prefixes, Holdtime stable",
                unhealthy="State: Idle/Active/Connect, Hold Timer Expired, or Last Error Notification",
            ))
            if "evpn" in topic:
                cmds.append(_mk_cmd(
                    "show evpn instance",
                    vendor=v,
                    purpose="Verify EVPN instance and MAC/IP route sync",
                    healthy="Instance state active with expected neighbor VTEPs and MAC counts",
                    unhealthy="Missing VTEPs, zero MAC routes, or instance down",
                ))
        elif v == "fortinet_fortios":
            cmds.append(_mk_cmd(
                f"get router info bgp neighbors {p_ip}" if p_ip else "get router info bgp summary",
                vendor=v,
                purpose=f"Verify FortiOS BGP peering with {p_ip or 'all peers'}",
                healthy="BGP state = Established, prefixes received > 0, no recent resets",
                unhealthy="BGP state = Idle/Active/Connect, Hold timer expired, or prefix limit exceeded",
            ))
        elif v == "paloalto_panos":
            cmds.append(_mk_cmd(
                "show routing protocol bgp peer" if p_ip else "show routing protocol bgp summary",
                vendor=v,
                purpose=f"Verify PAN-OS BGP peer state for {p_ip or 'virtual router'}",
                healthy="status: Established with stable uptime and expected prefix count",
                unhealthy="status: Idle/Connect/Active or repeated flap count",
            ))
        elif v == "arista_eos":
            cmds.append(_mk_cmd(
                f"show ip bgp neighbors {p_ip}" if p_ip else "show bgp summary",
                vendor=v,
                purpose=f"Verify EOS BGP session with {p_ip or 'peers'}",
                healthy="BGP state is Established, up time increasing, no notification errors",
                unhealthy="Idle/Active/Connect state, Hold time expired, or Cease/Max-Prefix",
            ))
            if "evpn" in topic or "vxlan" in topic:
                cmds.append(_mk_cmd(
                    "show bgp evpn summary",
                    vendor=v,
                    purpose="Verify EVPN overlay control-plane peers",
                    healthy="All EVPN route-reflector/spine sessions Established with NLRI counts",
                    unhealthy="EVPN peers Idle/Active or 0 EVPN prefixes received",
                ))
                cmds.append(_mk_cmd(
                    "show vxlan vtep",
                    vendor=v,
                    purpose="Verify remote VTEP reachability",
                    healthy="All expected remote VTEPs listed in VXLAN flood list",
                    unhealthy="Expected VTEP missing or unreachable",
                ))
        else:
            # Cisco IOS-XE / NX-OS / FRR / generic
            if vrf_s and vrf_s.lower() != "default" and v in ("cisco_nxos", "frr"):
                cmds.append(_mk_cmd(
                    f"show bgp vrf {vrf_s} summary",
                    vendor=v,
                    purpose=f"Verify BGP summary inside VRF {vrf_s}",
                    healthy=f"Peers in VRF {vrf_s} Established with expected prefix counts",
                    unhealthy="Peers stuck in Idle/Active/Connect or 0 prefixes",
                ))
            cmds.append(_mk_cmd(
                f"show ip bgp neighbors {p_ip}" if p_ip else "show ip bgp summary",
                vendor=v,
                purpose=f"Verify BGP neighbor state for {p_ip or 'all peers'}",
                healthy="BGP state = Established, stable uptime, expected prefixes received",
                unhealthy="State Idle/Active/Connect, Last reset due to hold timer or notification",
            ))

    # 2. OSPF verification commands
    if "ospf" in topic:
        if v == "juniper_junos":
            cmd = "show ospf neighbor"
        elif v == "fortinet_fortios":
            cmd = "get router info ospf neighbor"
        else:
            cmd = "show ip ospf neighbor"
        cmds.append(_mk_cmd(
            cmd,
            vendor=v,
            purpose=f"Verify OSPF adjacency state{f' on {intf}' if intf else ''}",
            healthy="All expected neighbors in FULL state with stable dead timer",
            unhealthy="Neighbors stuck in INIT/EXSTART/EXCHANGE or missing/DOWN",
        ))

    # 3. Interface / CRC / Optics verification commands
    if any(k in topic for k in ("interface", "link", "crc", "optic", "dom", "transceiver", "lag", "lacp")) or intf:
        if v == "juniper_junos":
            cmds.append(_mk_cmd(
                f"show interfaces extensive {intf}" if intf else "show interfaces extensive",
                vendor=v,
                purpose=f"Verify physical link state and error counters for {intf or 'interfaces'}",
                healthy="Physical link Up, 0 incrementing input/CRC/FCS errors",
                unhealthy="Physical link Down, rising CRC/framing errors, or carrier transitions",
            ))
            cmds.append(_mk_cmd(
                f"show interfaces diagnostics optics {intf}" if intf else "show interfaces diagnostics optics",
                vendor=v,
                purpose=f"Verify optical DOM Rx/Tx power levels on {intf or 'transceivers'}",
                healthy="Rx/Tx optical power within nominal dBm range, all alarms Off",
                unhealthy="Rx/Tx low/high alarm = On or Rx power below receiver sensitivity",
            ))
        elif v == "cisco_nxos":
            cmds.append(_mk_cmd(
                f"show interface {intf}" if intf else "show interface counters errors",
                vendor=v,
                purpose=f"Verify NX-OS interface status and CRC/input errors on {intf or 'ports'}",
                healthy="Interface is up, 0 CRC/input errors incrementing",
                unhealthy="Interface down/err-disabled or CRC/input errors climbing",
            ))
            cmds.append(_mk_cmd(
                f"show interface transceiver details {intf}" if intf else "show interface transceiver details",
                vendor=v,
                purpose=f"Verify transceiver DOM telemetry on {intf or 'ports'}",
                healthy="Tx/Rx power and temperature within thresholds (no ++/-- alarms)",
                unhealthy="Alarm flags (++/--) on Rx/Tx power, temperature, or bias current",
            ))
        elif v in ("cisco_ios", "arista_eos"):
            cmds.append(_mk_cmd(
                f"show interfaces {intf}" if intf else "show interfaces counters errors",
                vendor=v,
                purpose=f"Verify link state and CRC/input counters for {intf or 'interfaces'}",
                healthy="Line protocol is up (connected), 0 incrementing CRC/input errors",
                unhealthy="Down/err-disabled state or steadily increasing CRC/FCS errors",
            ))
            cmds.append(_mk_cmd(
                f"show interfaces transceiver detail {intf}" if intf else "show interfaces transceiver detail",
                vendor=v,
                purpose=f"Verify optical DOM Rx/Tx power on {intf or 'transceivers'}",
                healthy="Optical power within thresholds with no high/low alarms",
                unhealthy="Low/high Rx/Tx alarm or DOM fault flag asserted",
            ))
        elif v == "fortinet_fortios":
            cmds.append(_mk_cmd(
                "get system interface transceiver",
                vendor=v,
                purpose="Verify FortiGate SFP/QSFP transceiver optical levels",
                healthy="All transceivers report nominal Rx/Tx dBm and zero alarms",
                unhealthy="Alarm indicator or low Rx optical power on uplink port",
            ))
        elif v == "frr":
            cmds.append(_mk_cmd(
                f"show interface {intf}" if intf else "show interface",
                vendor=v,
                purpose=f"Verify FRR interface state and counters for {intf or 'interfaces'}",
                healthy="Interface up with link-detect up and no incrementing errors",
                unhealthy="Interface down or error/drop counters climbing",
            ))
        elif v == "generic":
            cmds.append(_mk_cmd(
                f"show interfaces {intf}" if intf else "show interfaces counters errors",
                vendor=v,
                purpose=f"Verify link state and error counters for {intf or 'interfaces'}",
                healthy="Link up, 0 incrementing CRC/input errors",
                unhealthy="Link down/err-disabled or steadily increasing CRC/FCS errors",
            ))
        elif v == "paloalto_panos":
            cmds.append(_mk_cmd(
                f"show interface {intf}" if intf else "show interface all",
                vendor=v,
                purpose=f"Verify PAN-OS interface link and drop counters for {intf or 'all ports'}",
                healthy="Link up, zero receive/CRC errors and stable counters",
                unhealthy="Link down or incrementing hardware receive/drop errors",
            ))

    # 4. HA / MLAG / vPC verification commands
    if any(k in topic for k in ("ha", "failover", "split", "mlag", "vpc", "redundancy", "cluster")):
        if v == "fortinet_fortios":
            cmds.append(_mk_cmd(
                "get system ha status",
                vendor=v,
                purpose="Verify FortiGate HA cluster sync and primary/secondary roles",
                healthy="HA Health Status: OK, configuration in-sync across all members",
                unhealthy="Out-of-sync, heartbeat link down, or split-brain state",
            ))
        elif v == "paloalto_panos":
            cmds.append(_mk_cmd(
                "show high-availability state",
                vendor=v,
                purpose="Verify PAN-OS HA state and running-config sync",
                healthy="Local active / peer passive (or active-active synced), running-sync synchronized",
                unhealthy="Suspended/non-functional state, HA1/HA2 link down, or not synchronized",
            ))
        elif v == "juniper_junos":
            cmds.append(_mk_cmd(
                "show chassis cluster status",
                vendor=v,
                purpose="Verify SRX chassis cluster redundancy groups",
                healthy="All redundancy groups have node0/node1 primary/secondary with full priority",
                unhealthy="Redundancy group lost, ineligible, secondary-hold, or weight=0",
            ))
        elif v == "arista_eos":
            cmds.append(_mk_cmd(
                "show mlag",
                vendor=v,
                purpose="Verify EOS MLAG peer-link, state, and config sanity",
                healthy="state: Active, negotiation status: Connected, peer-link status: Up",
                unhealthy="state: Inactive/Disabled, peer-link Down, or heartbeat timeout",
            ))
        elif v == "cisco_nxos":
            cmds.append(_mk_cmd(
                "show vpc",
                vendor=v,
                purpose="Verify NX-OS vPC peer-link, keepalive, and consistency",
                healthy="vPC peer-link up, peer-keepalive alive, Type-1 consistency success",
                unhealthy="Peer-link down, keepalive unreachable, or consistency failure",
            ))
        elif v == "cisco_ios":
            cmds.append(_mk_cmd(
                "show redundancy",
                vendor=v,
                purpose="Verify chassis redundancy/SSO state",
                healthy="Duplex mode SSO, standby hot/ready",
                unhealthy="Simplex mode, switchover active, or standby unreachable",
            ))
        # generic / frr / other: no allowlisted HA command exists — omit the step
        # rather than emit an unallowlisted one (the baseline fallback still applies).

    # 5. VPN / IPsec / IKE verification commands
    if any(k in topic for k in ("vpn", "ipsec", "ike", "tunnel", "dpd")) or tun:
        if v == "fortinet_fortios":
            cmds.append(_mk_cmd(
                f"get vpn ipsec tunnel name {tun}" if tun else "get vpn ipsec tunnel summary",
                vendor=v,
                purpose=f"Verify FortiOS IPsec Phase 2 SA and traffic selectors for {tun or 'tunnels'}",
                healthy="Tunnel status up with active encrypt/decrypt byte counters",
                unhealthy="Tunnel down, 0 SA established, or stalled decrypt counters",
            ))
        elif v == "paloalto_panos":
            cmds.append(_mk_cmd(
                "show vpn flow",
                vendor=v,
                purpose=f"Verify PAN-OS IPsec tunnel flow state{f' ({tun})' if tun else ''}",
                healthy="Active IPsec tunnel entry with incrementing encap/decap packets",
                unhealthy="Tunnel missing, state init/down, or 0 decap packets",
            ))
        elif v == "juniper_junos":
            cmds.append(_mk_cmd(
                "show security ipsec security-associations",
                vendor=v,
                purpose=f"Verify Junos IPsec SAs{f' for {tun}' if tun else ''}",
                healthy="Active inbound/outbound SPIs with valid lifetime",
                unhealthy="Total active tunnels: 0 or missing peer SA",
            ))
        elif v == "cisco_ios":
            cmds.append(_mk_cmd(
                "show crypto ipsec sa",
                vendor=v,
                purpose=f"Verify IOS IPsec SA encaps/decaps counters{f' ({tun})' if tun else ''}",
                healthy="Active SPIs with both pkts encaps and pkts decaps incrementing",
                unhealthy="Zero decaps/encaps, send errors climbing, or no active SAs",
            ))

    if not cmds:
        cmds.append(_mk_cmd(
            live_probe.default_probe_command(root_cause or category, vendor=v),
            vendor=v,
            purpose=f"Baseline read-only state verification for {root_cause or category}",
            healthy="Control-plane sessions Established/Full and interfaces Up",
            unhealthy="Down/Idle/Active sessions or active hardware/interface faults",
        ))

    # Deduplicate identical commands while preserving order.
    deduped: list[VerificationCommand] = []
    seen_cmds: set[str] = set()
    for c in cmds:
        if c.command not in seen_cmds:
            seen_cmds.add(c.command)
            deduped.append(c)

    return VerificationPack(
        vendor=v,
        device=_safe_val(device) or device.strip(),
        category=category or "general",
        root_cause=root_cause or category or "incident",
        entities=entities,
        commands=deduped,
    )


def execute_verification_pack(
    pack: VerificationPack,
    *,
    allow_private: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Optionally execute each allowlisted read-only command via live_probe (fail-closed)."""
    if not live_probe.is_live_probe_enabled():
        return {
            "ok": False,
            "executed": False,
            "error": "live probe is disabled (set NETLOG_LIVE_PROBE_ENABLED=1)",
            "results": [],
        }
    if not pack.device:
        return {
            "ok": False,
            "executed": False,
            "error": "device is required to execute verification pack",
            "results": [],
        }

    results: list[dict[str, Any]] = []
    all_ok = True
    for step in pack.commands:
        if not step.allowlisted:
            results.append({"command": step.command, "ok": False, "error": "command not allowlisted"})
            all_ok = False
            continue
        ver = live_probe.verify_incident_hypothesis(
            pack.device,
            f"{pack.category} {pack.root_cause}",
            vendor=pack.vendor,
            command=step.command,
            allow_private=allow_private,
            timeout=timeout,
        )
        results.append(ver)
        if not ver.get("ok"):
            all_ok = False
    return {"ok": all_ok, "executed": True, "results": results}


def build_packs_for_analysis(
    action_items: list[Mapping[str, Any]],
    classified_events: list[Any],
    *,
    max_packs: int = 5,
) -> list[dict[str, Any]]:
    """Attach entity-filled verification packs to top action items from an analysis run."""
    # Index extracted entities by (device, description) so two devices sharing one
    # description never borrow each other's peer/interface/vrf/tunnel.
    ent_by_dev_desc: dict[tuple[str, str], dict[str, str]] = {}
    vendor_by_host: dict[str, str] = {}
    for ev in classified_events:
        host = (getattr(ev, "hostname", "") or "").lower()
        v = getattr(ev, "vendor", "") or ""
        if host and v:
            vendor_by_host.setdefault(host, v)
        desc = getattr(ev, "description", "") or ""
        if not desc:
            continue
        slot = ent_by_dev_desc.setdefault((host, desc), {})
        for attr in ("peer_ip", "interface", "vrf", "tunnel_id", "vendor"):
            val = getattr(ev, attr, "") or ""
            if val and attr not in slot:
                slot[attr] = val

    packs: list[dict[str, Any]] = []
    for item in action_items[:max_packs]:
        desc = str(item.get("description") or "")
        cat = str(item.get("category") or "general")
        devs = item.get("devices") or []
        dev = str(devs[0]) if devs else ""
        ents = ent_by_dev_desc.get((dev.lower(), desc), {})
        vendor = vendor_by_host.get(dev.lower(), "") or ents.get("vendor", "generic")
        pack = build_verification_pack(
            category=cat,
            root_cause=desc,
            vendor=vendor,
            device=dev,
            peer_ip=ents.get("peer_ip", ""),
            interface=ents.get("interface", ""),
            vrf=ents.get("vrf", ""),
            tunnel_id=ents.get("tunnel_id", ""),
        )
        packs.append(pack.to_dict())
    return packs
