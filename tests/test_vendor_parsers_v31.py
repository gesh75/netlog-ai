"""Unit + fuzz tests for dedicated v3.1 enterprise vendor parsers (Cisco, Juniper, Arista)."""
from __future__ import annotations

import random
import time

import pytest

from ai_log_analyzer.classifier import LogEvent
from ai_log_analyzer.parsers import parse_line, registry

pytestmark = pytest.mark.unit


def test_registry_includes_dedicated_enterprise_parsers() -> None:
    names = registry.names
    assert names[:3] == ["fortios", "panos", "cisco_sdwan"]
    assert "cisco" in names and "juniper" in names and "arista" in names
    assert names.index("cisco") < names.index("syslog")
    assert names.index("juniper") < names.index("syslog")
    assert names.index("arista") < names.index("syslog")
    assert names[-1] == "fallback"


# ── Cisco IOS-XE / IOS-XR / NX-OS / ASA / FTD ────────────────────────────────


def test_cisco_ios_bgp_ospf_errors_dom_and_ha() -> None:
    bgp = parse_line(
        "Oct 22 10:15:01 core-r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 vrf CORP-WAN "
        "(AS 65100) Down BGP Notification sent"
    )
    assert bgp is not None
    assert bgp.attrs["parser"] == "cisco"
    assert bgp.vendor == "cisco_ios"
    assert bgp.attrs["facility"] == "BGP"
    assert bgp.attrs["mnemonic"] == "ADJCHANGE"
    assert bgp.peer_ip == "198.51.100.2"
    assert bgp.vrf == "CORP-WAN"
    assert bgp.asn == "65100"
    assert bgp.state == "down"

    ospf = parse_line(
        "Oct 22 10:15:02 core-r1 %OSPF-5-ADJCHG: Process 10, Nbr 192.0.2.10 on TenGigabitEthernet1/0/1 "
        "in area 0.0.0.10 from FULL to DOWN, Neighbor Down: Dead timer expired"
    )
    assert ospf is not None
    assert ospf.attrs["parser"] == "cisco"
    assert ospf.event_type == "ospf_adjacency"
    assert ospf.peer_ip == "192.0.2.10"
    assert ospf.attrs["ospf_area"] == "0.0.0.10"
    assert ospf.interface == "TenGigabitEthernet1/0/1"
    assert ospf.state == "down"

    err = parse_line(
        "Oct 22 10:15:03 core-r1 %PM-4-ERR_DETECT: Interface GigabitEthernet0/0/1 recorded 142 CRC "
        "and 188 input errors"
    )
    assert err is not None
    assert err.attrs["crc_errors"] == "142"
    assert err.attrs["input_errors"] == "188"
    assert err.interface == "GigabitEthernet0/0/1"

    dom = parse_line(
        "Oct 22 10:15:04 core-r1 %TRANSCEIVER-3-DOM_ALARM: TenGigabitEthernet1/0/2 Rx power -29.4 dBm low-alarm"
    )
    assert dom is not None
    assert dom.event_type == "optical_dom"
    assert dom.interface == "TenGigabitEthernet1/0/2"
    assert dom.attrs["dom_metric"] == "rx power"
    assert dom.attrs["dom_value"] == "-29.4dBm"
    assert dom.attrs["dom_alarm"] == "low-alarm"
    assert dom.state == "down"

    ha = parse_line("Oct 22 10:15:05 core-r1 %RF-5-RF_RELOAD: Active unit failed, switchover to standby")
    assert ha is not None
    assert ha.event_type == "ha_state"
    assert ha.attrs["ha_state"] in ("active", "failed", "switchover", "standby")


def test_cisco_nxos_and_asa_ftd_drop_reasons() -> None:
    nx = parse_line(
        "Oct 22 10:15:06 nx-leaf1 %VPC-2-VPC_PEER_LINK_DOWN: vPC peer-link is down on Port-channel100"
    )
    assert nx is not None
    assert nx.attrs["parser"] == "cisco"
    assert nx.vendor == "cisco_nxos"
    assert nx.event_type == "ha_state"
    assert nx.interface == "Port-channel100"
    assert nx.state == "down"

    asa = parse_line(
        "Oct 22 10:15:07 asa-fw1 %ASA-4-106023: Deny tcp src outside:203.0.113.45/54321 "
        "dst dmz:198.51.100.20/443 by access-group OUTSIDE_IN"
    )
    assert asa is not None
    assert asa.vendor == "cisco_asa"
    assert asa.event_type == "firewall_drop"
    assert asa.action == "drop"
    assert asa.attrs["policy"] == "OUTSIDE_IN"
    assert asa.attrs["src_ip"] == "203.0.113.45"
    assert asa.attrs["dst_ip"] == "198.51.100.20"
    assert "deny tcp" in asa.attrs["drop_reason"].lower()

    ftd = parse_line(
        "Oct 22 10:15:08 ftd-fw1 %FTD-3-710003: TCP access denied from 192.0.2.55/5011 to 198.51.100.9/443 "
        "reason: Reverse-path verify failed"
    )
    assert ftd is not None
    assert ftd.vendor == "cisco_ftd"
    assert ftd.attrs["drop_reason"] == "Reverse-path verify failed"
    assert ftd.attrs["src_ip"] == "192.0.2.55"
    assert ftd.attrs["dst_ip"] == "198.51.100.9"


# ── Juniper Junos ────────────────────────────────────────────────────────────


def test_juniper_junos_rpd_chassisd_iked_jsrp_kernel() -> None:
    rpd = parse_line(
        "Oct 22 10:16:01 mx-edge1 rpd[2210]: RPD_BGP_NEIGHBOR_STATE_CHANGED: BGP peer 198.51.100.14 "
        "(External AS 65200) changed state from Established to Idle (instance CUST-VRF)"
    )
    assert rpd is not None
    assert rpd.attrs["parser"] == "juniper"
    assert rpd.vendor == "juniper"
    assert rpd.attrs["daemon"] == "rpd"
    assert rpd.attrs["junos_tag"] == "RPD_BGP_NEIGHBOR_STATE_CHANGED"
    assert rpd.peer_ip == "198.51.100.14"
    assert rpd.asn == "65200"
    assert rpd.vrf == "CUST-VRF"
    assert rpd.state == "down"

    ospf = parse_line(
        "Oct 22 10:16:02 mx-edge1 rpd[2210]: RPD_OSPF_NBRDOWN: OSPF neighbor 192.0.2.2 (realm ospf-v2 "
        "xe-0/1/2.0 area 0.0.0.0) state changed from Full to Down"
    )
    assert ospf is not None
    assert ospf.attrs["fpc"] == "0" and ospf.attrs["pic"] == "1"
    assert ospf.attrs["ospf_area"] == "0.0.0.0"
    assert ospf.interface == "xe-0/1/2.0"

    optics = parse_line(
        "Oct 22 10:16:03 mx-edge1 chassisd[1402]: CHASSISD_XCVR_DOM_ALARM: FPC 2 PIC 1 xe-2/1/0 "
        "Rx optical power -26.8 dBm low-alarm"
    )
    assert optics is not None
    assert optics.attrs["daemon"] == "chassisd"
    assert optics.event_type == "optical_dom"
    assert optics.attrs["fpc"] == "2" and optics.attrs["pic"] == "1"
    assert optics.attrs["dom_alarm"] == "low-alarm"
    assert optics.attrs["dom_value"] == "-26.8dBm"

    srx = parse_line(
        "Oct 22 10:16:04 srx-node0 jsrpd[1100]: JSRPD_RG_STATE_CHANGE: Redundancy-group 1 transitioned "
        "from primary to lost on reth0.10"
    )
    assert srx is not None
    assert srx.attrs["daemon"] == "jsrpd"
    assert srx.event_type == "ha_state"
    assert srx.attrs["redundancy_group"] == "1"
    assert srx.interface == "reth0.10"
    assert srx.state == "down"

    ike = parse_line(
        "Oct 22 10:16:05 srx-node0 iked[900]: IKE negotiation failed with remote peer 203.0.113.88 on st0.1"
    )
    assert ike is not None
    assert ike.attrs["daemon"] == "iked"
    assert ike.event_type == "ipsec_tunnel"
    assert ike.peer_ip == "203.0.113.88"


# ── Arista EOS ───────────────────────────────────────────────────────────────


def test_arista_eos_evpn_vxlan_mlag_lacp_and_hardware() -> None:
    evpn = parse_line(
        "Oct 22 10:17:01 eos-leaf1 VxlanSwFwd: %VXLAN-4-VTEP_UNREACHABLE: VNI 10020 remote VTEP 192.0.2.44 "
        "in VRF PROD is unreachable on Vxlan1"
    )
    assert evpn is not None
    assert evpn.attrs["parser"] == "arista"
    assert evpn.vendor == "arista"
    assert evpn.vni == "10020"
    assert evpn.vrf == "PROD"
    assert evpn.attrs["vtep_ip"] == "192.0.2.44"
    assert evpn.interface == "Vxlan1"
    assert evpn.state == "down"

    mlag = parse_line(
        "Oct 22 10:17:02 eos-leaf1 Mlag: %MLAG-3-PEER_LINK_DOWN: MLAG peer-link down on Port-Channel1000, "
        "state transitioned to Inactive"
    )
    assert mlag is not None
    assert mlag.event_type == "mlag_state"
    assert mlag.interface == "Port-Channel1000"
    assert mlag.state == "down"

    lacp = parse_line(
        "Oct 22 10:17:03 eos-leaf1 LacpTxAgent: %LACP-5-MEMBER_REMOVED: Interface Ethernet49/1 removed from lag"
    )
    assert lacp is not None
    assert lacp.event_type == "lag_member"
    assert lacp.interface == "Ethernet49/1"
    assert lacp.state == "down"

    xcvr = parse_line(
        "Oct 22 10:17:04 eos-leaf1 Xcvr: %TRANSCEIVER-4-DOM_ALERT: Ethernet50/1 Rx power -24.1 dBm low-alarm"
    )
    assert xcvr is not None
    assert xcvr.event_type == "optical_dom"
    assert xcvr.interface == "Ethernet50/1"
    assert xcvr.attrs["dom_value"] == "-24.1dBm"


# ── Fuzz & ReDoS safety ──────────────────────────────────────────────────────


@pytest.mark.parametrize("payload", [
    "Oct 22 10:00:01 r1 %ASA-4-106023: src " + "1." * 35_000 + " dst 192.0.2.1",
    "Oct 22 10:00:01 r1 %BGP-5-ADJCHANGE: " + "VRF " * 17_000,
    "Oct 22 10:00:01 mx1 chassisd[1]: " + "FPC 1 " * 11_000,
    "Oct 22 10:00:01 eos1 Mlag: %MLAG-3-ERR: " + "peer-link " * 7_000,
])
def test_v31_parsers_are_redos_safe_on_70kb_lines(payload: str) -> None:
    t0 = time.perf_counter()
    ev = parse_line(payload, "dflt")
    assert ev is None or isinstance(ev, LogEvent)
    assert time.perf_counter() - t0 < 2.0


def test_v31_parsers_fuzz_mutations_never_raise() -> None:
    seeds = [
        "Oct 22 10:15:01 r1 %ASA-4-106023: Deny tcp src outside:203.0.113.1/10 dst dmz:198.51.100.2/443",
        "Oct 22 10:16:01 mx1 rpd[12]: RPD_BGP_NEIGHBOR_STATE_CHANGED: BGP peer 198.51.100.1 Down",
        "Oct 22 10:17:01 eos1 Mlag: %MLAG-3-PEER_LINK_DOWN: Port-Channel100 inactive",
    ]
    rng = random.Random(42)
    chars = list("%:-/=[]()0123456789abcdefABCDEF \t")
    for s in seeds:
        for _ in range(100):
            buf = list(s)
            for _ in range(rng.randint(1, 5)):
                pos = rng.randrange(len(buf) + 1)
                buf.insert(pos, rng.choice(chars))
            ev = parse_line("".join(buf), "dflt")
            assert ev is None or isinstance(ev, LogEvent)
