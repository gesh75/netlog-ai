"""Tests for v3.1 bundle_triage, config_diff, and MTTI Proof Pack modules."""
from __future__ import annotations

import pytest

from ai_log_analyzer.bundle_triage import triage_bundle
from ai_log_analyzer.changes import correlate_config_diff
from ai_log_analyzer.config_diff import diff_configs
from ai_log_analyzer.mtti import generate_mtti_proof

pytestmark = pytest.mark.unit


# ── Instant show tech-support & Support-Bundle Triage ────────────────────────


CISCO_TECH_BUNDLE = """\
------------------ show version ------------------
Cisco IOS XE Software, Version 17.09.04a
hostname dc1-core-r1
Last reload reason: Watchdog timeout reset
------------------ show processes cpu ------------------
CPU utilization for five seconds: 92%/12%; one minute: 88%; five minutes: 81%
------------------ show interfaces ------------------
TenGigabitEthernet1/0/1 is up, line protocol is up
  1482 input errors, 920 CRC, 0 frame, 0 overrun
------------------ show interfaces transceiver detail ------------------
TenGigabitEthernet1/0/1 Rx power -29.8 dBm low-alarm
------------------ show ip bgp summary ------------------
Neighbor        V    AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down  State/PfxRcd
198.51.100.2    4 65100   1200    1190      0   0    0 00:02:11 Idle
------------------ show logging ------------------
Oct 22 10:15:01 dc1-core-r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down Hold Timer Expired
"""


def test_bundle_triage_cisco_tech_support_flags_anomalies_with_exact_lines() -> None:
    report = triage_bundle(CISCO_TECH_BUNDLE)
    assert report["vendor"] == "cisco_ios"
    assert report["device_hostname"] == "dc1-core-r1"
    assert report["health_summary"]["grade"] in ("D", "F")
    assert len(report["sections_detected"]) >= 5

    titles = [a["title"] for a in report["top_anomalies"]]
    assert any("BGP" in t for t in titles)
    assert any("CRC" in t for t in titles)
    assert any("Optical" in t or "DOM" in t for t in titles)
    assert any("CPU" in t for t in titles)
    assert any("Reload" in t or "Crash" in t for t in titles)

    # Exact line citation check.
    bgp_anom = next(a for a in report["top_anomalies"] if "BGP Peers" in a["title"])
    assert bgp_anom["entities"]["peers"] == ["198.51.100.2"]
    assert bgp_anom["evidence_lines"][0]["line"] == 14
    assert "198.51.100.2" in bgp_anom["evidence_lines"][0]["text"]

    # TAC Markdown export contains citations and hostname.
    md = report["tac_summary_markdown"]
    assert "dc1-core-r1" in md
    assert "`L14`" in md


def test_bundle_triage_junos_fortios_panos_and_securecrt_formats() -> None:
    junos_rsi = """\
netops@mx-edge-01> show chassis cluster status
Redundancy group 1: node0 lost, HA state failed
netops@mx-edge-01> show bgp summary
192.0.2.10  4  65200  10  10  0  0  0  00:01:00  Active
"""
    jrep = triage_bundle(junos_rsi)
    assert jrep["vendor"] == "juniper_junos"
    assert jrep["device_hostname"] == "mx-edge-01"
    assert any(a["category"] == "ha_failover" for a in jrep["top_anomalies"])

    scrt_fgt = """\
10:01:01.12 §FGT-EDGE-01 # diagnose sys status
10:01:01.15 §FortiGate-200F memory conserve mode entered
10:01:01.20 §FGT-EDGE-01 # get vpn ipsec tunnel summary
10:01:01.25 §IPsec tunnel HQ-DC1 down DPD timeout
"""
    frep = triage_bundle(scrt_fgt)
    assert frep["vendor"] == "fortinet_fortios"
    assert any("Memory" in a["title"] or "Conserve" in a["title"] for a in frep["top_anomalies"])
    assert any(a["category"] == "vpn" for a in frep["top_anomalies"])

    panos = """\
show high-availability state
HA state: non-functional, running config not-synchronized
show counter global
flow_policy_deny packet drops 45210
"""
    prep = triage_bundle(panos)
    assert prep["vendor"] == "paloalto_panos"
    assert any(a["category"] == "ha_failover" for a in prep["top_anomalies"])


# ── Semantic Config-Change Forensics ─────────────────────────────────────────


def test_config_diff_cisco_correlates_bgp_routemap_trigger_with_rollback() -> None:
    before = """\
interface TenGigabitEthernet1/0/1
 description Uplink to SPINE-1
 ip address 198.51.100.1 255.255.255.254
 no shutdown
!
router bgp 65001
 neighbor 198.51.100.2 remote-as 65100
 neighbor 198.51.100.2 route-map RM-ALLOW-ALL in
!
ntp server 192.0.2.123
"""
    after = """\
interface TenGigabitEthernet1/0/1
 description Uplink to SPINE-1
 ip address 198.51.100.1 255.255.255.254
 no shutdown
!
router bgp 65001
 neighbor 198.51.100.2 remote-as 65100
 neighbor 198.51.100.2 route-map RM-DENY-BAD in
 neighbor 198.51.100.2 maximum-prefix 10
!
ntp server 192.0.2.124
"""
    incident_log = (
        "Oct 22 10:20:00 dc1-core-r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 "
        "(AS 65100) Down - BGP maximum-prefix exceeded"
    )
    res = correlate_config_diff(
        before,
        after,
        incident_log=incident_log,
        change_timestamp="2026-10-22T10:15:00Z",
        incident_timestamp="2026-10-22T10:20:00Z",
    )
    assert res["vendor"] == "cisco_ios"
    assert res["total_changed_blocks"] == 2
    prob = res["probable_triggering_change"]
    assert prob is not None
    assert prob["kind"] == "bgp"
    assert prob["confidence"] == "high"
    assert any("198.51.100.2" in m for m in prob["matched_entities"])
    assert any("no neighbor 198.51.100.2 maximum-prefix 10" in ln for ln in prob["rollback_snippet"])


def test_config_diff_supports_fortios_junos_and_panos_blocks() -> None:
    fgt_before = """\
config firewall policy
    edit 42
        set srcintf "port1"
        set dstintf "wan1"
        set action accept
    next
end
"""
    fgt_after = """\
config firewall policy
    edit 42
        set srcintf "port1"
        set dstintf "wan1"
        set action deny
    next
end
"""
    fres = diff_configs(fgt_before, fgt_after)
    assert fres["vendor"] == "fortinet_fortios"
    assert fres["total_changed_blocks"] == 1
    assert fres["changed_blocks"][0]["kind"] == "acl_policy"

    junos_before = "set protocols bgp group EXT neighbor 198.51.100.5 peer-as 65200\n"
    junos_after = (
        "set protocols bgp group EXT neighbor 198.51.100.5 peer-as 65200\n"
        "set protocols bgp group EXT neighbor 198.51.100.5 import REJECT-ALL\n"
    )
    jres = diff_configs(junos_before, junos_after, incident={"peer_ips": ["198.51.100.5"]})
    assert jres["vendor"] == "juniper_junos"
    assert jres["probable_triggering_change"] is not None
    assert any(ln.startswith("delete protocols bgp") for ln in jres["probable_triggering_change"]["rollback_snippet"])

    pan_before = "set rulebase security rules ALLOW-APP action allow\n"
    pan_after = "set rulebase security rules ALLOW-APP action deny\n"
    pres = diff_configs(pan_before, pan_after)
    assert pres["vendor"] == "paloalto_panos"
    assert pres["changed_blocks"][0]["kind"] == "acl_policy"


# ── MTTI Proof Pack & Blast-Radius Brief ─────────────────────────────────────


def test_mtti_network_clean_proof_and_templates() -> None:
    clean_logs = "\n".join([
        "2026-10-22T10:00:01Z leaf-01 rpd[100]: BGP peer 198.51.100.2 changed state to Established",
        "2026-10-22T10:00:05Z leaf-01 mib2d[101]: SNMP_TRAP_LINK_UP: ifName xe-0/0/1",
    ])
    proof = generate_mtti_proof(
        log_text=clean_logs,
        site="iad-dc1",
        device="leaf-01",
        vrf="PROD",
        incident_id="INC0099111",
        netbox={"leaf-01": {"site": "iad-dc1"}},
    )
    assert proof["verdict"] == "NETWORK_CLEAN"
    assert all(chk["status"] == "pass" for chk in proof["proof_checks"].values())
    exec_lines = proof["bridge_templates"]["executive_bridge_update"].splitlines()
    assert len(exec_lines) == 3
    assert "NETWORK_CLEAN" in exec_lines[0]
    assert "INC0099111" in proof["bridge_templates"]["servicenow_work_note"]


def test_mtti_network_root_cause_with_netbox_blast_radius() -> None:
    fault_logs = "\n".join([
        "2026-10-22T10:15:01Z dc1-core-r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 vrf PROD (AS 65100) Down Hold Timer Expired",
        "2026-10-22T10:15:02Z dc1-core-r1 %TRANSCEIVER-3-DOM_ALARM: TenGigabitEthernet1/0/1 Rx power -29.4 dBm low-alarm",
    ])
    netbox_ctx = {
        "dc1-core-r1": {"site": "iad-dc1", "circuits": ["CID-ZAYO-100G-01"]},
    }
    proof = generate_mtti_proof(
        log_text=fault_logs,
        site="iad-dc1",
        netbox=netbox_ctx,
    )
    assert proof["verdict"] == "NETWORK_ROOT_CAUSE"
    assert proof["proof_checks"]["routing_stability"]["status"] == "fail"
    assert proof["proof_checks"]["interface_crc_optics"]["status"] == "fail"
    assert proof["blast_radius"]["affected_devices"] == ["dc1-core-r1"]
    assert proof["blast_radius"]["affected_sites"] == ["iad-dc1"]
    assert proof["blast_radius"]["affected_vrfs"] == ["PROD"]
    assert proof["blast_radius"]["affected_circuits"] == ["CID-ZAYO-100G-01"]
    assert "CID-ZAYO-100G-01" in proof["bridge_templates"]["servicenow_work_note"]
