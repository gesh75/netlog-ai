"""Tests for gNMI/OpenConfig and NetFlow/IPFIX/sFlow connectors (Milestone 2)."""
from __future__ import annotations

from ai_log_analyzer.sources import SourceConfig, registry
from ai_log_analyzer.sources.gnmi_flow import (
    detect_flow_anomalies,
    normalize_flow_summaries,
    normalize_gnmi_notifications,
)
from ai_log_analyzer.sources.manager import _register_builtin_sources


def test_gnmi_openconfig_interface_bgp_and_optical_normalization():
    payload = {
        "notifications": [
            {
                "timestamp": 1760961600000000000,
                "device": "eos-spine-01",
                "vendor": "arista",
                "prefix": "openconfig-interfaces:interfaces",
                "update": [
                    {
                        "path": "interface[name=Ethernet1]/state/counters",
                        "val": {"in-errors": 42, "out-discards": 120, "oper-status": "UP"},
                    }
                ],
            },
            {
                "timestamp": "2026-10-20T12:00:05Z",
                "device": "iosxe-border-01",
                "vendor": "cisco_ios",
                "update": [
                    {
                        "path": "openconfig-network-instance:network-instances/network-instance[name=default]/protocols/protocol/bgp/neighbors/neighbor[neighbor-address=198.51.100.2]/state/session-state",
                        "val": "IDLE",
                    }
                ],
            },
            {
                "timestamp": "2026-10-20T12:00:10Z",
                "device": "junos-leaf-01",
                "vendor": "juniper",
                "update": [
                    {
                        "path": "openconfig-platform:components/component[name=et-0/0/1]/optical-channel/state/input-power",
                        "val": {"instant": -27.5},
                    }
                ],
            },
        ]
    }
    events = normalize_gnmi_notifications(payload)
    assert len(events) == 3

    intf_ev, bgp_ev, opt_ev = events
    assert intf_ev.hostname == "eos-spine-01"
    assert intf_ev.interface == "Ethernet1"
    assert intf_ev.severity_raw == "warning"
    assert intf_ev.event_type == "gnmi_interface_telemetry"

    assert bgp_ev.hostname == "iosxe-border-01"
    assert bgp_ev.peer_ip == "198.51.100.2"
    assert bgp_ev.severity_raw == "err"
    assert bgp_ev.event_type == "gnmi_bgp_state"

    assert opt_ev.hostname == "junos-leaf-01"
    assert opt_ev.interface == "et-0/0/1"
    assert opt_ev.severity_raw == "crit"
    assert opt_ev.event_type == "gnmi_optical_dom"


def test_flow_anomaly_detection_and_steady_baseline_noise_resistance():
    # Steady baseline traffic must produce zero anomalies
    steady = [
        {"device": "core-01", "src_ip": "192.0.2.1", "dst_ip": "198.51.100.1", "bytes": 1_000_000, "in_bytes": 500_000, "out_bytes": 500_000, "packets": 1000, "dropped_packets": 0},
        {"device": "core-01", "src_ip": "192.0.2.2", "dst_ip": "198.51.100.2", "bytes": 1_100_000, "in_bytes": 550_000, "out_bytes": 550_000, "packets": 1100, "dropped_packets": 1},
        {"device": "core-01", "src_ip": "192.0.2.3", "dst_ip": "198.51.100.3", "bytes": 950_000, "in_bytes": 475_000, "out_bytes": 475_000, "packets": 950, "dropped_packets": 0},
    ]
    assert detect_flow_anomalies(steady) == []

    # Add spike: drop_ratio_spike + microburst_top_talker + asymmetric_traffic_shift
    burst = steady + [
        {
            "device": "core-01",
            "src_ip": "192.0.2.99",
            "dst_ip": "198.51.100.99",
            "bytes": 120_000_000,
            "in_bytes": 115_000_000,
            "out_bytes": 5_000_000,
            "packets": 50_000,
            "dropped_packets": 5_000,
            "timestamp": "2026-10-20T12:05:00Z",
        }
    ]
    anomalies = detect_flow_anomalies(burst)
    assert len(anomalies) == 1
    assert set(anomalies[0]["anomalies"]) == {
        "drop_ratio_spike",
        "microburst_top_talker",
        "asymmetric_traffic_shift",
    }

    events = normalize_flow_summaries({"records": burst})
    assert len(events) == 4
    assert events[-1].severity_raw == "err"
    assert events[-1].event_type == "flow_anomaly"


def test_gnmi_and_flow_sources_registered_and_fetch():
    _register_builtin_sources()
    assert registry.is_registered("gnmi")
    assert registry.is_registered("flow_summary")

    gnmi_src = registry.create(
        SourceConfig(
            id="gnmi-1",
            type="gnmi",
            url="",
            extra={
                "records": {
                    "device": "leaf-01",
                    "update": [{"path": "interfaces/interface[name=Eth1]/state/oper-status", "val": "DOWN"}],
                }
            },
        )
    )
    evs = gnmi_src.fetch()
    assert len(evs) == 1
    assert evs[0].severity_raw == "err"
