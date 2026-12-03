"""Tests for change-to-incident correlation (NetBox, ServiceNow, local Git, and scoring)."""
from __future__ import annotations

import json
import subprocess
from unittest.mock import patch

import pytest

from ai_log_analyzer import changes, correlate, reports

pytestmark = pytest.mark.unit


class _FakeHTTPResp:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeHTTPResp:
        return self

    def __exit__(self, *_a: object) -> bool:
        return False


def test_netbox_change_provider_parses_object_changes(monkeypatch):
    monkeypatch.setenv("NETBOX_URL", "https://netbox.example.test")
    monkeypatch.setenv("NETBOX_TOKEN", "nb-test-token")
    sample = {
        "results": [
            {
                "id": 42,
                "time": "2026-12-01T10:15:00Z",
                "user_name": "netops",
                "action": {"value": "update", "label": "Updated"},
                "changed_object_type": "dcim.interface",
                "object_repr": "edge-01 Ethernet1",
                "postchange_data": {"enabled": False, "description": "uplink"},
                "url": "/api/extras/object-changes/42/",
            }
        ]
    }
    with patch("ai_log_analyzer.sources.outbound.safe_urlopen", return_value=_FakeHTTPResp(sample)):
        out = changes.fetch_netbox_changes(devices=["edge-01"])
    assert len(out) == 1
    assert out[0].source == "netbox"
    assert out[0].change_id == "42"
    assert out[0].device == "edge-01"
    assert out[0].author == "netops"


def test_servicenow_change_provider_parses_change_requests(monkeypatch):
    monkeypatch.setenv("SERVICENOW_URL", "https://snow.example.test")
    monkeypatch.setenv("SERVICENOW_USER", "svc")
    monkeypatch.setenv("SERVICENOW_PASSWORD", "pw")
    sample = {
        "result": [
            {
                "number": "CHG0010421",
                "sys_id": "abc123",
                "cmdb_ci": {"display_value": "core-fw-01"},
                "short_description": "Update BGP route-map on core-fw-01",
                "description": "Added prefix-list filter",
                "sys_updated_on": "2026-12-01 10:10:00",
                "opened_by": {"display_value": "alice"},
            }
        ]
    }
    with patch("ai_log_analyzer.sources.outbound.safe_urlopen", return_value=_FakeHTTPResp(sample)):
        out = changes.fetch_servicenow_changes(devices=["core-fw-01"])
    assert len(out) == 1
    assert out[0].source == "servicenow"
    assert out[0].change_id == "CHG0010421"
    assert out[0].device == "core-fw-01"
    assert "route-map" in out[0].summary


def test_git_config_provider_reads_temp_repo_and_rejects_traversal(tmp_path, monkeypatch):
    repo = tmp_path / "configs"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ops@example.test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "NetOps"], cwd=repo, check=True, capture_output=True)
    cfg = repo / "spine-01.cfg"
    cfg.write_text("router bgp 65001\n neighbor 192.0.2.1 remote-as 65002\n", encoding="utf-8")
    subprocess.run(["git", "add", "spine-01.cfg"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "spine-01: adjust bgp timer"], cwd=repo, check=True, capture_output=True)

    monkeypatch.setenv("NETLOG_CONFIG_GIT_DIR", str(repo))
    found = changes.fetch_git_changes(devices=["spine-01"])
    assert len(found) == 1
    assert found[0].source == "git"
    assert found[0].device == "spine-01"
    assert "adjust bgp timer" in found[0].summary

    # Path traversal fails closed
    monkeypatch.setenv("NETLOG_CONFIG_GIT_DIR", str(repo / ".." / "etc"))
    assert changes.fetch_git_changes(devices=["spine-01"]) == []


def test_providers_fail_closed_when_unreachable(monkeypatch):
    monkeypatch.setenv("NETBOX_URL", "https://netbox.example.test")
    monkeypatch.setenv("NETBOX_TOKEN", "tok")
    monkeypatch.setenv("SERVICENOW_URL", "https://snow.example.test")
    monkeypatch.setenv("SERVICENOW_USER", "svc")
    monkeypatch.setenv("SERVICENOW_PASSWORD", "pw")
    with patch("ai_log_analyzer.sources.outbound.safe_urlopen", side_effect=OSError("connection refused")):
        assert changes.fetch_netbox_changes() == []
        assert changes.fetch_servicenow_changes() == []


def test_correlate_changes_scoring_time_window_and_1hop_topology():
    incident = {
        "root_cause": {"hostname": "leaf-01", "timestamp": "2026-12-01T10:30:00Z"},
        "devices": ["leaf-01"],
    }
    topology = {"leaf-01": ["spine-01"], "spine-01": ["leaf-01", "leaf-02"]}
    cands = [
        # Exact device, 10m before -> high
        changes.ChangeEvent("git", "c1", "leaf-01", "2026-12-01T10:20:00Z", "alice", "leaf-01 change"),
        # 1-hop neighbor, 15m before -> medium
        changes.ChangeEvent("netbox", "c2", "spine-01", "2026-12-01T10:15:00Z", "bob", "spine-01 change"),
        # 1-hop neighbor, 45m before -> low
        changes.ChangeEvent("servicenow", "c3", "spine-01", "2026-12-01T09:45:00Z", "carol", "early spine change"),
        # Outside window (-65m before) -> excluded
        changes.ChangeEvent("git", "c4", "leaf-01", "2026-12-01T09:25:00Z", "alice", "too old"),
        # Outside window (+10m after) -> excluded
        changes.ChangeEvent("git", "c5", "leaf-01", "2026-12-01T10:40:00Z", "alice", "too late"),
        # Unrelated 2-hop device -> excluded
        changes.ChangeEvent("git", "c6", "leaf-02", "2026-12-01T10:25:00Z", "dave", "2-hop away"),
    ]
    ranked = changes.correlate_changes(incident, cands, window_before_min=60, window_after_min=5, topology=topology)
    by_id = {r["change_id"]: r for r in ranked}
    assert set(by_id) == {"c1", "c2", "c3"}
    assert by_id["c1"]["confidence"] == "high"
    assert by_id["c2"]["confidence"] == "medium"
    assert by_id["c3"]["confidence"] == "low"


def test_correlate_entities_and_reports_expose_correlated_changes():
    from ai_log_analyzer.classifier import LogEvent, classify_events

    evs = [
        LogEvent("2026-12-01T10:30:00Z", "r1", "bgpd", "err", "BGP neighbor 192.0.2.2 down"),
        LogEvent("2026-12-01T10:30:05Z", "r2", "bgpd", "err", "BGP neighbor 192.0.2.1 down"),
    ]
    classified, _, _ = classify_events(evs)
    ch = [changes.ChangeEvent("git", "deadbeef", "r1", "2026-12-01T10:22:00Z", "ops", "BGP policy edit")]
    res = correlate.correlate_entities(classified, changes=ch)
    assert res["incidents"]
    assert res["incidents"][0]["correlated_changes"][0]["change_id"] == "deadbeef"
    assert res["correlated_changes"][0]["change_id"] == "deadbeef"

    md = reports.to_markdown_site({"site_id": "LAB", "correlated_changes": res["correlated_changes"]})
    assert "Correlated Changes" in md and "deadbeef" in md
    html_doc = reports.to_html_site({"site_id": "LAB", "correlated_changes": res["correlated_changes"]})
    assert "Correlated Changes" in html_doc and "deadbeef" in html_doc
