"""Tests for strictly read-only live diagnostic probing (Milestone 3)."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from ai_log_analyzer import live_probe
from ai_log_analyzer.adapters.network_tool import CommandResult
from ai_log_analyzer.mcp_server import server as mcp_server
from ai_log_analyzer.sources.base import SourceError
from ai_log_analyzer.state_store import open_db
from ai_log_analyzer.triage_worker import StreamingTriageWorker, TriageConfig


@pytest.mark.parametrize(
    "vendor,cmd",
    [
        ("cisco_ios", "show bgp summary"),
        ("arista_eos", "show interfaces counters errors"),
        ("fortinet_fortios", "get router info bgp summary"),
        ("paloalto_panos", "show high-availability state"),
        ("juniper_junos", "show ospf neighbor"),
    ],
)
def test_allowlisted_readonly_commands_pass(vendor, cmd):
    assert live_probe.validate_readonly_command(cmd, vendor=vendor) == cmd


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "configure terminal",
        "commit",
        "delete system syslog",
        "reload",
        "clear ip bgp *",
        "debug ip bgp",
        "set system host-name evil",
        "unset all",
        "show bgp summary; reload",
        "show bgp summary | tee /tmp/x",
        "show bgp summary && id",
        "show bgp summary $(whoami)",
        "show running-config",
    ],
)
def test_forbidden_and_non_allowlisted_commands_rejected(bad_cmd):
    with pytest.raises(live_probe.UnsafeProbeCommandError):
        live_probe.validate_readonly_command(bad_cmd, vendor="cisco_ios")


def test_fail_closed_when_live_probe_disabled(monkeypatch):
    monkeypatch.delenv("NETLOG_LIVE_PROBE_ENABLED", raising=False)
    ver = live_probe.verify_incident_hypothesis("core-01", "BGP peer down", vendor="cisco_ios")
    assert ver["ok"] is False
    assert ver["verdict"] == "inconclusive"
    assert "disabled" in ver["error"]


def test_ssrf_blocks_metadata_and_loopback_mcp_url(monkeypatch):
    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    monkeypatch.delenv("NETLOG_ALLOW_PRIVATE_OUTBOUND", raising=False)

    monkeypatch.setenv("NETLOG_LIVE_PROBE_MCP_URL", "http://169.254.169.254/latest/meta-data")
    with pytest.raises(SourceError):
        live_probe.run_read_only_probe("core-01", "show bgp summary")

    monkeypatch.setenv("NETLOG_LIVE_PROBE_MCP_URL", "http://127.0.0.1:8080/probe")
    with pytest.raises(SourceError):
        live_probe.run_read_only_probe("core-01", "show bgp summary")


def test_verify_incident_hypothesis_confirmed_and_refuted(monkeypatch):
    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    monkeypatch.delenv("NETLOG_LIVE_PROBE_MCP_URL", raising=False)

    incident: dict = {"id": "inc-1"}
    with patch("ai_log_analyzer.live_probe.network_tool.run_command") as mock_run:
        mock_run.return_value = CommandResult(
            ok=True,
            hostname="core-01",
            command="show bgp summary",
            output="Neighbor 198.51.100.2 AS 65002 State Idle (Admin/Hold)",
        )
        ver = live_probe.verify_incident_hypothesis(
            "core-01",
            "BGP hold timer expired",
            vendor="cisco_ios",
            incident=incident,
        )
    assert ver["ok"] is True
    assert ver["verdict"] == "confirmed"
    assert incident["live_verification"] == ver

    with patch("ai_log_analyzer.live_probe.network_tool.run_command") as mock_run:
        mock_run.return_value = CommandResult(
            ok=True,
            hostname="core-01",
            command="show bgp summary",
            output="Neighbor 198.51.100.2 AS 65002 State Established PfxRcd 120",
        )
        ver_ref = live_probe.verify_incident_hypothesis("core-01", "BGP peer down", vendor="cisco_ios")
    assert ver_ref["verdict"] == "refuted"


def test_remote_mcp_probe_uses_guarded_session(monkeypatch):
    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    monkeypatch.setenv("NETLOG_LIVE_PROBE_MCP_URL", "https://198.51.100.10/probe")
    fake_resp = MagicMock()
    fake_resp.headers = {"Content-Type": "application/json"}
    fake_resp.json.return_value = {"output": "HA state: split-brain detected"}
    fake_resp.raise_for_status.return_value = None

    fake_sess = MagicMock()
    fake_sess.post.return_value = fake_resp
    fake_sess.__enter__.return_value = fake_sess
    fake_sess.__exit__.return_value = False

    with (
        patch("ai_log_analyzer.live_probe.validate_outbound_url", return_value="https://198.51.100.10/probe"),
        patch("ai_log_analyzer.live_probe.guarded_session", return_value=fake_sess),
    ):
        ver = live_probe.verify_incident_hypothesis("pa-fw-01", "HA split-brain", vendor="paloalto_panos")
    assert ver["ok"] is True
    assert ver["verdict"] == "confirmed"
    assert ver["command"] == "show high-availability state"


def test_triage_worker_opt_in_live_probe_attachment(tmp_path, monkeypatch):
    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    monkeypatch.delenv("NETLOG_LIVE_PROBE_MCP_URL", raising=False)
    db = open_db(str(tmp_path / "triage.db"))
    worker = StreamingTriageWorker(db, sinks=[], config=TriageConfig(verify_with_live_probe=True))
    candidate = {
        "kind": "group",
        "severity": "critical",
        "category": "routing",
        "description": "BGP hold timer expired",
        "summary": "BGP hold timer expired on core-01",
        "root_device": "core-01",
        "layer": "routing",
        "interface": None,
        "devices": ["core-01"],
        "count": 1,
        "messages": ["core-01: %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down Hold Timer Expired"],
        "vendor": "cisco_ios",
        "confidence": 0.9,
        "suppressed": 0,
        "latest": 1.0,
    }
    with patch("ai_log_analyzer.live_probe.network_tool.run_command") as mock_run:
        mock_run.return_value = CommandResult(
            ok=True,
            hostname="core-01",
            command="show bgp summary",
            output="198.51.100.2 Idle",
        )
        payload = worker._payload(candidate)
    assert "Live verification" in payload.attachments
    assert "confirmed" in payload.attachments["Live verification"]


def test_mcp_server_exposes_verify_incident_hypothesis(monkeypatch):
    monkeypatch.delenv("NETLOG_LIVE_PROBE_ENABLED", raising=False)
    mcp = mcp_server._build_server()
    tools = getattr(mcp, "_tool_manager", None)
    assert tools is not None
    tool_names = set(tools._tools.keys())
    assert "verify_incident_hypothesis" in tool_names

    fn = tools._tools["verify_incident_hypothesis"].fn
    res = fn(device="core-01", hypothesis="BGP down", vendor="cisco_ios", command="configure terminal")
    assert res["ok"] is False
    assert "forbidden" in res["error"]
