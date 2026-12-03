"""Tests for v3.1 verify_pack, maintenance windows, feedback memory loop, Web API /api/v2/*, CLI, and MCP."""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import ai_log_analyzer.web.app as web_app
from ai_log_analyzer import live_probe, maintenance, memory, suppression, verify_pack
from ai_log_analyzer.adapters.file import parse_lines
from ai_log_analyzer.analyzer import analyze
from ai_log_analyzer.web.app import create_app

pytestmark = pytest.mark.unit

VIEW_TOK = "viewer-v31-token-0123456789"
OPER_TOK = "oper-v31-token-0123456789ab"


def _h(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


# ── Closed-Loop Read-Only Verification Pack ──────────────────────────────────


@pytest.mark.parametrize("vendor,expected_substr", [
    ("cisco_ios", "show ip bgp neighbors 198.51.100.2"),
    ("arista_eos", "show ip bgp neighbors 198.51.100.2"),
    ("juniper_junos", "show bgp neighbor 198.51.100.2"),
    ("fortinet_fortios", "get router info bgp neighbors 198.51.100.2"),
    ("paloalto_panos", "show routing protocol bgp peer"),
])
def test_verify_pack_prefills_real_entities_and_is_allowlisted(vendor: str, expected_substr: str) -> None:
    pack = verify_pack.build_verification_pack(
        category="routing",
        root_cause="BGP peer down",
        vendor=vendor,
        device="edge-01",
        peer_ip="198.51.100.2",
        interface="Ethernet1",
        vrf="PROD",
    )
    cmds = [c.command for c in pack.commands]
    assert any(expected_substr in c for c in cmds)
    assert all("<ip>" not in c and "<interface>" not in c for c in cmds)
    assert all(c.allowlisted for c in pack.commands)
    assert all(c.expected_healthy and c.expected_unhealthy for c in pack.commands)


def test_verify_pack_execution_fail_closed_and_live_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    pack = verify_pack.build_verification_pack(
        category="routing",
        root_cause="BGP peer down",
        vendor="arista_eos",
        device="eos-leaf1",
        peer_ip="198.51.100.2",
    )
    monkeypatch.delenv("NETLOG_LIVE_PROBE_ENABLED", raising=False)
    off = verify_pack.execute_verification_pack(pack)
    assert off["ok"] is False and off["executed"] is False

    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    monkeypatch.delenv("NETLOG_LIVE_PROBE_MCP_URL", raising=False)
    monkeypatch.setattr(
        live_probe.network_tool,
        "run_command",
        lambda dev, cmd, timeout=10.0: SimpleNamespace(ok=True, output="BGP state is Established", error=""),
    )
    on = verify_pack.execute_verification_pack(pack)
    assert on["ok"] is True and on["executed"] is True
    assert len(on["results"]) == len(pack.commands)


def test_analyze_attaches_entity_filled_verification_packs() -> None:
    lines = [
        "Oct 22 10:15:01 eos-leaf1 Bgp: %BGP-5-ADJCHANGE: peer 198.51.100.2 (VRF default AS 65100) "
        "old state Established event HoldTimerExpired new state Idle",
    ]
    res = analyze(parse_lines(lines), use_llm=False).to_dict()
    assert res["verification_packs"]
    first = res["verification_packs"][0]
    assert first["vendor"] == "arista_eos"
    assert any("198.51.100.2" in c["command"] for c in first["commands"])


# ── Maintenance Window Awareness ─────────────────────────────────────────────


def test_maintenance_window_tags_and_demotes_planned_events(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mw_file = tmp_path / "maintenance.json"
    monkeypatch.setenv("NETLOG_MAINTENANCE_FILE", str(mw_file))
    store = maintenance.get_maintenance_store()
    assert store is not None
    win = maintenance.MaintenanceWindow.from_dict({
        "ticket_id": "CHG0012345",
        "start_utc": "2026-10-22T10:00:00Z",
        "end_utc": "2026-10-22T11:00:00Z",
        "devices": ["core-r1"],
        "reason": "Scheduled linecard upgrade",
    })
    store.add(win)

    lines = [
        "2026-10-22T10:15:01Z core-r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down Hold Timer Expired",
        "2026-10-22T10:15:02Z core-r2 %BGP-5-ADJCHANGE: neighbor 198.51.100.3 Down Hold Timer Expired",
    ]
    res_obj = analyze(parse_lines(lines), use_llm=False)
    result = res_obj.to_dict()
    assert result["maintenance"]["matched_events"] == 1
    assert result["maintenance"]["tickets"] == ["CHG0012345"]

    # core-r1 was demoted to info and tagged; core-r2 remains an active action item!
    r1_obj = next(e for e in res_obj.classified_events if e.hostname == "core-r1")
    assert r1_obj.attrs["planned_maintenance"] == "true"
    assert r1_obj.attrs["maintenance_ticket"] == "CHG0012345"
    r1_ev = next(e for e in result["classified_events"] if e["hostname"] == "core-r1")
    assert r1_ev["severity"] == "info"
    assert r1_ev["planned_maintenance"] is True
    assert r1_ev["maintenance_ticket"] == "CHG0012345"
    assert all("core-r1" not in item["devices"] for item in result["action_items"])
    assert any("core-r2" in item["devices"] for item in result["action_items"])


# ── Engineer Feedback Loop + Memory Recall + Scoped Suppression ──────────────


def test_feedback_confirmed_rca_recalls_resolution_and_noise_suppresses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inc_file = tmp_path / "incidents.jsonl"
    sup_file = tmp_path / "suppression.json"
    monkeypatch.setenv("AI_LOG_ANALYZER_INCIDENT_STORE", str(inc_file))
    monkeypatch.setenv("NETLOG_SUPPRESSION_RULES_FILE", str(sup_file))

    line = "2026-10-22T10:15:01Z core-r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down Hold Timer Expired"
    r1 = analyze(parse_lines([line]), use_llm=False).to_dict()
    desc = r1["action_items"][0]["description"]

    fb = memory.submit_engineer_feedback(
        feedback_type="confirmed_rca",
        description=desc,
        resolution_note="Replaced degraded SFP+ optic on Te1/0/1",
        ticket_id="INC0045123",
        devices=["core-r1"],
        actor="netops-alice",
    )
    assert fb["ok"] is True
    assert fb["recurrence"] is not None
    assert "Previously seen" in fb["recurrence"]["banner"]
    assert "INC0045123" in fb["recurrence"]["banner"]

    # Subsequent analysis automatically surfaces the resolution banner in recurrence!
    r2 = analyze(parse_lines([line]), use_llm=False).to_dict()
    rec = r2["action_items"][0]["recurrence"]
    assert "Previously seen" in rec["banner"]
    assert "Replaced degraded SFP+ optic on Te1/0/1" in rec["banner"]
    assert "INC0045123" in rec["banner"]

    # Marking known_noise with create_suppression creates a scoped suppression rule.
    noise = memory.submit_engineer_feedback(
        feedback_type="known_noise",
        description=desc,
        devices=["core-r1"],
        resolution_note="Lab test peer intentionally bouncing",
        create_suppression=True,
        actor="netops-alice",
    )
    assert noise["suppression_rule"] is not None
    rule = suppression.is_noise_suppressed(desc, devices=["core-r1"])
    assert rule is not None
    r3 = analyze(parse_lines([line]), use_llm=False).to_dict()
    assert r3["action_items"][0]["suppressed_by"] == rule.rule_id


# ── Web API /api/v2/* Blueprint RBAC & End-to-End ────────────────────────────


def test_api_v2_routes_enforce_rbac_and_work_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.setenv("AI_LOG_ANALYZER_VIEWER_TOKENS", f"vera:{VIEW_TOK}")
    monkeypatch.setenv("AI_LOG_ANALYZER_OPERATOR_TOKENS", f"otto:{OPER_TOK}")
    monkeypatch.setenv("NETLOG_MAINTENANCE_FILE", str(tmp_path / "mw.json"))
    monkeypatch.setenv("AI_LOG_ANALYZER_INCIDENT_STORE", str(tmp_path / "inc.jsonl"))
    monkeypatch.delenv("NETLOG_LIVE_PROBE_ENABLED", raising=False)

    client = create_app().test_client()

    # 1. /api/v2/triage/bundle: 401 anon, 403 viewer, 200 operator
    bundle_payload = {"text": "------------------ show ip bgp summary ------------------\n198.51.100.2 4 65100 1 1 0 0 0 00:01:00 Idle\n"}
    assert client.post("/api/v2/triage/bundle", json=bundle_payload).status_code == 401
    assert client.post("/api/v2/triage/bundle", json=bundle_payload, headers=_h(VIEW_TOK)).status_code == 403
    rb = client.post("/api/v2/triage/bundle", json=bundle_payload, headers=_h(OPER_TOK))
    assert rb.status_code == 200
    assert rb.get_json()["ok"] is True

    # 2. /api/v2/changes/config-diff
    diff_payload = {
        "before": "router bgp 65001\n neighbor 198.51.100.2 remote-as 65100\n",
        "after": "router bgp 65001\n neighbor 198.51.100.2 remote-as 65100\n neighbor 198.51.100.2 shutdown\n",
        "incident_log": "Oct 22 10:15:01 r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down",
    }
    rc = client.post("/api/v2/changes/config-diff", json=diff_payload, headers=_h(OPER_TOK))
    assert rc.status_code == 200
    assert rc.get_json()["probable_triggering_change"]["kind"] == "bgp"

    # 3. /api/v2/incidents/mtti (viewer allowed)
    rm = client.post("/api/v2/incidents/mtti", json={"log_text": "", "device": "r1"}, headers=_h(VIEW_TOK))
    assert rm.status_code == 200
    assert rm.get_json()["verdict"] == "NETWORK_CLEAN"

    # 4. /api/v2/incidents/verify-pack (generate=200, execute=True fails closed 503)
    rv = client.post(
        "/api/v2/incidents/verify-pack",
        json={"category": "routing", "vendor": "cisco_ios", "device": "r1", "peer_ip": "198.51.100.2"},
        headers=_h(OPER_TOK),
    )
    assert rv.status_code == 200
    assert rv.get_json()["verification_pack"]["commands"]
    rv_exec = client.post(
        "/api/v2/incidents/verify-pack",
        json={"category": "routing", "vendor": "cisco_ios", "device": "r1", "peer_ip": "198.51.100.2", "execute": True},
        headers=_h(OPER_TOK),
    )
    assert rv_exec.status_code == 503

    # 5. /api/v2/incidents/feedback
    rf = client.post(
        "/api/v2/incidents/feedback",
        json={"feedback_type": "confirmed_rca", "description": "BGP peer down", "resolution_note": "Fixed MTU", "ticket_id": "INC001"},
        headers=_h(OPER_TOK),
    )
    assert rf.status_code == 200 and rf.get_json()["ok"] is True

    # 6. /api/v2/maintenance CRUD
    rmw_add = client.post(
        "/api/v2/maintenance",
        json={"ticket_id": "CHG0099", "start_utc": "2026-10-22T10:00:00Z", "end_utc": "2026-10-22T12:00:00Z", "devices": ["r1"]},
        headers=_h(OPER_TOK),
    )
    assert rmw_add.status_code == 201
    wid = rmw_add.get_json()["window"]["window_id"]
    rmw_list = client.get("/api/v2/maintenance", headers=_h(VIEW_TOK))
    assert rmw_list.status_code == 200 and len(rmw_list.get_json()["windows"]) == 1
    assert client.delete(f"/api/v2/maintenance/{wid}", headers=_h(OPER_TOK)).status_code == 200


# ── CLI & MCP Registration Smoke Tests ───────────────────────────────────────


def test_cli_help_lists_v31_subcommands() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "ai_log_analyzer.cli", "--help"],
        capture_output=True,
        text=True,
        check=True,
    )
    for sub in ("triage-bundle", "config-diff", "mtti", "feedback", "maintenance"):
        assert sub in proc.stdout


def test_mcp_v31_tools_callable() -> None:
    pytest.importorskip("mcp")
    from ai_log_analyzer.mcp_server.server import _build_server

    srv = _build_server()
    r1 = asyncio.run(srv.call_tool("triage_support_bundle", {
        "bundle_text": "------------------ show ip bgp summary ------------------\n198.51.100.2 4 65100 1 1 0 0 0 00:01:00 Idle\n",
    }))
    assert r1.is_error is False and (r1.structured_content or {}).get("ok") is True

    r2 = asyncio.run(srv.call_tool("correlate_config_diff", {
        "before_config": "router bgp 65001\n neighbor 198.51.100.2 remote-as 65100\n",
        "after_config": "router bgp 65001\n neighbor 198.51.100.2 remote-as 65100\n neighbor 198.51.100.2 shutdown\n",
        "incident_log": "Oct 22 10:15:01 r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down",
    }))
    assert r2.is_error is False and (r2.structured_content or {}).get("ok") is True

    r3 = asyncio.run(srv.call_tool("generate_mtti_proof", {"device": "r1"}))
    assert r3.is_error is False and (r3.structured_content or {}).get("verdict") == "NETWORK_CLEAN"

    r4 = asyncio.run(srv.call_tool("get_verification_pack", {
        "category": "routing",
        "vendor": "juniper_junos",
        "device": "mx-1",
        "peer_ip": "198.51.100.2",
    }))
    assert r4.is_error is False and (r4.structured_content or {}).get("ok") is True


def test_cli_subcommands_execute_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bfile = tmp_path / "tech.txt"
    bfile.write_text("------------------ show ip bgp summary ------------------\n198.51.100.2 4 65100 1 1 0 0 0 00:01:00 Idle\n", encoding="utf-8")
    p1 = subprocess.run(
        [sys.executable, "-m", "ai_log_analyzer.cli", "triage-bundle", str(bfile), "--format", "json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p1.stdout)["top_anomalies"]

    before_f = tmp_path / "before.cfg"
    after_f = tmp_path / "after.cfg"
    before_f.write_text("interface Eth1\n no shutdown\n", encoding="utf-8")
    after_f.write_text("interface Eth1\n shutdown\n", encoding="utf-8")
    p2 = subprocess.run(
        [sys.executable, "-m", "ai_log_analyzer.cli", "config-diff", "--before", str(before_f), "--after", str(after_f), "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p2.stdout)["total_changed_blocks"] == 1

    log_f = tmp_path / "clean.log"
    log_f.write_text("2026-10-22T10:00:01Z r1 rpd[10]: BGP peer 198.51.100.2 changed state to Established\n", encoding="utf-8")
    p3 = subprocess.run(
        [sys.executable, "-m", "ai_log_analyzer.cli", "mtti", "--file", str(log_f), "--json"],
        capture_output=True, text=True, check=True,
    )
    assert json.loads(p3.stdout)["verdict"] == "NETWORK_CLEAN"
