"""Phase 4 end-to-end API & Web UI wiring tests for Phases 1-3."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

import ai_log_analyzer.web.app as web_app
from ai_log_analyzer import live_probe, log_archive, metrics
from ai_log_analyzer.state_store import open_db
from ai_log_analyzer.web.app import create_app

pytestmark = pytest.mark.unit

VIEW_TOK = "viewer-phase4-0123456789"
OPER_TOK = "oper-phase4-0123456789ab"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def dev_client(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.delenv("AI_LOG_ANALYZER_VIEWER_TOKENS", raising=False)
    monkeypatch.delenv("AI_LOG_ANALYZER_OPERATOR_TOKENS", raising=False)
    monkeypatch.delenv("AI_LOG_ANALYZER_ADMIN_TOKENS", raising=False)
    monkeypatch.delenv("AI_LOG_ANALYZER_REQUIRE_AUTH", raising=False)
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


@pytest.fixture
def rbac_client(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.setenv("AI_LOG_ANALYZER_VIEWER_TOKENS", f"vera:{VIEW_TOK}")
    monkeypatch.setenv("AI_LOG_ANALYZER_OPERATOR_TOKENS", f"otto:{OPER_TOK}")
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


# ── GET /api/archive/query ───────────────────────────────────────────────────


def test_archive_query_fail_closed_when_disabled(dev_client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETLOG_ARCHIVE_BACKEND", raising=False)
    monkeypatch.delenv("NETLOG_ARCHIVE_DIR", raising=False)
    resp = dev_client.get("/api/archive/query")
    assert resp.status_code == 503
    body = resp.get_json()
    assert body["ok"] is False
    assert "disabled" in body["error"].lower()


def test_archive_query_rbac_enforced(rbac_client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETLOG_ARCHIVE_BACKEND", raising=False)
    assert rbac_client.get("/api/archive/query").status_code == 401
    # Viewer reaches the fail-closed check (503 rather than 401/403).
    assert rbac_client.get("/api/archive/query", headers=_auth(VIEW_TOK)).status_code == 503


def test_archive_query_returns_scrubbed_parquet_events(
    dev_client,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("duckdb")
    archive_dir = tmp_path / "archive"
    monkeypatch.setenv("NETLOG_ARCHIVE_BACKEND", "parquet")
    monkeypatch.setenv("NETLOG_ARCHIVE_DIR", str(archive_dir))

    written = log_archive.append_events(
        [
            {
                "timestamp": "2026-10-14T12:00:00+00:00",
                "hostname": "lab-leaf-01",
                "appname": "bgpd",
                "severity_raw": "high",
                "message": "BGP peer 198.51.100.1 down password=supersecretvalue123",
                "vendor": "frr",
                "event_type": "bgp_peer_down",
            },
            {
                "timestamp": "2026-10-14T12:01:00+00:00",
                "hostname": "lab-leaf-02",
                "appname": "ospfd",
                "severity_raw": "low",
                "message": "OSPF hello received",
                "vendor": "frr",
                "event_type": "ospf",
            },
        ]
    )
    assert written == 2

    resp = dev_client.get(
        "/api/archive/query?start=2026-10-14T00:00:00%2B00:00"
        "&end=2026-10-15T00:00:00%2B00:00&device=lab-leaf-01&severity=high&limit=10"
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ok"] is True
    assert body["count"] == 1
    assert body["events"][0]["hostname"] == "lab-leaf-01"
    assert "supersecretvalue123" not in body["events"][0]["message"]
    assert "<REDACTED>" in body["events"][0]["message"]


def test_archive_query_rejects_non_integer_limit(
    dev_client,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETLOG_ARCHIVE_BACKEND", "parquet")
    monkeypatch.setenv("NETLOG_ARCHIVE_DIR", str(tmp_path / "archive"))
    resp = dev_client.get("/api/archive/query?limit=notanumber")
    assert resp.status_code == 400


# ── POST /api/remediation/gitops ─────────────────────────────────────────────


def test_remediation_gitops_rbac(rbac_client) -> None:
    payload = {"device": "lab-leaf-01", "vendor": "arista_eos", "action": "drain", "tool": "ansible"}
    assert rbac_client.post("/api/remediation/gitops", json=payload).status_code == 401
    assert rbac_client.post("/api/remediation/gitops", json=payload, headers=_auth(VIEW_TOK)).status_code == 403
    r = rbac_client.post("/api/remediation/gitops", json=payload, headers=_auth(OPER_TOK))
    assert r.status_code == 200
    assert r.get_json()["ok"] is True


@pytest.mark.parametrize("tool", ["ansible", "nornir", "terraform"])
def test_remediation_gitops_generates_validated_bundles(dev_client, tool: str) -> None:
    resp = dev_client.post(
        "/api/remediation/gitops",
        json={
            "device": "lab-leaf-01",
            "vendor": "arista_eos",
            "action": "drain",
            "interface": "Ethernet1",
            "tool": tool,
        },
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ok"] is True
    assert body["validation"]["passed"] is True
    assert body["bundle"]["tool"] == tool
    assert body["bundle"]["template"]
    assert isinstance(body["bundle"]["rollback_plan"], list)
    assert isinstance(body["bundle"]["post_checks"], list)


def test_remediation_gitops_blocks_high_risk_and_allows_audited_override(
    dev_client,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(tmp_path / "state.db"))
    open_db(tmp_path / "state.db")

    risky = {
        "device": "lab-edge-01",
        "vendor": "cisco_ios",
        "action": "custom",
        "commands": ["no ip route 0.0.0.0 0.0.0.0 198.51.100.1"],
        "tool": "terraform",
    }
    blocked = dev_client.post("/api/remediation/gitops", json=risky)
    assert blocked.status_code == 422
    b_json = blocked.get_json()
    assert b_json["ok"] is False
    assert b_json["validation"]["passed"] is False
    assert any(f["rule"] == "default_route_withdrawal" for f in b_json["validation"]["findings"])

    overridden = dev_client.post(
        "/api/remediation/gitops",
        json={**risky, "override_reason": "CHG0099999 approved maintenance window"},
    )
    assert overridden.status_code == 200
    o_json = overridden.get_json()
    assert o_json["ok"] is True
    assert o_json["bundle"]["override_reason"] == "CHG0099999 approved maintenance window"


def test_remediation_gitops_rejects_unknown_tool(dev_client) -> None:
    resp = dev_client.post(
        "/api/remediation/gitops",
        json={"device": "lab-leaf-01", "vendor": "arista_eos", "action": "drain", "tool": "puppet"},
    )
    assert resp.status_code == 400


# ── POST /api/incidents/<incident_id>/verify ─────────────────────────────────


def test_incident_verify_fail_closed_when_disabled(dev_client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETLOG_LIVE_PROBE_ENABLED", raising=False)
    resp = dev_client.post(
        "/api/incidents/INC-101/verify",
        json={"device": "lab-leaf-01", "vendor": "arista_eos", "hypothesis": "BGP peer down"},
    )
    assert resp.status_code == 503
    assert resp.get_json()["ok"] is False


def test_incident_verify_rbac(rbac_client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETLOG_LIVE_PROBE_ENABLED", raising=False)
    payload = {"device": "lab-leaf-01", "vendor": "arista_eos", "hypothesis": "BGP peer down"}
    assert rbac_client.post("/api/incidents/INC-101/verify", json=payload).status_code == 401
    assert (
        rbac_client.post("/api/incidents/INC-101/verify", json=payload, headers=_auth(VIEW_TOK)).status_code
        == 403
    )
    # Operator reaches the fail-closed live probe gate (503).
    assert (
        rbac_client.post("/api/incidents/INC-101/verify", json=payload, headers=_auth(OPER_TOK)).status_code
        == 503
    )


def test_incident_verify_runs_readonly_probe_and_rejects_unsafe_commands(
    dev_client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    metrics.reset()
    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    monkeypatch.delenv("NETLOG_LIVE_PROBE_MCP_URL", raising=False)

    def _fake_run(device: str, command: str, timeout: float = 10.0):
        return SimpleNamespace(
            ok=True,
            output="Neighbor 198.51.100.2 state Idle password=secret-token-xyz",
            error="",
        )

    monkeypatch.setattr(live_probe.network_tool, "run_command", _fake_run)

    ok_resp = dev_client.post(
        "/api/incidents/INC-202/verify",
        json={"device": "lab-leaf-01", "vendor": "arista_eos", "hypothesis": "BGP peer down"},
    )
    assert ok_resp.status_code == 200
    body = ok_resp.get_json()
    assert body["ok"] is True
    ver = body["live_verification"]
    assert ver["verdict"] == "confirmed"
    assert ver["command"] == "show bgp summary"
    assert "secret-token-xyz" not in ver["output"]
    assert "<REDACTED>" in ver["output"]

    unsafe_resp = dev_client.post(
        "/api/incidents/INC-202/verify",
        json={
            "device": "lab-leaf-01",
            "vendor": "arista_eos",
            "command": "configure terminal; reload",
        },
    )
    assert unsafe_resp.status_code == 400

    bad_id = dev_client.post(
        "/api/incidents/bad$id!/verify",
        json={"device": "lab-leaf-01"},
    )
    assert bad_id.status_code == 400


# ── UI wiring contracts ──────────────────────────────────────────────────────


def test_phase4_ui_panels_and_safe_dom_wiring() -> None:
    static = Path(web_app.STATIC_DIR)
    html = (static / "index.html").read_text(encoding="utf-8")
    v2_js = (static / "v2.js").read_text(encoding="utf-8")

    for elem_id in (
        "changes-panel",
        "changes-count",
        "changes-list",
        "gitops-tool-select",
        "gitops-override-input",
        "gitops-gate-btn",
        "gitops-gate-out",
    ):
        assert f'id="{elem_id}"' in html, f"missing id={elem_id!r} in index.html"

    for symbol in ("renderCorrelatedChanges", "runGitOpsGate", "/api/remediation/gitops", "/verify"):
        assert symbol in v2_js, f"missing {symbol!r} in v2.js"

    assert "innerHTML" not in v2_js
    assert "insertAdjacentHTML" not in v2_js
    assert "document.write" not in v2_js
