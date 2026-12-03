"""Tests for bidirectional ChatOps (Slack & Microsoft Teams)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import urllib.parse
from unittest.mock import patch

import pytest

from ai_log_analyzer.state_store import open_db
from ai_log_analyzer.web.app import create_app


@pytest.fixture()
def chatops_env(tmp_path, monkeypatch):
    db_path = tmp_path / "state.db"
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(db_path))
    monkeypatch.setenv("NETLOG_SLACK_SIGNING_SECRET", "slack-test-secret-key")
    monkeypatch.setenv("NETLOG_TEAMS_HMAC_SECRET", "teams-test-secret-key")
    monkeypatch.delenv("SERVICENOW_URL", raising=False)
    monkeypatch.delenv("SNOW_URL", raising=False)
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client(), open_db(str(db_path))


def _slack_sig(secret: str, ts: str, body: bytes) -> str:
    base = f"v0:{ts}:{body.decode('utf-8')}".encode()
    return "v0=" + hmac.new(secret.encode("utf-8"), base, hashlib.sha256).hexdigest()


def _teams_hmac(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).digest()
    return "HMAC " + base64.b64encode(digest).decode("ascii")


def test_fail_closed_when_secrets_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(tmp_path / "state.db"))
    monkeypatch.delenv("NETLOG_SLACK_SIGNING_SECRET", raising=False)
    monkeypatch.delenv("NETLOG_TEAMS_HMAC_SECRET", raising=False)
    client = create_app().test_client()

    r_slack = client.post("/api/chatops/slack/interactions", json={"action": "acknowledge"})
    assert r_slack.status_code == 503

    r_teams = client.post("/api/chatops/teams/interactions", json={"action": "acknowledge"})
    assert r_teams.status_code == 503


def test_slack_invalid_and_expired_signatures_return_401(chatops_env):
    client, db = chatops_env
    payload = json.dumps({"actions": [{"action_id": "acknowledge", "value": "INC-1"}]}).encode()

    # Invalid signature
    now_ts = str(int(time.time()))
    r_bad = client.post(
        "/api/chatops/slack/interactions",
        data=payload,
        content_type="application/json",
        headers={"X-Slack-Request-Timestamp": now_ts, "X-Slack-Signature": "v0=deadbeef"},
    )
    assert r_bad.status_code == 401

    # Expired timestamp (> 300s)
    old_ts = str(int(time.time()) - 600)
    r_old = client.post(
        "/api/chatops/slack/interactions",
        data=payload,
        content_type="application/json",
        headers={
            "X-Slack-Request-Timestamp": old_ts,
            "X-Slack-Signature": _slack_sig("slack-test-secret-key", old_ts, payload),
        },
    )
    assert r_old.status_code == 401

    rows = db.conn().execute("SELECT action, outcome FROM audit_log").fetchall()
    assert any(r[0] == "chatops.auth_failed" and r[1] == "denied" for r in rows)


def test_teams_invalid_signature_returns_401(chatops_env):
    client, _ = chatops_env
    body = json.dumps({"action": "acknowledge", "incident_id": "INC-1"}).encode()
    r = client.post(
        "/api/chatops/teams/interactions",
        data=body,
        content_type="application/json",
        headers={"Authorization": "HMAC invalid=="},
    )
    assert r.status_code == 401


def test_slack_acknowledge_and_blast_radius_and_audit(chatops_env):
    client, db = chatops_env
    ts = str(int(time.time()))

    # Form-encoded Slack Block Kit payload for acknowledge
    ack_obj = {
        "user": {"username": "noc-alice"},
        "actions": [{"action_id": "acknowledge", "value": json.dumps({"incident_id": "INC-42"})}],
    }
    raw_form = urllib.parse.urlencode({"payload": json.dumps(ack_obj)}).encode()
    r_ack = client.post(
        "/api/chatops/slack/interactions",
        data=raw_form,
        content_type="application/x-www-form-urlencoded",
        headers={
            "X-Slack-Request-Timestamp": ts,
            "X-Slack-Signature": _slack_sig("slack-test-secret-key", ts, raw_form),
        },
    )
    assert r_ack.status_code == 200
    data = r_ack.get_json()
    assert data["blocks"][0]["type"] == "section"
    assert data["result"]["persisted"] is True
    stored = db.kv_get_all("chatops_ack")["INC-42"]
    assert stored["acknowledged"] is True
    assert stored["acknowledged_by"] == "noc-alice"

    # Blast radius with topology manifest links
    br_obj = {
        "user": {"username": "noc-alice"},
        "actions": [
            {
                "action_id": "blast_radius",
                "value": json.dumps(
                    {
                        "incident_id": "INC-42",
                        "devices": ["spine-01"],
                        "topology": {
                            "links": [
                                {"src": "spine-01", "dst": "leaf-01"},
                                {"src": "spine-01", "dst": "leaf-02"},
                                {"src": "leaf-02", "dst": "edge-01"},
                            ]
                        },
                    }
                ),
            }
        ],
    }
    raw_br = json.dumps(br_obj).encode()
    r_br = client.post(
        "/api/chatops/slack/interactions",
        data=raw_br,
        content_type="application/json",
        headers={
            "X-Slack-Request-Timestamp": ts,
            "X-Slack-Signature": _slack_sig("slack-test-secret-key", ts, raw_br),
        },
    )
    assert r_br.status_code == 200
    br_details = r_br.get_json()["result"]["details"]
    assert br_details["one_hop_neighbors"] == ["leaf-01", "leaf-02"]

    actions = [r[0] for r in db.conn().execute("SELECT action FROM audit_log").fetchall()]
    assert "chatops.acknowledge" in actions
    assert "chatops.blast_radius" in actions


def test_teams_deep_triage_and_open_itsm(chatops_env, monkeypatch):
    client, db = chatops_env

    triage_body = json.dumps(
        {
            "from": {"name": "OnCall Bob"},
            "value": {
                "action": "deep_triage",
                "incident_id": "INC-77",
                "devices": ["core-01"],
                "generated_at": "2026-10-20T12:10:00Z",
                "changes": [
                    {
                        "source": "netbox",
                        "change_id": "nb-77",
                        "device": "core-01",
                        "timestamp": "2026-10-20T12:05:00Z",
                        "author": "netops",
                        "summary": "BGP route-map update",
                    }
                ],
            },
        }
    ).encode()
    r_triage = client.post(
        "/api/chatops/teams/interactions",
        data=triage_body,
        content_type="application/json",
        headers={"Authorization": _teams_hmac("teams-test-secret-key", triage_body)},
    )
    assert r_triage.status_code == 200
    triage_json = r_triage.get_json()
    assert triage_json["type"] == "message"
    assert triage_json["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert triage_json["result"]["details"]["correlated_changes"][0]["change_id"] == "nb-77"

    # open_itsm with mocked ServiceNowITSMClient
    monkeypatch.setenv("SERVICENOW_URL", "https://snow.example.com")
    monkeypatch.setenv("SERVICENOW_USER", "svc")
    monkeypatch.setenv("SERVICENOW_PASSWORD", "pw")
    itsm_body = json.dumps(
        {
            "from": {"name": "OnCall Bob"},
            "value": {
                "action": "open_itsm",
                "incident_id": "INC-77",
                "site": "dc1",
                "root_device": "core-01",
            },
        }
    ).encode()
    with patch("ai_log_analyzer.itsm.ServiceNowITSMClient.upsert_incident") as mock_upsert:
        mock_upsert.return_value = {"action": "created", "number": "INC0099999", "sys_id": "abc"}
        r_itsm = client.post(
            "/api/chatops/teams/interactions",
            data=itsm_body,
            content_type="application/json",
            headers={"Authorization": _teams_hmac("teams-test-secret-key", itsm_body)},
        )
    assert r_itsm.status_code == 200
    assert r_itsm.get_json()["result"]["details"]["number"] == "INC0099999"

    actions = [r[0] for r in db.conn().execute("SELECT action FROM audit_log").fetchall()]
    assert "chatops.deep_triage" in actions
    assert "chatops.open_itsm" in actions
