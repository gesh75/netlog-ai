"""Tests for OTLP/HTTP JSON receiver and Cloud/SASE log connectors."""
from __future__ import annotations

import json

import pytest

from ai_log_analyzer.sources import SourceConfig, registry
from ai_log_analyzer.sources.cloud_sase import (
    normalize_aws_flow_logs,
    normalize_azure_nsg_flow_logs,
    normalize_cloudflare_logpush,
    normalize_zscaler_nss,
)
from ai_log_analyzer.sources.manager import _register_builtin_sources
from ai_log_analyzer.sources.otlp import get_otlp_buffer
from ai_log_analyzer.state_store import open_db
from ai_log_analyzer.web.app import create_app


@pytest.fixture()
def otlp_client(tmp_path, monkeypatch):
    get_otlp_buffer().clear()
    db_path = tmp_path / "state.db"
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(db_path))
    monkeypatch.setenv("NETLOG_OTLP_ENABLED", "1")
    monkeypatch.setenv("NETLOG_OTLP_TOKEN", "otlp-secret-token")
    monkeypatch.setenv("NETLOG_OTLP_MAX_BYTES", "4096")
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client(), open_db(str(db_path))


def _sample_otlp_payload() -> dict:
    return {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {"key": "host.name", "value": {"stringValue": "edge-fw-01"}},
                        {"key": "service.name", "value": {"stringValue": "bgpd"}},
                    ]
                },
                "scopeLogs": [
                    {
                        "logRecords": [
                            {
                                "timeUnixNano": "1760961600000000000",
                                "severityNumber": 17,
                                "severityText": "ERROR",
                                "body": {"stringValue": "BGP neighbor 198.51.100.2 Down Hold Timer Expired"},
                            }
                        ]
                    }
                ],
            }
        ]
    }


def test_otlp_disabled_returns_503(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(tmp_path / "state.db"))
    monkeypatch.delenv("NETLOG_OTLP_ENABLED", raising=False)
    client = create_app().test_client()
    r = client.post("/v1/logs", json=_sample_otlp_payload())
    assert r.status_code == 503


def test_otlp_auth_size_limit_and_ingest(otlp_client):
    client, db = otlp_client
    payload = _sample_otlp_payload()

    # Missing/wrong token -> 401
    r_no_auth = client.post("/v1/logs", json=payload)
    assert r_no_auth.status_code == 401
    r_bad_auth = client.post("/v1/logs", json=payload, headers={"Authorization": "Bearer wrong"})
    assert r_bad_auth.status_code == 401

    # Oversize -> 413 + backpressure recorded
    big_body = json.dumps({"resourceLogs": [], "pad": "x" * 5000})
    r_big = client.post(
        "/v1/logs",
        data=big_body,
        content_type="application/json",
        headers={"Authorization": "Bearer otlp-secret-token"},
    )
    assert r_big.status_code == 413
    bp = db.backpressure_status()
    assert bp["total_drops"] >= 1

    # Valid ingest -> 200 and retrievable via OTLPSource
    r_ok = client.post(
        "/v1/logs",
        json=payload,
        headers={"Authorization": "Bearer otlp-secret-token"},
    )
    assert r_ok.status_code == 200
    assert r_ok.get_json()["accepted"] == 1

    _register_builtin_sources()
    src = registry.create(SourceConfig(id="otlp-main", type="otlp", url=""))
    events = src.fetch(limit=10)
    assert len(events) == 1
    assert events[0].hostname == "edge-fw-01"
    assert events[0].severity_raw == "err"
    assert "Hold Timer Expired" in events[0].message


def test_azure_nsg_flow_logs_normalization():
    azure_payload = {
        "records": [
            {
                "time": "2026-10-20T12:00:00Z",
                "resourceId": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg-edge-01",
                "properties": {
                    "flows": [
                        {
                            "rule": "DenyAllInbound",
                            "flows": [
                                {
                                    "mac": "000D3A000001",
                                    "flowTuples": [
                                        "1760961600,198.51.100.10,192.0.2.20,54321,443,T,I,D,B,,,,",
                                        "1760961601,192.0.2.20,198.51.100.10,443,54321,T,O,A,B,,,,",
                                    ],
                                }
                            ],
                        }
                    ]
                },
            }
        ]
    }
    events = normalize_azure_nsg_flow_logs(azure_payload)
    assert len(events) == 2
    assert events[0].hostname == "nsg-edge-01"
    assert events[0].severity_raw == "warning"
    assert "DENY" in events[0].message
    assert events[1].severity_raw == "info"
    assert "ALLOW" in events[1].message


def test_aws_vpc_and_tgw_flow_logs_normalization():
    text = (
        "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n"
        "2 123456789012 eni-0abc1234 198.51.100.5 192.0.2.10 44312 22 6 10 800 1760961600 1760961660 REJECT OK\n"
    )
    events = normalize_aws_flow_logs(text)
    assert len(events) == 1
    assert events[0].hostname == "eni-0abc1234"
    assert events[0].severity_raw == "warning"
    assert "REJECT" in events[0].message

    tgw_json = {
        "records": [
            {
                "tgw-id": "tgw-0999",
                "srcaddr": "198.51.100.1",
                "dstaddr": "192.0.2.2",
                "srcport": 500,
                "dstport": 500,
                "action": "ACCEPT",
                "start": 1760961600,
            }
        ]
    }
    tgw_events = normalize_aws_flow_logs(tgw_json)
    assert len(tgw_events) == 1
    assert tgw_events[0].hostname == "tgw-0999"
    assert tgw_events[0].severity_raw == "info"


def test_zscaler_nss_and_cloudflare_logpush_connectors():
    zs_events = normalize_zscaler_nss(
        [
            {
                "datetime": "2026-10-20T12:00:00Z",
                "location": "fra-sase-01",
                "action": "Blocked",
                "srcip": "192.0.2.15",
                "dstip": "198.51.100.99",
            },
            "CEF:0|Zscaler|NSS|1.0|IPSEC|Tunnel Down|8|src=192.0.2.15 dst=198.51.100.1",
        ]
    )
    assert len(zs_events) == 2
    assert zs_events[0].severity_raw == "warning"
    assert zs_events[1].severity_raw == "err"

    cf_ndjson = (
        '{"EdgeStartTimestamp":"2026-10-20T12:00:00Z","ClientRequestHost":"api.example.com","EdgeResponseStatus":502,"Action":"block","ClientIP":"198.51.100.7"}\n'
        '{"EdgeStartTimestamp":"2026-10-20T12:00:01Z","ClientRequestHost":"app.example.com","EdgeResponseStatus":200,"Action":"allow","ClientIP":"198.51.100.8"}\n'
    )
    cf_events = normalize_cloudflare_logpush(cf_ndjson)
    assert len(cf_events) == 2
    assert cf_events[0].severity_raw == "warning"
    assert cf_events[1].severity_raw == "info"

    _register_builtin_sources()
    for kind in ("otlp", "azure_nsg", "aws_vpc_flow", "zscaler_nss", "cloudflare_logpush"):
        assert registry.is_registered(kind)
