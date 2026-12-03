"""Tests for Phase 4 production resilience: DeliveryQueue/DLQ, /healthz, /readyz, metrics, benchmark."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import ai_log_analyzer.web.app as web_app
from ai_log_analyzer import changes, live_probe, log_archive, metrics
from ai_log_analyzer.delivery_queue import DeliveryItem, DeliveryQueue, reset_delivery_queue
from ai_log_analyzer.sources.manager import manager as source_manager
from ai_log_analyzer.state_store import open_db
from ai_log_analyzer.web.app import create_app

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset_state():
    metrics.reset()
    reset_delivery_queue()
    yield
    metrics.reset()
    reset_delivery_queue()


# ── DeliveryQueue & DLQ ──────────────────────────────────────────────────────


def test_delivery_queue_wal_enqueue_and_deliver(tmp_path: Path) -> None:
    db_path = tmp_path / "deliveries.db"
    now = [1000.0]
    q = DeliveryQueue(db_path, max_attempts=3, base_backoff_s=2.0, max_backoff_s=10.0, clock=lambda: now[0])
    try:
        mode = q._connect().execute("PRAGMA journal_mode").fetchone()[0]
        assert str(mode).lower() == "wal"

        item_id = q.enqueue("https://hooks.example.test/alert", "webhook", {"incident": "INC-1"})
        assert item_id > 0
        due = q.due_items()
        assert len(due) == 1
        assert due[0].payload == {"incident": "INC-1"}

        sent: list[int] = []
        res = q.process_due(lambda item: sent.append(item.id))
        assert res == {"processed": 1, "delivered": 1, "retried": 0, "dead_lettered": 0}
        assert sent == [item_id]
        assert q.stats() == {"pending": 0, "delivered": 1, "dead_letter": 0}
    finally:
        q.close()


def test_delivery_queue_exponential_backoff_dlq_and_replay(tmp_path: Path) -> None:
    now = [1000.0]
    q = DeliveryQueue(
        tmp_path / "dlq.db",
        max_attempts=3,
        base_backoff_s=5.0,
        max_backoff_s=8.0,
        clock=lambda: now[0],
    )
    try:
        assert q.compute_backoff(1) == 5.0
        assert q.compute_backoff(2) == 8.0  # clamped at max_backoff_s
        assert q.compute_backoff(5) == 8.0

        item_id = q.enqueue("servicenow", "itsm", {"fingerprint": "NETLOG-1"})

        def _always_fail(_item: DeliveryItem) -> None:
            raise RuntimeError("503 upstream down token=secret-value-123456")

        # Attempt 1 -> pending with +5s backoff.
        r1 = q.process_due(_always_fail)
        assert r1 == {"processed": 1, "delivered": 0, "retried": 1, "dead_lettered": 0}
        assert q.due_items() == []  # not due yet

        # Attempt 2 at t+5 -> pending with +8s bounded backoff.
        now[0] += 5.0
        r2 = q.process_due(_always_fail)
        assert r2 == {"processed": 1, "delivered": 0, "retried": 1, "dead_lettered": 0}
        assert q.dlq_depth() == 0

        # Attempt 3 at t+8 -> moved to dead_letter (DLQ).
        now[0] += 8.0
        r3 = q.process_due(_always_fail)
        assert r3 == {"processed": 1, "delivered": 0, "retried": 0, "dead_lettered": 1}
        assert q.dlq_depth() == 1

        dlq_items = q.list_dlq()
        assert len(dlq_items) == 1
        assert dlq_items[0].id == item_id
        assert "secret-value-123456" not in dlq_items[0].last_error
        assert "<REDACTED>" in dlq_items[0].last_error

        # Prometheus gauge reflects DLQ depth.
        prom = metrics.render(version="3.0.0")
        assert "delivery_dlq_depth 1" in prom

        # Requeue from DLQ resets attempts and decrements gauge.
        assert q.requeue_dlq(item_id) is True
        assert q.dlq_depth() == 0
        requeued = q.get(item_id)
        assert requeued is not None and requeued.status == "pending" and requeued.attempts == 0
        assert "delivery_dlq_depth 0" in metrics.render(version="3.0.0")
    finally:
        q.close()


# ── /healthz and /readyz probes ──────────────────────────────────────────────


def test_healthz_is_open_even_with_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.setenv("AI_LOG_ANALYZER_VIEWER_TOKENS", "vera:viewer-tok-0123456789")
    client = create_app().test_client()

    resp = client.get("/healthz")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ok"] is True and body["status"] == "alive"


def test_readyz_reports_ready_with_sqlite_wal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(tmp_path / "state.db"))
    open_db(tmp_path / "state.db")
    client = create_app().test_client()

    resp = client.get("/readyz")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["ok"] is True
    assert body["status"] == "ready"
    assert body["checks"]["sqlite_wal"]["ok"] is True
    assert body["checks"]["sqlite_wal"]["journal_mode"] == "wal"
    assert body["checks"]["backpressure"]["ok"] is True


def test_readyz_returns_503_on_backpressure_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(tmp_path / "state.db"))
    db = open_db(tmp_path / "state.db")
    monkeypatch.setattr(
        db,
        "backpressure_status",
        lambda: {"enabled": True, "warning": True, "total_drops": 42, "sources": []},
    )
    client = create_app().test_client()

    resp = client.get("/readyz")
    assert resp.status_code == 503
    body = resp.get_json()
    assert body["ok"] is False
    assert body["status"] == "not_ready"
    assert body["checks"]["backpressure"]["ok"] is False
    assert body["checks"]["backpressure"]["total_drops"] == 42


def test_readyz_returns_503_on_unhealthy_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.delenv("AI_LOG_ANALYZER_STATE_DB", raising=False)

    fake_src = SimpleNamespace(stats=lambda: {"running": False})
    monkeypatch.setattr(source_manager, "list_ids", lambda: ["syslog-bad"])
    monkeypatch.setattr(source_manager, "get", lambda sid: fake_src if sid == "syslog-bad" else None)

    client = create_app().test_client()
    resp = client.get("/readyz")
    assert resp.status_code == 503
    body = resp.get_json()
    assert body["checks"]["sources"]["ok"] is False
    assert body["checks"]["sources"]["unhealthy"] == ["syslog-bad"]


# ── Phase 4 Prometheus metrics ───────────────────────────────────────────────


def test_phase4_prometheus_metrics_wired_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("duckdb")
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.setenv("NETLOG_OTLP_ENABLED", "1")
    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    monkeypatch.setenv("NETLOG_ARCHIVE_BACKEND", "parquet")
    monkeypatch.setenv("NETLOG_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.setenv("NETLOG_DELIVERY_QUEUE_DB", str(tmp_path / "dq.db"))
    monkeypatch.delenv("NETLOG_LIVE_PROBE_MCP_URL", raising=False)
    monkeypatch.setattr(
        live_probe.network_tool,
        "run_command",
        lambda dev, cmd, timeout=10.0: SimpleNamespace(ok=True, output="Established", error=""),
    )

    client = create_app().test_client()

    # 1. OTLP ingest increments otlp_events_ingested_total.
    otlp_resp = client.post(
        "/v1/logs",
        json={
            "resourceLogs": [
                {
                    "resource": {"attributes": [{"key": "host.name", "value": {"stringValue": "lab-r1"}}]},
                    "scopeLogs": [{"logRecords": [{"body": {"stringValue": "BGP peer down"}}]}],
                }
            ]
        },
    )
    assert otlp_resp.status_code == 200

    # 2. Archive append records archive_flush_duration_seconds.
    assert (
        log_archive.append_events(
            [{"timestamp": "2026-10-14T12:00:00+00:00", "hostname": "lab-r1", "message": "link down"}]
        )
        == 1
    )

    # 3. Change correlation increments change_correlations_total.
    matched = changes.correlate_changes(
        {"devices": ["lab-r1"], "timestamp": "2026-10-14T12:10:00Z"},
        [
            changes.ChangeEvent(
                source="git",
                change_id="abc1234",
                device="lab-r1",
                timestamp="2026-10-14T12:05:00Z",
                author="netops",
                summary="update route-map",
            )
        ],
    )
    assert len(matched) == 1

    # 4. Live probe increments live_probe_executions_total.
    probe = live_probe.run_read_only_probe("lab-r1", "show bgp summary", vendor="arista_eos")
    assert probe.ok is True

    # 5. DLQ depth exported via /api/metrics.
    q = DeliveryQueue(tmp_path / "dq.db", max_attempts=1)
    try:
        iid = q.enqueue("slack", "chatops", {"msg": "test"})
        q.mark_failed(iid, "timeout")
    finally:
        q.close()

    resp = client.get("/api/metrics")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "otlp_events_ingested_total 1" in body
    assert "# TYPE archive_flush_duration_seconds gauge" in body
    assert "change_correlations_total 1" in body
    assert "live_probe_executions_total 1" in body
    assert "delivery_dlq_depth 1" in body


# ── Throughput benchmark smoke test ──────────────────────────────────────────


def test_bench_ingest_script_runs_and_formats_markdown() -> None:
    script = Path(__file__).resolve().parent.parent / "scripts" / "bench_ingest.py"
    spec = importlib.util.spec_from_file_location("bench_ingest", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
        rows, prof = mod.run_benchmark([200], batch_size=100, top_hotspots=5)
        assert len(rows) == 4
        md = mod.format_markdown(rows, prof, batch_size=100)
        assert "| Stage | Lines | Elapsed (s) | Events/sec | p95 Batch Latency (ms) |" in md
        assert "parsers + classifier" in md
        assert "sanitize (prefix-preserving)" in md
        assert "dedup + correlate" in md
    finally:
        sys.modules.pop(spec.name, None)
