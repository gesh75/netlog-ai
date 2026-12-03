"""Tests for optional DuckDB + partitioned Parquet log archive (Milestone 1)."""
from __future__ import annotations

import builtins
import json
import sys
import types
from datetime import date
from pathlib import Path
from unittest.mock import patch

import pytest

from ai_log_analyzer import log_archive
from ai_log_analyzer.classifier import LogEvent


class _FakeCursor:
    def __init__(self, rows: list[tuple], cols: list[str]) -> None:
        self._rows = rows
        self.description = [(c,) for c in cols]

    def fetchall(self) -> list[tuple]:
        return self._rows


class _FakeDuckDBConn:
    def __init__(self) -> None:
        self._batch: list[tuple] = []
        self.executed_queries: list[tuple[str, list]] = []

    def execute(self, sql: str, params: list | None = None):
        p = list(params or [])
        self.executed_queries.append((sql, p))
        if sql.startswith("DELETE FROM _batch"):
            self._batch.clear()
        elif sql.startswith("COPY _batch TO ?"):
            out = Path(p[0])
            out.write_text(json.dumps(self._batch), encoding="utf-8")
        elif sql.startswith("SELECT ts, hostname,"):
            glob_pat = p[0]
            root = Path(glob_pat).parent.parent
            start_ts, end_ts = p[1], p[2]
            idx = 3
            dev_filter = None
            sev_filter = None
            if "hostname = ?" in sql:
                dev_filter = p[idx]
                idx += 1
            if "severity_raw = ?" in sql:
                sev_filter = p[idx]
                idx += 1
            limit = int(p[idx])
            rows: list[tuple] = []
            for pf in sorted(root.rglob("*.parquet")):
                for r in json.loads(pf.read_text(encoding="utf-8")):
                    ts, host, _app, sev, _msg, _v, _et = r
                    if not (start_ts <= ts <= end_ts):
                        continue
                    if dev_filter is not None and host != dev_filter:
                        continue
                    if sev_filter is not None and sev != sev_filter:
                        continue
                    rows.append(tuple(r))
            rows.sort(key=lambda r: r[0], reverse=True)
            cols = ["ts", "hostname", "appname", "severity_raw", "message", "vendor", "event_type"]
            return _FakeCursor(rows[:limit], cols)
        return self

    def executemany(self, _sql: str, rows: list[tuple]) -> None:
        self._batch.extend(rows)

    def close(self) -> None:
        return None


def _install_fake_duckdb(monkeypatch):
    con = _FakeDuckDBConn()
    mod = types.ModuleType("duckdb")
    mod.connect = lambda _db=":memory:": con  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "duckdb", mod)
    return con


def test_disabled_archive_is_noop(monkeypatch):
    monkeypatch.delenv("NETLOG_ARCHIVE_BACKEND", raising=False)
    monkeypatch.delenv("NETLOG_ARCHIVE_DIR", raising=False)
    assert log_archive.is_archive_enabled() is False
    ev = LogEvent(timestamp="2026-10-20T12:00:00Z", hostname="core-01", appname="ifmgr", severity_raw="info", message="link down")
    assert log_archive.append_events([ev]) == 0


def test_graceful_fallback_when_duckdb_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("NETLOG_ARCHIVE_BACKEND", "parquet")
    monkeypatch.setenv("NETLOG_ARCHIVE_DIR", str(tmp_path / "archive"))
    monkeypatch.delitem(sys.modules, "duckdb", raising=False)

    real_import = builtins.__import__

    def _no_duckdb(name, *args, **kwargs):
        if name == "duckdb":
            raise ImportError("No module named 'duckdb'")
        return real_import(name, *args, **kwargs)

    ev = LogEvent(timestamp="2026-10-20T12:00:00Z", hostname="core-01", appname="ifmgr", severity_raw="info", message="link down")
    with patch("builtins.__import__", side_effect=_no_duckdb):
        with pytest.raises(log_archive.ArchiveUnavailableError, match="netlog-ai\\[analytics\\]"):
            log_archive.append_events([ev])


def test_path_traversal_rejected(tmp_path, monkeypatch):
    con = _install_fake_duckdb(monkeypatch)
    del con
    with pytest.raises(log_archive.ArchiveError, match="traversal"):
        log_archive.append_events(
            [LogEvent(timestamp="2026-10-20T12:00:00Z", hostname="core-01", appname="sys", severity_raw="info", message="m")],
            archive_dir=str(tmp_path / ".." / "escape"),
        )
    with pytest.raises(log_archive.ArchiveError, match="'~'"):
        log_archive.append_events(
            [LogEvent(timestamp="2026-10-20T12:00:00Z", hostname="core-01", appname="sys", severity_raw="info", message="m")],
            archive_dir="~/escape",
        )
    with pytest.raises(log_archive.ArchiveError, match="partition segment"):
        log_archive.append_events(
            [LogEvent(timestamp="2026-10-20T12:00:00Z", hostname="../../etc/passwd", appname="sys", severity_raw="info", message="m")],
            archive_dir=tmp_path,
        )


def test_roundtrip_write_parameterized_query_and_sqli_safety(tmp_path, monkeypatch):
    con = _install_fake_duckdb(monkeypatch)
    arch = tmp_path / "archive"
    events = [
        LogEvent(
            timestamp="2026-10-20T10:00:00Z",
            hostname="core-01",
            appname="bgpd",
            severity_raw="err",
            message="BGP neighbor down",
            vendor="cisco_ios",
            event_type="bgp_down",
        ),
        LogEvent(
            timestamp="2026-10-21T11:00:00Z",
            hostname="leaf-02",
            appname="ospfd",
            severity_raw="warning",
            message="OSPF flap",
            vendor="arista",
            event_type="ospf_flap",
        ),
    ]
    written = log_archive.append_events(events, archive_dir=arch)
    assert written == 2
    assert (arch / "date=2026-10-20" / "device=core-01").is_dir()
    assert (arch / "date=2026-10-21" / "device=leaf-02").is_dir()

    rows = log_archive.query_events(
        "2026-10-20T00:00:00Z",
        "2026-10-22T00:00:00Z",
        device="core-01",
        severity="err",
        archive_dir=arch,
    )
    assert len(rows) == 1
    assert rows[0]["hostname"] == "core-01"
    assert rows[0]["message"] == "BGP neighbor down"

    # SQL injection attempt in device filter must stay parameterized, not interpolated
    sqli_device = "core-01' OR '1'='1"
    sqli_rows = log_archive.query_events(
        "2026-10-20T00:00:00Z",
        "2026-10-22T00:00:00Z",
        device=sqli_device,
        archive_dir=arch,
    )
    assert sqli_rows == []
    last_sql, last_params = con.executed_queries[-1]
    assert sqli_device not in last_sql
    assert sqli_device in last_params


def test_retention_pruning(tmp_path):
    arch = tmp_path / "archive"
    old_dir = arch / "date=2026-09-01" / "device=core-01"
    new_dir = arch / "date=2026-10-18" / "device=core-01"
    old_dir.mkdir(parents=True)
    new_dir.mkdir(parents=True)

    pruned = log_archive.prune_older_than(7, archive_dir=arch, today=date(2026, 10, 20))
    assert pruned == 1
    assert not (arch / "date=2026-09-01").exists()
    assert (arch / "date=2026-10-18").exists()
