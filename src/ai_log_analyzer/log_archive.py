"""Optional DuckDB + date-partitioned Parquet analytical log archive.

Keeps SQLite strictly for operational state while allowing high-volume
normalized ``LogEvent`` batches to be archived to ``date=YYYY-MM-DD/device=...``
Parquet partitions and queried with parameterized DuckDB SQL.

Opt-in via ``NETLOG_ARCHIVE_BACKEND=parquet`` and ``NETLOG_ARCHIVE_DIR``.
Gracefully degrades when ``duckdb`` is not installed.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import time
import uuid
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ai_log_analyzer import metrics

log = logging.getLogger(__name__)

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DATE_DIR_RE = re.compile(r"^date=(\d{4}-\d{2}-\d{2})$")
_MAX_QUERY_LIMIT = 10_000


class ArchiveError(RuntimeError):
    """Base error for analytical log archive operations."""


class ArchiveUnavailableError(ArchiveError):
    """Raised when ``duckdb`` is not installed."""


def archive_backend() -> str:
    val = os.environ.get("NETLOG_ARCHIVE_BACKEND", "disabled").strip().lower()
    return val if val in {"parquet", "disabled"} else "disabled"


def archive_retention_days() -> int:
    raw = os.environ.get("NETLOG_ARCHIVE_RETENTION_DAYS", "30").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 30


def is_archive_enabled() -> bool:
    return archive_backend() == "parquet" and bool(os.environ.get("NETLOG_ARCHIVE_DIR", "").strip())


def _import_duckdb() -> Any:
    try:
        import duckdb  # type: ignore[import-not-found]
        return duckdb
    except ImportError as exc:
        raise ArchiveUnavailableError(
            "duckdb is not installed; install with `pip install 'netlog-ai[analytics]'` "
            "to enable Parquet log archiving"
        ) from exc


def _resolve_archive_dir(archive_dir: str | Path | None = None) -> Path:
    raw = str(archive_dir if archive_dir is not None else os.environ.get("NETLOG_ARCHIVE_DIR", "")).strip()
    if not raw:
        raise ArchiveError("NETLOG_ARCHIVE_DIR is not configured")
    if raw.startswith("~"):
        raise ArchiveError("NETLOG_ARCHIVE_DIR must not use '~' expansion")
    if ".." in Path(raw).parts:
        raise ArchiveError("NETLOG_ARCHIVE_DIR must not contain '..' path traversal")
    return Path(raw).resolve()


def _assert_within_root(root: Path, target: Path) -> Path:
    resolved_root = root.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise ArchiveError(f"path traversal rejected: {target} escapes {root}")
    return resolved_target


def _safe_segment(value: str, fallback: str = "unknown") -> str:
    raw = (value or "").strip()
    if ".." in raw or "/" in raw or "\\" in raw or "\x00" in raw:
        raise ArchiveError(f"invalid archive partition segment: {value!r}")
    cleaned = _SAFE_SEGMENT_RE.sub("_", raw).strip("._-")
    return cleaned[:128] or fallback


def _extract_date(ts: str) -> str:
    text = (ts or "").strip()
    if len(text) >= 10 and text[4:5] == "-" and text[7:8] == "-":
        candidate = text[:10]
        try:
            date.fromisoformat(candidate)
            return candidate
        except ValueError:
            pass
    return datetime.now(timezone.utc).date().isoformat()


def _normalize_row(ev: Any) -> dict[str, str]:
    if isinstance(ev, Mapping):
        ts = str(ev.get("normalized_utc_ts") or ev.get("timestamp") or "")
        host = str(ev.get("hostname") or "unknown")
        app = str(ev.get("appname") or "")
        sev = str(ev.get("severity_raw") or ev.get("severity") or "info")
        msg = str(ev.get("message") or "")
        vendor = str(ev.get("vendor") or "")
        etype = str(ev.get("event_type") or "")
    else:
        ts = str(getattr(ev, "normalized_utc_ts", "") or getattr(ev, "timestamp", "") or "")
        host = str(getattr(ev, "hostname", "") or "unknown")
        app = str(getattr(ev, "appname", "") or "")
        sev = str(getattr(ev, "severity_raw", "") or "info")
        msg = str(getattr(ev, "message", "") or "")
        vendor = str(getattr(ev, "vendor", "") or "")
        etype = str(getattr(ev, "event_type", "") or "")
    if not ts:
        ts = datetime.now(timezone.utc).isoformat()
    return {
        "ts": ts,
        "hostname": host,
        "appname": app,
        "severity_raw": sev,
        "message": msg,
        "vendor": vendor,
        "event_type": etype,
    }


def append_events(
    events: Iterable[Any],
    *,
    archive_dir: str | Path | None = None,
) -> int:
    """Write normalized events to date- and device-partitioned Parquet files."""
    if archive_dir is None and not is_archive_enabled():
        return 0
    rows = [_normalize_row(ev) for ev in events]
    if not rows:
        return 0

    root = _resolve_archive_dir(archive_dir)
    duckdb = _import_duckdb()

    grouped: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        day = _extract_date(row["ts"])
        dev = _safe_segment(row["hostname"])
        grouped[(day, dev)].append(row)

    started = time.perf_counter()
    written = 0
    con = duckdb.connect(":memory:")
    try:
        con.execute(
            "CREATE TABLE IF NOT EXISTS _batch ("
            "ts VARCHAR, hostname VARCHAR, appname VARCHAR, "
            "severity_raw VARCHAR, message VARCHAR, vendor VARCHAR, event_type VARCHAR)"
        )
        for (day, dev), part_rows in grouped.items():
            part_dir = _assert_within_root(root, root / f"date={day}" / f"device={dev}")
            part_dir.mkdir(parents=True, exist_ok=True)
            out_file = _assert_within_root(root, part_dir / f"part-{uuid.uuid4().hex[:12]}.parquet")
            con.execute("DELETE FROM _batch")
            con.executemany(
                "INSERT INTO _batch VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        r["ts"],
                        r["hostname"],
                        r["appname"],
                        r["severity_raw"],
                        r["message"],
                        r["vendor"],
                        r["event_type"],
                    )
                    for r in part_rows
                ],
            )
            con.execute("COPY _batch TO ? (FORMAT PARQUET)", [str(out_file)])
            written += len(part_rows)
    finally:
        con.close()
    if written > 0:
        metrics.observe_archive_flush(time.perf_counter() - started)
    return written


def query_events(
    start_ts: str,
    end_ts: str,
    *,
    device: str | None = None,
    severity: str | None = None,
    limit: int = 500,
    archive_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Query partitioned Parquet archive files using strictly parameterized SQL."""
    root = _resolve_archive_dir(archive_dir)
    if not root.exists():
        return []
    parquet_files = list(root.rglob("*.parquet"))
    if not parquet_files:
        return []

    duckdb = _import_duckdb()
    safe_limit = max(1, min(_MAX_QUERY_LIMIT, int(limit)))
    glob_pattern = str(_assert_within_root(root, root) / "**" / "*.parquet")

    clauses = ["ts >= ?", "ts <= ?"]
    params: list[Any] = [glob_pattern, str(start_ts), str(end_ts)]
    if device is not None and device.strip():
        clauses.append("hostname = ?")
        params.append(device.strip())
    if severity is not None and severity.strip():
        clauses.append("severity_raw = ?")
        params.append(severity.strip())
    params.append(safe_limit)

    sql = (
        "SELECT ts, hostname, appname, severity_raw, message, vendor, event_type "
        "FROM read_parquet(?, hive_partitioning=true) "
        f"WHERE {' AND '.join(clauses)} "
        "ORDER BY ts DESC LIMIT ?"
    )
    con = duckdb.connect(":memory:")
    try:
        cur = con.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row, strict=False)) for row in cur.fetchall()]
    finally:
        con.close()


def prune_older_than(
    retention_days: int | None = None,
    *,
    archive_dir: str | Path | None = None,
    today: date | None = None,
) -> int:
    """Delete ``date=YYYY-MM-DD`` partition directories older than ``retention_days``."""
    days = archive_retention_days() if retention_days is None else max(0, int(retention_days))
    root = _resolve_archive_dir(archive_dir)
    if not root.exists():
        return 0

    ref = today or datetime.now(timezone.utc).date()
    cutoff = ref - timedelta(days=days)
    pruned = 0
    for child in list(root.iterdir()):
        if not child.is_dir():
            continue
        m = _DATE_DIR_RE.match(child.name)
        if not m:
            continue
        try:
            part_date = date.fromisoformat(m.group(1))
        except ValueError:
            continue
        if part_date < cutoff:
            safe_child = _assert_within_root(root, child)
            shutil.rmtree(safe_child)
            pruned += 1
    return pruned
