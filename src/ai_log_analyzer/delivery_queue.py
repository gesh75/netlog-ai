"""SQLite WAL-backed outbound delivery queue with exponential backoff and DLQ.

Persists outbound ITSM, ChatOps, and webhook notifications so transient downstream
outages are retried with bounded exponential backoff instead of dropping alerts.
Items exceeding ``max_attempts`` transition to ``dead_letter`` (DLQ) for operator
inspection and replay, updating the ``delivery_dlq_depth`` Prometheus gauge.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ai_log_analyzer import metrics
from ai_log_analyzer.sanitize import sanitize

log = logging.getLogger(__name__)

_DELIVERY_QUEUE_ENV = "NETLOG_DELIVERY_QUEUE_DB"
_BUSY_TIMEOUT_MS = 10_000

_SCHEMA = """
CREATE TABLE IF NOT EXISTS delivery_queue (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    kind          TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending',
    attempts      INTEGER NOT NULL DEFAULT 0,
    max_attempts  INTEGER NOT NULL DEFAULT 5,
    next_retry_at REAL NOT NULL,
    last_error    TEXT NOT NULL DEFAULT '',
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS delivery_queue_status_retry
    ON delivery_queue (status, next_retry_at);
"""


@dataclass(frozen=True)
class DeliveryItem:
    """Immutable snapshot of a queued or dead-lettered outbound delivery."""

    id: int
    target: str
    kind: str
    payload: dict[str, Any]
    status: str
    attempts: int
    max_attempts: int
    next_retry_at: float
    last_error: str
    created_at: float
    updated_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "kind": self.kind,
            "payload": dict(self.payload),
            "status": self.status,
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "next_retry_at": self.next_retry_at,
            "last_error": self.last_error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _row_to_item(row: sqlite3.Row) -> DeliveryItem:
    try:
        payload = json.loads(row["payload_json"])
        if not isinstance(payload, dict):
            payload = {"value": payload}
    except json.JSONDecodeError:
        payload = {}
    return DeliveryItem(
        id=int(row["id"]),
        target=str(row["target"]),
        kind=str(row["kind"]),
        payload=payload,
        status=str(row["status"]),
        attempts=int(row["attempts"]),
        max_attempts=int(row["max_attempts"]),
        next_retry_at=float(row["next_retry_at"]),
        last_error=str(row["last_error"]),
        created_at=float(row["created_at"]),
        updated_at=float(row["updated_at"]),
    )


class DeliveryQueue:
    """Durable SQLite WAL queue with bounded exponential backoff and DLQ."""

    def __init__(
        self,
        path: str | Path,
        *,
        max_attempts: int = 5,
        base_backoff_s: float = 2.0,
        max_backoff_s: float = 300.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_attempts = max(1, int(max_attempts))
        self.base_backoff_s = max(0.01, float(base_backoff_s))
        self.max_backoff_s = max(self.base_backoff_s, float(max_backoff_s))
        self._clock = clock
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        pid = os.getpid()
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        conn_pid: int | None = getattr(self._local, "pid", None)
        if conn is not None and conn_pid == pid:
            return conn
        conn = sqlite3.connect(
            str(self.path),
            timeout=_BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA synchronous=NORMAL")
        self._local.conn = conn
        self._local.pid = pid
        with self._lock:
            self._conns.append(conn)
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        conn.executescript(_SCHEMA)

    def compute_backoff(self, attempts: int) -> float:
        """Return bounded exponential backoff in seconds for the given attempt count."""
        exp = max(0, int(attempts) - 1)
        delay = self.base_backoff_s * (2 ** min(exp, 30))
        return min(self.max_backoff_s, delay)

    def enqueue(
        self,
        target: str,
        kind: str,
        payload: Mapping[str, Any],
        *,
        max_attempts: int | None = None,
        now: float | None = None,
    ) -> int:
        """Persist a new pending outbound delivery and return its row id."""
        clean_target = (target or "").strip()
        clean_kind = (kind or "").strip().lower()
        if not clean_target:
            raise ValueError("target is required")
        if not clean_kind:
            raise ValueError("kind is required")

        ts = self._clock() if now is None else float(now)
        cap = self.max_attempts if max_attempts is None else max(1, int(max_attempts))
        encoded = json.dumps(dict(payload), sort_keys=True, default=str)

        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "INSERT INTO delivery_queue "
                "(target, kind, payload_json, status, attempts, max_attempts, "
                " next_retry_at, last_error, created_at, updated_at) "
                "VALUES (?, ?, ?, 'pending', 0, ?, ?, '', ?, ?)",
                (clean_target, clean_kind, encoded, cap, ts, ts, ts),
            )
            conn.execute("COMMIT")
            return int(cur.lastrowid or 0)
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def get(self, item_id: int) -> DeliveryItem | None:
        conn = self._connect()
        row = conn.execute("SELECT * FROM delivery_queue WHERE id = ?", (int(item_id),)).fetchone()
        return _row_to_item(row) if row is not None else None

    def due_items(self, limit: int = 50, *, now: float | None = None) -> list[DeliveryItem]:
        """Return pending deliveries whose ``next_retry_at`` is due."""
        ts = self._clock() if now is None else float(now)
        safe_limit = max(1, min(1000, int(limit)))
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM delivery_queue "
            "WHERE status = 'pending' AND next_retry_at <= ? "
            "ORDER BY next_retry_at ASC, id ASC LIMIT ?",
            (ts, safe_limit),
        ).fetchall()
        return [_row_to_item(r) for r in rows]

    def mark_delivered(self, item_id: int, *, now: float | None = None) -> bool:
        ts = self._clock() if now is None else float(now)
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "UPDATE delivery_queue SET status = 'delivered', last_error = '', updated_at = ? "
                "WHERE id = ?",
                (ts, int(item_id)),
            )
            conn.execute("COMMIT")
            return cur.rowcount > 0
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def mark_failed(
        self,
        item_id: int,
        error: str,
        *,
        now: float | None = None,
    ) -> DeliveryItem | None:
        """Record a delivery failure, scheduling exponential backoff or moving to DLQ."""
        ts = self._clock() if now is None else float(now)
        safe_err = sanitize(str(error or "delivery failed"), mask_pii=False)[0][:500]
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT attempts, max_attempts FROM delivery_queue WHERE id = ?",
                (int(item_id),),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return None
            next_attempts = int(row["attempts"]) + 1
            max_att = int(row["max_attempts"])
            if next_attempts >= max_att:
                status = "dead_letter"
                next_retry = ts
            else:
                status = "pending"
                next_retry = ts + self.compute_backoff(next_attempts)
            conn.execute(
                "UPDATE delivery_queue "
                "SET status = ?, attempts = ?, next_retry_at = ?, last_error = ?, updated_at = ? "
                "WHERE id = ?",
                (status, next_attempts, next_retry, safe_err, ts, int(item_id)),
            )
            updated = conn.execute(
                "SELECT * FROM delivery_queue WHERE id = ?",
                (int(item_id),),
            ).fetchone()
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

        metrics.set_delivery_dlq_depth(self.dlq_depth())
        return _row_to_item(updated) if updated is not None else None

    def process_due(
        self,
        sender: Callable[[DeliveryItem], None],
        *,
        limit: int = 50,
        now: float | None = None,
    ) -> dict[str, int]:
        """Attempt all due deliveries via ``sender`` and update retry/DLQ state."""
        ts = self._clock() if now is None else float(now)
        counts = {"processed": 0, "delivered": 0, "retried": 0, "dead_lettered": 0}
        for item in self.due_items(limit=limit, now=ts):
            counts["processed"] += 1
            try:
                sender(item)
            except Exception as exc:
                updated = self.mark_failed(item.id, str(exc), now=ts)
                if updated is not None and updated.status == "dead_letter":
                    counts["dead_lettered"] += 1
                    log.warning("delivery %s (%s -> %s) moved to DLQ after %d attempts",
                                item.id, item.kind, item.target, updated.attempts)
                else:
                    counts["retried"] += 1
            else:
                self.mark_delivered(item.id, now=ts)
                counts["delivered"] += 1
        return counts

    def list_dlq(self, limit: int = 100) -> list[DeliveryItem]:
        """Return dead-lettered items newest-first."""
        safe_limit = max(1, min(1000, int(limit)))
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM delivery_queue WHERE status = 'dead_letter' "
            "ORDER BY updated_at DESC, id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
        return [_row_to_item(r) for r in rows]

    def requeue_dlq(self, item_id: int, *, now: float | None = None) -> bool:
        """Move a dead-lettered item back to ``pending`` with reset attempts."""
        ts = self._clock() if now is None else float(now)
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "UPDATE delivery_queue "
                "SET status = 'pending', attempts = 0, next_retry_at = ?, updated_at = ? "
                "WHERE id = ? AND status = 'dead_letter'",
                (ts, ts, int(item_id)),
            )
            conn.execute("COMMIT")
            changed = cur.rowcount > 0
        except Exception:
            conn.execute("ROLLBACK")
            raise
        if changed:
            metrics.set_delivery_dlq_depth(self.dlq_depth())
        return changed

    def dlq_depth(self) -> int:
        conn = self._connect()
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM delivery_queue WHERE status = 'dead_letter'"
        ).fetchone()
        return int(row["n"]) if row is not None else 0

    def stats(self) -> dict[str, int]:
        conn = self._connect()
        rows = conn.execute(
            "SELECT status, COUNT(*) AS n FROM delivery_queue GROUP BY status"
        ).fetchall()
        counts = {"pending": 0, "delivered": 0, "dead_letter": 0}
        for row in rows:
            st = str(row["status"])
            counts[st] = int(row["n"])
        return counts

    def close(self) -> None:
        with self._lock:
            for conn in self._conns:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._conns.clear()
        self._local.conn = None


_QUEUE_LOCK = threading.Lock()
_QUEUE_INSTANCE: DeliveryQueue | None = None
_QUEUE_PATH: str | None = None


def get_delivery_queue() -> DeliveryQueue | None:
    """Return the process-wide DeliveryQueue if configured via env, else None."""
    global _QUEUE_INSTANCE, _QUEUE_PATH
    raw = (
        os.environ.get(_DELIVERY_QUEUE_ENV, "").strip()
        or os.environ.get("AI_LOG_ANALYZER_STATE_DB", "").strip()
    )
    if not raw:
        return None
    with _QUEUE_LOCK:
        if _QUEUE_INSTANCE is not None and _QUEUE_PATH == raw:
            return _QUEUE_INSTANCE
        if _QUEUE_INSTANCE is not None:
            _QUEUE_INSTANCE.close()
        _QUEUE_INSTANCE = DeliveryQueue(raw)
        _QUEUE_PATH = raw
        return _QUEUE_INSTANCE


def reset_delivery_queue() -> None:
    """Close and clear the cached DeliveryQueue instance (tests only)."""
    global _QUEUE_INSTANCE, _QUEUE_PATH
    with _QUEUE_LOCK:
        if _QUEUE_INSTANCE is not None:
            _QUEUE_INSTANCE.close()
        _QUEUE_INSTANCE = None
        _QUEUE_PATH = None
