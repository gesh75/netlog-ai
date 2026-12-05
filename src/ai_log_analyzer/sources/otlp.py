"""OTLP/HTTP JSON logs receiver and LogSource connector.

Normalizes OpenTelemetry ``resourceLogs`` payloads into standard ``LogEvent``
instances, integrates with ``backpressure.py`` for drop/overflow counters,
and enforces opt-in activation (``NETLOG_OTLP_ENABLED``), optional bearer token
auth (``NETLOG_OTLP_TOKEN``), and payload size caps (``NETLOG_OTLP_MAX_BYTES``).
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import threading
from collections import deque
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ai_log_analyzer import backpressure
from ai_log_analyzer.classifier import LogEvent
from ai_log_analyzer.sources.base import SourceConfig, env_flag, registry
from ai_log_analyzer.state_store import get_state_db

log = logging.getLogger(__name__)

_DEFAULT_MAX_BYTES = 1_048_576
_DEFAULT_MAX_EVENTS = 10_000


def is_otlp_enabled() -> bool:
    return env_flag("NETLOG_OTLP_ENABLED")


def otlp_token() -> str:
    return os.environ.get("NETLOG_OTLP_TOKEN", "").strip()


def otlp_max_payload_bytes() -> int:
    raw = os.environ.get("NETLOG_OTLP_MAX_BYTES", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return _DEFAULT_MAX_BYTES


def verify_otlp_bearer(auth_header: str, *, expected_token: str | None = None) -> tuple[bool, str]:
    """Verify optional ``Authorization: Bearer <token>`` for ``/v1/logs``.

    When no token is configured, requests are allowed (as long as OTLP is enabled).
    When a token is configured, fail-closed on missing or mismatched tokens.
    """
    expected = otlp_token() if expected_token is None else expected_token.strip()
    if not expected:
        return True, "ok"
    header = (auth_header or "").strip()
    if not header.lower().startswith("bearer "):
        return False, "missing_bearer_token"
    supplied = header[7:].strip()
    if not hmac.compare_digest(expected, supplied):
        return False, "invalid_token"
    return True, "ok"


def _attrs_to_dict(attrs: Iterable[Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not attrs:
        return out
    for item in attrs:
        if not isinstance(item, Mapping):
            continue
        key = str(item.get("key") or "").strip()
        if not key:
            continue
        val_obj = item.get("value")
        if isinstance(val_obj, Mapping):
            for vkey in ("stringValue", "intValue", "doubleValue", "boolValue"):
                if vkey in val_obj:
                    out[key] = val_obj[vkey]
                    break
            else:
                out[key] = json.dumps(val_obj, default=str)
        elif val_obj is not None:
            out[key] = val_obj
    return out


def _otlp_severity(record: Mapping[str, Any]) -> str:
    text = str(record.get("severityText") or "").strip().lower()
    if text:
        if any(w in text for w in ("fatal", "emerg", "crit")):
            return "crit"
        if "err" in text:
            return "err"
        if "warn" in text:
            return "warning"
        if "debug" in text or "trace" in text:
            return "debug"
        if "info" in text:
            return "info"
    try:
        num = int(record.get("severityNumber") or 0)
    except (TypeError, ValueError):
        num = 0
    if num >= 21:
        return "crit"
    if num >= 17:
        return "err"
    if num >= 13:
        return "warning"
    if num >= 9:
        return "info"
    if num >= 1:
        return "debug"
    return "info"


def _otlp_timestamp(record: Mapping[str, Any]) -> str:
    raw = record.get("timeUnixNano") or record.get("observedTimeUnixNano")
    if raw is None:
        return datetime.now(timezone.utc).isoformat()
    try:
        ns = int(raw)
        return datetime.fromtimestamp(ns / 1_000_000_000, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return str(raw)


def _otlp_body(record: Mapping[str, Any]) -> str:
    body = record.get("body")
    if isinstance(body, Mapping):
        if "stringValue" in body:
            return str(body["stringValue"])
        return json.dumps(body, default=str)
    if body is None:
        return ""
    return str(body)


def parse_otlp_logs(payload: Mapping[str, Any], *, max_records: int = _DEFAULT_MAX_EVENTS) -> list[LogEvent]:
    """Normalize an OTLP/HTTP JSON ``resourceLogs`` payload into ``LogEvent``s."""
    if not isinstance(payload, Mapping):
        raise ValueError("OTLP payload must be a JSON object")
    resource_logs = payload.get("resourceLogs")
    if not isinstance(resource_logs, list):
        raise ValueError("OTLP payload must contain a resourceLogs list")

    events: list[LogEvent] = []
    for rl in resource_logs:
        if not isinstance(rl, Mapping):
            continue
        res_attrs = _attrs_to_dict((rl.get("resource") or {}).get("attributes"))
        default_host = str(
            res_attrs.get("host.name")
            or res_attrs.get("net.host.name")
            or res_attrs.get("device.name")
            or "otlp-host"
        )
        default_app = str(res_attrs.get("service.name") or "otlp")
        scope_logs = rl.get("scopeLogs") or rl.get("instrumentationLibraryLogs") or []
        if not isinstance(scope_logs, list):
            continue
        for sl in scope_logs:
            if not isinstance(sl, Mapping):
                continue
            records = sl.get("logRecords") or []
            if not isinstance(records, list):
                continue
            for rec in records:
                if len(events) >= max_records:
                    return events
                if not isinstance(rec, Mapping):
                    continue
                rec_attrs = _attrs_to_dict(rec.get("attributes"))
                host = str(
                    rec_attrs.get("host.name")
                    or rec_attrs.get("device.name")
                    or default_host
                )
                app = str(rec_attrs.get("service.name") or default_app)
                msg = _otlp_body(rec)
                if not msg:
                    continue
                sev = _otlp_severity(rec)
                ts = _otlp_timestamp(rec)
                events.append(
                    LogEvent(
                        timestamp=ts,
                        hostname=host,
                        appname=app,
                        severity_raw=sev,
                        message=msg,
                        attrs={"raw": json.dumps({"ts": ts, "host": host, "app": app, "sev": sev, "msg": msg})},
                    )
                )
    return events


class OTLPBuffer:
    """Thread-safe bounded ring buffer for ingested OTLP LogEvents."""

    def __init__(self, maxlen: int = _DEFAULT_MAX_EVENTS) -> None:
        self._maxlen = max(1, int(maxlen))
        self._events: deque[LogEvent] = deque(maxlen=self._maxlen)
        self._lock = threading.Lock()
        self._counters: dict[str, int] = {
            "udp_drops": 0,
            "spool_lines_lost": 0,
            "queue_overflow": 0,
            "dropped_oversize": 0,
        }

    def ingest(self, events: Iterable[LogEvent]) -> int:
        added = 0
        overflow = 0
        with self._lock:
            for ev in events:
                if len(self._events) >= self._maxlen:
                    overflow += 1
                self._events.append(ev)
                added += 1
            if overflow:
                self._counters["queue_overflow"] += overflow
        if overflow:
            self._publish_backpressure()
        return added

    def record_oversize(self, count: int = 1) -> None:
        with self._lock:
            self._counters["dropped_oversize"] += max(1, count)
        self._publish_backpressure()

    def _publish_backpressure(self) -> None:
        db = get_state_db()
        if db is not None:
            with self._lock:
                snap = dict(self._counters)
            backpressure.publish(db, "otlp", snap, action="otlp_backpressure")

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"buffered": len(self._events), **self._counters}

    def fetch(self, *, limit: int = 1000, host_filter: str = "") -> list[LogEvent]:
        with self._lock:
            items = list(self._events)
        if host_filter:
            hf = host_filter.lower()
            items = [e for e in items if hf in e.hostname.lower()]
        return items[-max(1, limit):]

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


_GLOBAL_BUFFER = OTLPBuffer(
    maxlen=int(os.environ.get("NETLOG_OTLP_MAX_EVENTS", str(_DEFAULT_MAX_EVENTS)) or _DEFAULT_MAX_EVENTS)
)


def get_otlp_buffer() -> OTLPBuffer:
    return _GLOBAL_BUFFER


class OTLPSource:
    """LogSource adapter backed by the shared OTLP receiver buffer."""

    def __init__(self, config: SourceConfig) -> None:
        self.name = config.id
        self.kind = "otlp"
        self._buf = _GLOBAL_BUFFER

    @classmethod
    def from_config(cls, config: SourceConfig) -> OTLPSource:
        return cls(config)

    def test(self) -> tuple[bool, str]:
        stats = self._buf.stats()
        return True, f"otlp buffer ready ({stats['buffered']} buffered)"

    def healthcheck(self) -> bool:
        return self.test()[0]

    def fetch(
        self,
        *,
        since_seconds: int = 3600,
        limit: int = 5000,
        host_filter: str = "",
    ) -> list[LogEvent]:
        del since_seconds
        return self._buf.fetch(limit=limit, host_filter=host_filter)

    def close(self) -> None:
        return None


registry.register("otlp", OTLPSource.from_config, outbound=False)
