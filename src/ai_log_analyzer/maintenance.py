"""Structured maintenance window awareness for NetOps triage.

Defines planned maintenance windows (time range, devices/sites/tags, ticket ID
such as ``CHG0012345``). Events occurring during an active matching window are
tagged ``planned_maintenance="true"`` with ``maintenance_ticket`` and demoted
from high-severity paging/escalation while remaining fully auditable in the
event stream.

Storage is opt-in via ``NETLOG_MAINTENANCE_FILE`` (JSON array with atomic
temp-file replacement and advisory file locking).
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai_log_analyzer.causal import event_time
from ai_log_analyzer.classifier import ClassifiedEvent
from ai_log_analyzer.hostnames import short_host

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class MaintenanceWindow:
    window_id: str
    ticket_id: str
    start_utc: str
    end_utc: str
    devices: tuple[str, ...] = ()
    sites: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    reason: str = ""
    created_by: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["devices"] = list(self.devices)
        d["sites"] = list(self.sites)
        d["tags"] = list(self.tags)
        return d

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MaintenanceWindow:
        ticket = str(data.get("ticket_id") or "").strip()
        start = str(data.get("start_utc") or "").strip()
        end = str(data.get("end_utc") or "").strip()
        if not start or not end:
            raise ValueError("start_utc and end_utc are required")
        s_dt = _parse_utc(start)
        e_dt = _parse_utc(end)
        if s_dt is None or e_dt is None:
            raise ValueError("start_utc and end_utc must be valid ISO-8601 timestamps")
        if e_dt <= s_dt:
            raise ValueError("end_utc must be after start_utc")
        wid = str(data.get("window_id") or "").strip()
        if not wid:
            raw = f"{ticket}|{start}|{end}|{','.join(data.get('devices') or ())}"
            wid = "MW-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8].upper()
        return cls(
            window_id=wid,
            ticket_id=ticket or wid,
            start_utc=start,
            end_utc=end,
            devices=tuple(str(d).strip() for d in (data.get("devices") or ()) if str(d).strip()),
            sites=tuple(str(s).strip() for s in (data.get("sites") or ()) if str(s).strip()),
            tags=tuple(str(t).strip() for t in (data.get("tags") or ()) if str(t).strip()),
            reason=str(data.get("reason") or "").strip()[:500],
            created_by=str(data.get("created_by") or "").strip()[:120],
            created_at=str(data.get("created_at") or datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def _parse_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


class MaintenanceStore:
    """JSON-backed maintenance window store with atomic writes."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()

    @contextmanager
    def _locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if fcntl is None:
            yield
            return
        lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        with lock_path.open("a") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def list_windows(self) -> list[MaintenanceWindow]:
        if not self.path.is_file():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8") or "[]")
        except (OSError, ValueError) as exc:
            log.warning("maintenance window store %s unreadable: %s", self.path, exc)
            return []
        out: list[MaintenanceWindow] = []
        for item in raw if isinstance(raw, list) else []:
            if isinstance(item, Mapping):
                try:
                    out.append(MaintenanceWindow.from_dict(item))
                except ValueError:
                    continue
        return out

    def _save(self, windows: list[MaintenanceWindow]) -> None:
        tmp = self.path.with_suffix(self.path.suffix + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps([w.to_dict() for w in windows], indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    def add(self, window: MaintenanceWindow) -> MaintenanceWindow:
        with self._locked():
            existing = [w for w in self.list_windows() if w.window_id != window.window_id]
            existing.append(window)
            self._save(existing)
        return window

    def remove(self, window_id: str) -> bool:
        with self._locked():
            existing = self.list_windows()
            kept = [w for w in existing if w.window_id != window_id]
            if len(kept) == len(existing):
                return False
            self._save(kept)
        return True


def get_maintenance_store() -> MaintenanceStore | None:
    raw = os.environ.get("NETLOG_MAINTENANCE_FILE", "").strip()
    if not raw or ".." in Path(raw).parts:
        return None
    return MaintenanceStore(raw)


def load_active_windows() -> list[MaintenanceWindow]:
    store = get_maintenance_store()
    return store.list_windows() if store is not None else []


def _parsed_windows(
    windows: Iterable[MaintenanceWindow],
) -> list[tuple[datetime, datetime, MaintenanceWindow]]:
    """Parse each window's bounds once; drop windows with unusable bounds."""
    out: list[tuple[datetime, datetime, MaintenanceWindow]] = []
    for win in windows:
        start = _parse_utc(win.start_utc)
        end = _parse_utc(win.end_utc)
        if start is not None and end is not None and end > start:
            out.append((start, end, win))
    return out


def _match_parsed(
    ev: Any,
    parsed: list[tuple[datetime, datetime, MaintenanceWindow]],
    device_sites: Mapping[str, str] | None,
    device_tags: Mapping[str, Iterable[str]] | None,
) -> MaintenanceWindow | None:
    ev_dt = event_time(ev)
    if ev_dt is None:
        return None
    host = short_host(getattr(ev, "hostname", "") or "")
    host_site = (device_sites or {}).get(host, "").strip().lower()
    host_tags = {str(t).strip().lower() for t in ((device_tags or {}).get(host) or ())}
    ev_attrs = getattr(ev, "attrs", {}) or {}
    if not host_site and ev_attrs.get("site"):
        host_site = str(ev_attrs["site"]).strip().lower()
    if ev_attrs.get("tags"):
        host_tags.update(t.strip().lower() for t in str(ev_attrs["tags"]).split(",") if t.strip())

    for start, end, win in parsed:
        if not (start <= ev_dt <= end):
            continue
        if not win.devices and not win.sites and not win.tags:
            return win
        if win.devices and host in {short_host(d) for d in win.devices}:
            return win
        if win.sites and host_site and host_site in {s.lower() for s in win.sites}:
            return win
        if win.tags and host_tags and host_tags.intersection({t.lower() for t in win.tags}):
            return win
    return None


def match_maintenance_window(
    ev: Any,
    windows: Iterable[MaintenanceWindow],
    *,
    device_sites: Mapping[str, str] | None = None,
    device_tags: Mapping[str, Iterable[str]] | None = None,
) -> MaintenanceWindow | None:
    """Return the first MaintenanceWindow matching ``ev``'s timestamp and device/site/tags."""
    return _match_parsed(ev, _parsed_windows(windows), device_sites, device_tags)


def manifest_maintenance_context(
    manifest: Mapping[str, Any] | None,
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Per-device ``(sites, tags)`` maps (keyed by short hostname) from a site manifest."""
    sites: dict[str, str] = {}
    tags: dict[str, list[str]] = {}
    if not isinstance(manifest, Mapping):
        return sites, tags
    default_site = str(manifest.get("site") or "").strip()
    for dev in manifest.get("devices") or []:
        if not isinstance(dev, Mapping):
            continue
        host = short_host(str(dev.get("hostname") or dev.get("name") or ""))
        if not host:
            continue
        site = str(dev.get("site") or default_site).strip()
        if site:
            sites[host] = site
        raw_tags = dev.get("tags") or ()
        if isinstance(raw_tags, str):
            raw_tags = raw_tags.split(",")
        dev_tags = [str(t).strip() for t in raw_tags if str(t).strip()]
        if dev_tags:
            tags[host] = dev_tags
    return sites, tags


def apply_maintenance_windows(
    events: Iterable[ClassifiedEvent],
    windows: Iterable[MaintenanceWindow],
    *,
    device_sites: Mapping[str, str] | None = None,
    device_tags: Mapping[str, Iterable[str]] | None = None,
) -> tuple[Iterable[ClassifiedEvent], dict[str, Any]]:
    """Tag events matching active maintenance windows and demote escalation severity.

    Streaming: ``events`` is consumed lazily (never materialised). The returned
    summary dict is updated in place while the stream is consumed, so read it
    after iterating. With no usable windows the input iterable is returned as is.
    """
    summary: dict[str, Any] = {"matched_events": 0, "windows_matched": [], "tickets": []}
    parsed = _parsed_windows(windows)
    if not parsed:
        return events, summary

    matched_windows: set[str] = set()
    matched_tickets: set[str] = set()

    def _stream() -> Iterable[ClassifiedEvent]:
        for ev in events:
            win = _match_parsed(ev, parsed, device_sites, device_tags)
            if win is None:
                yield ev
                continue
            summary["matched_events"] += 1
            matched_windows.add(win.window_id)
            matched_tickets.add(win.ticket_id)
            summary["windows_matched"] = sorted(matched_windows)
            summary["tickets"] = sorted(matched_tickets)
            new_attrs = {
                **ev.attrs,
                "planned_maintenance": "true",
                "maintenance_window_id": win.window_id,
                "maintenance_ticket": win.ticket_id,
                "original_severity": ev.severity,
            }
            demoted_sev = "info" if ev.severity in ("critical", "high", "medium") else ev.severity
            yield dataclasses.replace(ev, severity=demoted_sev, attrs=new_attrs)

    return _stream(), summary
