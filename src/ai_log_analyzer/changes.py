"""Read-only change-to-incident correlation across NetBox, ServiceNow, and Git config repos.

All outbound HTTP providers use ``sources.outbound.safe_urlopen`` + ``validate_outbound_url``
with strict timeouts and fail-closed error handling. The local Git provider executes
``git`` with ``shell=False`` and path-traversal rejection.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import subprocess
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai_log_analyzer import metrics
from ai_log_analyzer.sources import outbound as _outbound
from ai_log_analyzer.sources.base import env_flag, validate_outbound_url

log = logging.getLogger(__name__)

_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class ChangeEvent:
    """Normalized infrastructure/config change record from any provider."""

    source: str
    change_id: str
    device: str
    timestamp: str
    author: str
    summary: str
    diff_excerpt: str = ""
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _short_host(name: str) -> str:
    return (name or "").strip().lower().split(".", 1)[0]


def _parse_ts(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if " " in s and "T" not in s and len(s) >= 19 and s[4] == "-" and s[7] == "-":
        s = s.replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        return None


def _matches_devices(device: str, text: str, wanted: set[str]) -> bool:
    if not wanted:
        return True
    short = _short_host(device)
    if short and short in wanted:
        return True
    low = (text or "").lower()
    return any(w in low for w in wanted)


# ── NetBox provider ──────────────────────────────────────────────────────────

def fetch_netbox_changes(
    devices: Iterable[str] | None = None,
    *,
    since_minutes: int = 120,
    timeout: float = 10.0,
) -> list[ChangeEvent]:
    """Query NetBox ``/api/extras/object-changes/`` read-only via existing NetBox env config."""
    base_url = os.environ.get("NETBOX_URL", "").strip().rstrip("/")
    token = os.environ.get("NETBOX_TOKEN", "").strip()
    if not base_url or not token:
        return []
    wanted = {_short_host(d) for d in (devices or ()) if d}
    url = f"{base_url}/api/extras/object-changes/?{urllib.parse.urlencode({'limit': '100', 'ordering': '-time'})}"
    try:
        validate_outbound_url(url, allow_private=True, require_https=False, resolve=False)
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Token {token}", "Accept": "application/json"},
            method="GET",
        )
        with _outbound.safe_urlopen(req, timeout=timeout, allow_private=True, require_https=False) as resp:
            payload = json.loads(resp.read().decode("utf-8") or "{}")
    except Exception as exc:
        log.warning("NetBox change fetch failed (fail-closed): %s", exc)
        return []

    out: list[ChangeEvent] = []
    for row in payload.get("results") or []:
        if not isinstance(row, dict):
            continue
        obj_repr = str(row.get("object_repr") or "")
        device = obj_repr.split()[0] if obj_repr else ""
        action = row.get("action")
        action_label = action.get("label", "") if isinstance(action, dict) else str(action or "")
        obj_type = str(row.get("changed_object_type") or "")
        summary = f"{action_label} {obj_type} {obj_repr}".strip()
        if not _matches_devices(device, summary, wanted):
            continue
        diff_raw = row.get("postchange_data") or row.get("prechange_data") or ""
        diff_txt = json.dumps(diff_raw, sort_keys=True)[:300] if isinstance(diff_raw, dict) else str(diff_raw)[:300]
        rel_url = str(row.get("url") or "")
        full_url = urllib.parse.urljoin(base_url + "/", rel_url.lstrip("/")) if rel_url else ""
        out.append(ChangeEvent(
            source="netbox",
            change_id=str(row.get("id") or ""),
            device=device,
            timestamp=str(row.get("time") or ""),
            author=str(row.get("user_name") or ""),
            summary=summary,
            diff_excerpt=diff_txt,
            url=full_url,
        ))
    return out


# ── ServiceNow provider ──────────────────────────────────────────────────────

def _snow_display(val: Any) -> str:
    if isinstance(val, dict):
        return str(val.get("display_value") or val.get("value") or "")
    return str(val or "")


def fetch_servicenow_changes(
    devices: Iterable[str] | None = None,
    *,
    since_minutes: int = 120,
    timeout: float = 10.0,
) -> list[ChangeEvent]:
    """Query ServiceNow ``change_request`` table read-only via existing ServiceNow env config."""
    base_url = (os.environ.get("SERVICENOW_URL") or os.environ.get("SNOW_URL") or "").strip().rstrip("/")
    user = (os.environ.get("SERVICENOW_USER") or os.environ.get("SNOW_USER") or "").strip()
    pwd = (os.environ.get("SERVICENOW_PASSWORD") or os.environ.get("SNOW_PASSWORD") or "").strip()
    if not base_url or not user or not pwd:
        return []
    allow_priv = env_flag("NETLOG_ALLOW_PRIVATE_OUTBOUND")
    params = urllib.parse.urlencode({
        "sysparm_limit": "50",
        "sysparm_display_value": "true",
        "sysparm_fields": "number,sys_id,cmdb_ci,short_description,description,sys_updated_on,opened_by",
    })
    url = f"{base_url}/api/now/table/change_request?{params}"
    auth = "Basic " + base64.b64encode(f"{user}:{pwd}".encode()).decode("ascii")
    try:
        validate_outbound_url(url, allow_private=allow_priv, require_https=True, resolve=False)
        req = urllib.request.Request(
            url,
            headers={"Authorization": auth, "Accept": "application/json"},
            method="GET",
        )
        with _outbound.safe_urlopen(req, timeout=timeout, allow_private=allow_priv, require_https=True) as resp:
            payload = json.loads(resp.read().decode("utf-8") or "{}")
    except Exception as exc:
        log.warning("ServiceNow change fetch failed (fail-closed): %s", exc)
        return []

    wanted = {_short_host(d) for d in (devices or ()) if d}
    out: list[ChangeEvent] = []
    for row in payload.get("result") or []:
        if not isinstance(row, dict):
            continue
        device = _snow_display(row.get("cmdb_ci"))
        summary = str(row.get("short_description") or "")
        if not _matches_devices(device, summary, wanted):
            continue
        sys_id = str(row.get("sys_id") or "")
        out.append(ChangeEvent(
            source="servicenow",
            change_id=str(row.get("number") or sys_id),
            device=device,
            timestamp=str(row.get("sys_updated_on") or ""),
            author=_snow_display(row.get("opened_by")),
            summary=summary,
            diff_excerpt=str(row.get("description") or "")[:300],
            url=f"{base_url}/nav_to.do?uri=change_request.do?sys_id={urllib.parse.quote(sys_id)}" if sys_id else "",
        ))
    return out


# ── Local Git config repo provider ───────────────────────────────────────────

def fetch_git_changes(
    devices: Iterable[str] | None = None,
    *,
    repo_dir: str | Path | None = None,
    since_minutes: int = 120,
    limit: int = 30,
    timeout: float = 10.0,
) -> list[ChangeEvent]:
    """Read recent commits from ``NETLOG_CONFIG_GIT_DIR`` using safe ``git`` subprocess calls."""
    raw = str(repo_dir) if repo_dir is not None else os.environ.get("NETLOG_CONFIG_GIT_DIR", "").strip()
    if not raw or ".." in Path(raw).parts:
        if raw:
            log.warning("NETLOG_CONFIG_GIT_DIR rejected (path traversal): %r", raw)
        return []
    base = Path(raw).expanduser().resolve()
    if not base.is_dir() or not (base / ".git").exists():
        log.warning("NETLOG_CONFIG_GIT_DIR is not a valid git repository: %s", base)
        return []

    try:
        proc = subprocess.run(
            ["git", "-C", str(base), "log", f"-n{max(1, int(limit))}", "--format=%H%x1f%an%x1f%aI%x1f%s", "--name-only"],
            capture_output=True, text=True, check=True, shell=False, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Git change fetch failed (fail-closed): %s", exc)
        return []

    wanted = {_short_host(d) for d in (devices or ()) if d}
    out: list[ChangeEvent] = []
    cur: dict[str, Any] | None = None
    for line in proc.stdout.splitlines():
        if "\x1f" in line:
            if cur is not None:
                _append_git_commit(cur, wanted, out)
            parts = line.split("\x1f", 3)
            if len(parts) == 4:
                cur = {"sha": parts[0], "author": parts[1], "ts": parts[2], "subject": parts[3], "files": []}
        elif line.strip() and cur is not None:
            cur["files"].append(line.strip())
    if cur is not None:
        _append_git_commit(cur, wanted, out)
    return out


def _append_git_commit(cur: dict[str, Any], wanted: set[str], out: list[ChangeEvent]) -> None:
    files = cur["files"]
    haystack = " ".join(files) + " " + cur["subject"]
    matched_dev = next((w for w in sorted(wanted) if w in haystack.lower()), "")
    if wanted and not matched_dev:
        return
    if not matched_dev and files:
        matched_dev = Path(files[0]).stem
    out.append(ChangeEvent(
        source="git",
        change_id=cur["sha"][:12],
        device=matched_dev,
        timestamp=cur["ts"],
        author=cur["author"],
        summary=cur["subject"],
        diff_excerpt=", ".join(files[:5])[:300],
        url="",
    ))


def collect_configured_changes(
    devices: Iterable[str] | None = None,
    *,
    since_minutes: int = 120,
) -> list[ChangeEvent]:
    """Collect changes from all configured providers; no-op when none are configured."""
    dev_list = [str(d) for d in (devices or ()) if d]
    all_changes: list[ChangeEvent] = []
    all_changes.extend(fetch_netbox_changes(dev_list, since_minutes=since_minutes))
    all_changes.extend(fetch_servicenow_changes(dev_list, since_minutes=since_minutes))
    all_changes.extend(fetch_git_changes(dev_list, since_minutes=since_minutes))
    return all_changes


# ── Correlation & confidence scoring ─────────────────────────────────────────

def _one_hop_neighbors(devices: set[str], topology: Any) -> set[str]:
    neighbors: set[str] = set()
    if topology is None:
        return neighbors
    if isinstance(topology, Mapping):
        for dev in devices:
            for nbr in topology.get(dev, ()) or ():
                neighbors.add(_short_host(str(nbr)))
        for link in topology.get("links", ()) or ():
            if isinstance(link, Mapping):
                a = _short_host(str(link.get("source") or link.get("a") or ""))
                b = _short_host(str(link.get("target") or link.get("b") or ""))
                if a in devices and b:
                    neighbors.add(b)
                if b in devices and a:
                    neighbors.add(a)
        for edge in topology.get("edges", ()) or ():
            if isinstance(edge, (tuple, list)) and len(edge) >= 2:
                a, b = _short_host(str(edge[0])), _short_host(str(edge[1]))
                if a in devices and b:
                    neighbors.add(b)
                if b in devices and a:
                    neighbors.add(a)
    elif hasattr(topology, "links"):
        for link in getattr(topology, "links") or ():
            a = _short_host(str(getattr(link, "source", "") or getattr(link, "src_device", "")))
            b = _short_host(str(getattr(link, "target", "") or getattr(link, "dst_device", "")))
            if a in devices and b:
                neighbors.add(b)
            if b in devices and a:
                neighbors.add(a)
    return neighbors - devices


def _incident_context(incident: Mapping[str, Any]) -> tuple[set[str], datetime | None]:
    devs: set[str] = set()
    for d in incident.get("devices") or ():
        if d:
            devs.add(_short_host(str(d)))
    rc = incident.get("root_cause")
    rc_ts: datetime | None = None
    if isinstance(rc, Mapping):
        if rc.get("hostname"):
            devs.add(_short_host(str(rc["hostname"])))
        rc_ts = _parse_ts(str(rc.get("timestamp") or ""))
    if rc_ts is None and incident.get("timestamp"):
        rc_ts = _parse_ts(str(incident.get("timestamp")))
    return devs, rc_ts


def correlate_changes(
    incident: Mapping[str, Any],
    changes: Iterable[ChangeEvent | Mapping[str, Any]],
    window_before_min: int = 60,
    window_after_min: int = 5,
    topology: Any = None,
) -> list[dict[str, Any]]:
    """Score and rank change events relative to an incident's devices, 1-hop neighbors, and time."""
    inc_devs, inc_ts = _incident_context(incident)
    if not inc_devs:
        return []
    neighbors = _one_hop_neighbors(inc_devs, topology)
    ranked: list[dict[str, Any]] = []

    for item in changes:
        ev = item if isinstance(item, ChangeEvent) else ChangeEvent(
            source=str(item.get("source", "")),
            change_id=str(item.get("change_id", "")),
            device=str(item.get("device", "")),
            timestamp=str(item.get("timestamp", "")),
            author=str(item.get("author", "")),
            summary=str(item.get("summary", "")),
            diff_excerpt=str(item.get("diff_excerpt", "")),
            url=str(item.get("url", "")),
        )
        c_dev = _short_host(ev.device)
        if not c_dev:
            continue
        if c_dev in inc_devs:
            match_type = "exact_device"
        elif c_dev in neighbors:
            match_type = "neighbor_1hop"
        else:
            continue

        c_ts = _parse_ts(ev.timestamp)
        delta_min: float | None = None
        if inc_ts is not None and c_ts is not None:
            # positive delta = change happened BEFORE incident
            delta_min = round((inc_ts - c_ts).total_seconds() / 60.0, 2)
            if delta_min > window_before_min or delta_min < -window_after_min:
                continue
            close = -window_after_min <= delta_min <= 30.0
            if match_type == "exact_device":
                confidence = "high" if close else "medium"
            else:
                confidence = "medium" if close else "low"
        else:
            confidence = "medium" if match_type == "exact_device" else "low"

        score = _CONFIDENCE_RANK[confidence] * 100 - (abs(delta_min) if delta_min is not None else 50.0)
        entry = ev.to_dict()
        entry.update({
            "confidence": confidence,
            "match_type": match_type,
            "delta_minutes": delta_min,
            "score": round(score, 2),
        })
        ranked.append(entry)

    ranked.sort(key=lambda r: (-_CONFIDENCE_RANK[r["confidence"]], -r["score"], r["change_id"]))
    if ranked:
        metrics.observe_change_correlations(len(ranked))
    return ranked


def correlate_config_diff(
    before_config: str,
    after_config: str,
    *,
    incident: Mapping[str, Any] | None = None,
    incident_log: str = "",
    vendor_hint: str = "",
    change_timestamp: str = "",
    incident_timestamp: str = "",
) -> dict[str, Any]:
    """Run semantic before/after config diffing and correlate against incident context."""
    from ai_log_analyzer.config_diff import diff_configs

    inc_ts = incident_timestamp
    if not inc_ts and isinstance(incident, Mapping):
        rc = incident.get("root_cause")
        if isinstance(rc, Mapping) and rc.get("timestamp"):
            inc_ts = str(rc["timestamp"])
        elif incident.get("timestamp"):
            inc_ts = str(incident["timestamp"])
    result = diff_configs(
        before_config,
        after_config,
        vendor_hint=vendor_hint,
        incident_log=incident_log,
        incident=incident,
        change_timestamp=change_timestamp,
        incident_timestamp=inc_ts,
    )
    if result.get("probable_triggering_change"):
        metrics.observe_change_correlations(1)
    return result

