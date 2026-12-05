"""Streaming telemetry (gNMI / OpenConfig) and NetFlow/IPFIX/sFlow connectors.

Normalizes OpenConfig JSON notifications (interface counters, BGP neighbor
state, optical DOM) and aggregated flow-summary records into ``LogEvent``s
with structured entities (``interface``, ``peer_ip``, ``event_type``) so
``correlate.py`` and ``evpn_causal.py`` can correlate data-plane degradation
with control-plane flaps.
"""
from __future__ import annotations

import json
import logging
import re
import statistics
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from ai_log_analyzer.classifier import LogEvent
from ai_log_analyzer.sources.base import (
    SourceConfig,
    guarded_session,
    registry,
    source_allow_private,
    validate_host_filter,
)

log = logging.getLogger(__name__)
_TIMEOUT_S = 10

_KEY_BRACKET_RE = re.compile(r"\[(?:name|neighbor-address|interface)=([^\]]+)\]")
_PEER_KEY_RE = re.compile(r"\[neighbor-address=([^\]]+)\]")


def _ts_from_any(raw: Any) -> str:
    if isinstance(raw, str) and ("T" in raw or "-" in raw):
        return raw
    try:
        val = float(raw)
        if val > 1e15:
            val /= 1e9
        elif val > 1e12:
            val /= 1e3
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return datetime.now(timezone.utc).isoformat()


def _extract_path_str(path: Any) -> str:
    if isinstance(path, str):
        return path
    if isinstance(path, Mapping):
        elems = path.get("elem") or []
        parts = []
        for el in elems:
            if not isinstance(el, Mapping):
                continue
            name = str(el.get("name") or "")
            keys = el.get("key") if isinstance(el.get("key"), Mapping) else {}
            if keys:
                k_str = "".join(f"[{k}={v}]" for k, v in keys.items())
                parts.append(f"{name}{k_str}")
            else:
                parts.append(name)
        return "/".join(parts)
    return str(path or "")


def _extract_entity(path_str: str) -> str:
    m = _KEY_BRACKET_RE.search(path_str)
    return m.group(1).strip() if m else ""


def _num(val: Any) -> float | None:
    if isinstance(val, Mapping) and "instant" in val:
        val = val["instant"]
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def normalize_gnmi_notifications(payload: Mapping[str, Any] | list[Any]) -> list[LogEvent]:
    """Normalize gNMI/OpenConfig JSON notifications into structured ``LogEvent``s."""
    if isinstance(payload, Mapping):
        notifs = list(payload.get("notifications") or ([payload] if "update" in payload or "updates" in payload else []))
    elif isinstance(payload, list):
        notifs = payload
    else:
        return []

    events: list[LogEvent] = []
    for notif in notifs:
        if not isinstance(notif, Mapping):
            continue
        ts = _ts_from_any(notif.get("timestamp"))
        prefix = _extract_path_str(notif.get("prefix"))
        host = str(
            notif.get("device")
            or notif.get("hostname")
            or notif.get("target")
            or (notif["prefix"].get("target") if isinstance(notif.get("prefix"), Mapping) else None)
            or "gnmi-device"
        )
        vendor = str(notif.get("vendor") or "")
        updates = notif.get("update") or notif.get("updates") or []
        if not isinstance(updates, list):
            continue

        for upd in updates:
            if not isinstance(upd, Mapping):
                continue
            rel_path = _extract_path_str(upd.get("path"))
            full_path = f"{prefix}/{rel_path}".strip("/") if prefix else rel_path
            val = upd.get("val") if "val" in upd else upd.get("value")
            entity = _extract_entity(full_path)
            low_path = full_path.lower()

            # 1. Optical DOM / transceiver power
            if "optical" in low_path or "input-power" in low_path or "rx-power" in low_path:
                raw_power = val.get("input-power") if isinstance(val, Mapping) and "input-power" in val else val
                power = _num(raw_power)
                if power is None:
                    continue
                if power <= -25.0:
                    sev = "crit"
                elif power <= -14.0:
                    sev = "warning"
                else:
                    sev = "info"
                msg = f"gNMI optical input-power={power:.2f} dBm on {entity or 'optic'}"
                events.append(
                    LogEvent(
                        timestamp=ts,
                        hostname=host,
                        appname="gnmi",
                        severity_raw=sev,
                        message=msg,
                        vendor=vendor,
                        event_type="gnmi_optical_dom",
                        interface=entity or "",
                        attrs={"path": full_path, "rx_power_dbm": f"{power}"},
                    )
                )
                continue

            # 2. BGP neighbor session state
            if "bgp" in low_path and ("session-state" in low_path or isinstance(val, Mapping) and "session-state" in val):
                state = str(val.get("session-state") if isinstance(val, Mapping) else val).strip().upper()
                pm = _PEER_KEY_RE.search(full_path)
                peer = pm.group(1).strip() if pm else (
                    str(val.get("neighbor-address") or "") if isinstance(val, Mapping) else entity
                )
                is_down = state in {"IDLE", "ACTIVE", "CONNECT", "OPENSENT", "OPENCONFIRM"}
                sev = "err" if is_down else "info"
                msg = f"gNMI BGP neighbor {peer or 'unknown'} session-state={state}"
                events.append(
                    LogEvent(
                        timestamp=ts,
                        hostname=host,
                        appname="gnmi",
                        severity_raw=sev,
                        message=msg,
                        vendor=vendor,
                        event_type="gnmi_bgp_state",
                        peer_ip=str(peer or ""),
                        state=state.lower(),
                        attrs={"path": full_path, "session_state": state},
                    )
                )
                continue

            # 3. Interface counters / oper-status
            if "interfaces/interface" in low_path or "counters" in low_path or "oper-status" in low_path:
                vals = val if isinstance(val, Mapping) else {full_path.rsplit("/", 1)[-1]: val}
                oper = str(vals.get("oper-status") or "").strip().upper()
                in_err = _num(vals.get("in-errors") or vals.get("in-fcs-errors")) or 0.0
                out_err = _num(vals.get("out-errors")) or 0.0
                in_disc = _num(vals.get("in-discards")) or 0.0
                out_disc = _num(vals.get("out-discards")) or 0.0
                if oper == "DOWN":
                    sev = "err"
                elif in_err > 0 or out_err > 0 or in_disc > 0 or out_disc > 0:
                    sev = "warning"
                else:
                    sev = "info"
                msg = (
                    f"gNMI interface {entity or 'intf'} oper={oper or 'UP'} "
                    f"in_err={int(in_err)} out_err={int(out_err)} "
                    f"in_disc={int(in_disc)} out_disc={int(out_disc)}"
                )
                events.append(
                    LogEvent(
                        timestamp=ts,
                        hostname=host,
                        appname="gnmi",
                        severity_raw=sev,
                        message=msg,
                        vendor=vendor,
                        event_type="gnmi_interface_telemetry",
                        interface=entity or "",
                        state=oper.lower(),
                        attrs={
                            "path": full_path,
                            "in_errors": str(int(in_err)),
                            "out_discards": str(int(out_disc)),
                        },
                    )
                )
    return events


def detect_flow_anomalies(
    records: Iterable[Mapping[str, Any]],
    *,
    drop_ratio_threshold: float = 0.05,
    microburst_bytes_multiplier: float = 4.0,
    min_microburst_bytes: int = 50_000_000,
    asymmetry_ratio_threshold: float = 5.0,
) -> list[dict[str, Any]]:
    """Detect drop-ratio spikes, microburst top-talkers, and asymmetric traffic shifts."""
    recs = [dict(r) for r in records if isinstance(r, Mapping)]
    if not recs:
        return []

    byte_samples = [
        float(r.get("bytes") or (float(r.get("in_bytes") or 0) + float(r.get("out_bytes") or 0)))
        for r in recs
    ]
    baseline = statistics.median(byte_samples) if len(byte_samples) >= 3 else 0.0

    anomalies: list[dict[str, Any]] = []
    for idx, r in enumerate(recs):
        device = str(r.get("device") or r.get("exporter") or r.get("hostname") or "flow-exporter")
        src = str(r.get("src_ip") or r.get("srcaddr") or "")
        dst = str(r.get("dst_ip") or r.get("dstaddr") or "")
        pkts = float(r.get("packets") or 0)
        drops = float(r.get("dropped_packets") or r.get("drops") or 0)
        total_bytes = byte_samples[idx]
        in_b = float(r.get("in_bytes") or 0)
        out_b = float(r.get("out_bytes") or 0)

        kinds: list[str] = []
        if pkts >= 100 and (drops / pkts) >= drop_ratio_threshold:
            kinds.append("drop_ratio_spike")
        if baseline > 0 and total_bytes >= max(baseline * microburst_bytes_multiplier, min_microburst_bytes):
            kinds.append("microburst_top_talker")
        if in_b > 0 and out_b > 0 and max(in_b, out_b) >= 10_000:
            ratio = max(in_b, out_b) / min(in_b, out_b)
            if ratio >= asymmetry_ratio_threshold:
                kinds.append("asymmetric_traffic_shift")

        if kinds:
            anomalies.append(
                {
                    "index": idx,
                    "device": device,
                    "src_ip": src,
                    "dst_ip": dst,
                    "anomalies": kinds,
                    "bytes": int(total_bytes),
                    "drop_ratio": round(drops / pkts, 4) if pkts > 0 else 0.0,
                }
            )
    return anomalies


def normalize_flow_summaries(
    payload: Mapping[str, Any] | list[Any],
    *,
    drop_ratio_threshold: float = 0.05,
    microburst_bytes_multiplier: float = 4.0,
    min_microburst_bytes: int = 50_000_000,
    asymmetry_ratio_threshold: float = 5.0,
) -> list[LogEvent]:
    """Normalize NetFlow/IPFIX/sFlow summary JSON records into ``LogEvent``s."""
    records = list(payload.get("records") or []) if isinstance(payload, Mapping) else list(payload)
    anomalies = detect_flow_anomalies(
        records,
        drop_ratio_threshold=drop_ratio_threshold,
        microburst_bytes_multiplier=microburst_bytes_multiplier,
        min_microburst_bytes=min_microburst_bytes,
        asymmetry_ratio_threshold=asymmetry_ratio_threshold,
    )
    by_idx = {a["index"]: a for a in anomalies}

    events: list[LogEvent] = []
    for idx, rec in enumerate(records):
        if not isinstance(rec, Mapping):
            continue
        ts = _ts_from_any(rec.get("timestamp") or rec.get("end") or rec.get("start"))
        host = str(rec.get("device") or rec.get("exporter") or rec.get("hostname") or "flow-exporter")
        src = str(rec.get("src_ip") or rec.get("srcaddr") or "")
        dst = str(rec.get("dst_ip") or rec.get("dstaddr") or "")
        hit = by_idx.get(idx)
        if hit:
            sev = "err" if "drop_ratio_spike" in hit["anomalies"] else "warning"
            etype = "flow_anomaly"
            msg = (
                f"Flow anomaly [{','.join(hit['anomalies'])}] {src} -> {dst} "
                f"bytes={hit['bytes']} drop_ratio={hit['drop_ratio']}"
            )
        else:
            sev = "info"
            etype = "flow_summary"
            b = int(rec.get("bytes") or (float(rec.get("in_bytes") or 0) + float(rec.get("out_bytes") or 0)))
            msg = f"Flow summary {src} -> {dst} bytes={b}"
        events.append(
            LogEvent(
                timestamp=ts,
                hostname=host,
                appname="flow-summary",
                severity_raw=sev,
                message=msg,
                event_type=etype,
                interface=str(rec.get("interface") or ""),
                attrs={"anomaly": json.dumps(hit, default=str)} if hit else {},
            )
        )
    return events


class _BaseTelemetrySource:
    _kind: str = ""

    def __init__(self, config: SourceConfig) -> None:
        self.name = config.id
        self.kind = self._kind
        self._config = config
        self._allow_private = source_allow_private(config)

    @classmethod
    def from_config(cls, config: SourceConfig) -> _BaseTelemetrySource:
        return cls(config)

    def test(self) -> tuple[bool, str]:
        return True, f"{self._kind} connector ready"

    def healthcheck(self) -> bool:
        return self.test()[0]

    def _normalize(self, raw: Any) -> list[LogEvent]:
        raise NotImplementedError

    def fetch(
        self,
        *,
        since_seconds: int = 3600,
        limit: int = 5000,
        host_filter: str = "",
    ) -> list[LogEvent]:
        del since_seconds
        hf = validate_host_filter(host_filter)
        inline = (self._config.extra or {}).get("records")
        if inline is not None:
            events = self._normalize(inline)
        elif self._config.url:
            headers = {"Authorization": f"Bearer {self._config.api_token}"} if self._config.api_token else {}
            with guarded_session(verify=self._config.verify_tls, allow_private=self._allow_private) as sess:
                resp = sess.get(self._config.url, headers=headers, timeout=_TIMEOUT_S)
                resp.raise_for_status()
                events = self._normalize(resp.json() if resp.text.strip().startswith(("{", "[")) else json.loads(resp.text))
        else:
            events = []
        if hf:
            hf_low = hf.lower()
            events = [e for e in events if hf_low in e.hostname.lower()]
        return events[:max(1, limit)]

    def close(self) -> None:
        return None


class GNMISource(_BaseTelemetrySource):
    _kind = "gnmi"

    def _normalize(self, raw: Any) -> list[LogEvent]:
        return normalize_gnmi_notifications(raw)


class FlowSummarySource(_BaseTelemetrySource):
    _kind = "flow_summary"

    def _normalize(self, raw: Any) -> list[LogEvent]:
        return normalize_flow_summaries(raw)


registry.register("gnmi", GNMISource.from_config, outbound=False)
registry.register("flow_summary", FlowSummarySource.from_config, outbound=False)
