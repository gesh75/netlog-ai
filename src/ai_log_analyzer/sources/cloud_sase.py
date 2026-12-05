"""Read-only Cloud & SASE log normalizers and LogSource connectors.

Supports:
    - ``azure_nsg``: Azure Network Watcher / NSG Flow Logs (JSON ``records``).
    - ``aws_vpc_flow``: AWS VPC / Transit Gateway Flow Logs (JSON or space-delimited).
    - ``zscaler_nss``: Zscaler NSS (JSON or CEF strings).
    - ``cloudflare_logpush``: Cloudflare Logpush (JSON / NDJSON).
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from ai_log_analyzer.classifier import LogEvent
from ai_log_analyzer.sources.base import (
    SourceConfig,
    SourceError,
    guarded_session,
    registry,
    source_allow_private,
    validate_host_filter,
)

log = logging.getLogger(__name__)
_TIMEOUT_S = 10


def _iso_from_epoch(raw: Any) -> str:
    if isinstance(raw, str) and ("T" in raw or "-" in raw):
        return raw
    try:
        val = float(raw)
        if val > 1e12:
            val /= 1e9
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return datetime.now(timezone.utc).isoformat()


def normalize_azure_nsg_flow_logs(payload: Mapping[str, Any] | list[Any]) -> list[LogEvent]:
    """Normalize Azure Network Watcher / NSG Flow Log JSON into ``LogEvent``s."""
    records = payload.get("records", []) if isinstance(payload, Mapping) else payload
    if not isinstance(records, list):
        return []
    events: list[LogEvent] = []
    for rec in records:
        if not isinstance(rec, Mapping):
            continue
        res_id = str(rec.get("resourceId") or "")
        host = res_id.rsplit("/", 1)[-1] if "/" in res_id else (res_id or "azure-nsg")
        rec_ts = str(rec.get("time") or "")
        raw_props = rec.get("properties")
        props: Mapping[str, Any] = raw_props if isinstance(raw_props, Mapping) else {}
        raw_flows = props.get("flows")
        outer_flows: list[Any] = raw_flows if isinstance(raw_flows, list) else []
        for rule_block in outer_flows:
            if not isinstance(rule_block, Mapping):
                continue
            rule_name = str(rule_block.get("rule") or "nsg-rule")
            for flow_group in rule_block.get("flows") or []:
                if not isinstance(flow_group, Mapping):
                    continue
                for tup in flow_group.get("flowTuples") or []:
                    parts = str(tup).split(",")
                    if len(parts) < 8:
                        continue
                    ts = _iso_from_epoch(parts[0]) if parts[0] else rec_ts
                    src_ip, dst_ip, src_port, dst_port, proto, direction, decision = parts[1:8]
                    sev = "warning" if decision.upper() == "D" else "info"
                    action_word = "DENY" if decision.upper() == "D" else "ALLOW"
                    msg = (
                        f"NSG {rule_name} {action_word} {direction} proto={proto} "
                        f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}"
                    )
                    events.append(
                        LogEvent(
                            timestamp=ts,
                            hostname=host,
                            appname="azure-nsg",
                            severity_raw=sev,
                            message=msg,
                            attrs={"raw": str(tup)},
                        )
                    )
    return events


def normalize_aws_flow_logs(payload: str | Mapping[str, Any] | list[Any]) -> list[LogEvent]:
    """Normalize AWS VPC / Transit Gateway Flow Logs (space-delimited or JSON)."""
    items: list[Any]
    if isinstance(payload, str):
        items = [ln.strip() for ln in payload.splitlines() if ln.strip()]
    elif isinstance(payload, Mapping):
        items = list(payload.get("records") or payload.get("Records") or [payload])
    elif isinstance(payload, list):
        items = payload
    else:
        return []

    events: list[LogEvent] = []
    for item in items:
        if isinstance(item, str):
            if item.lower().startswith("version "):
                continue
            parts = item.split()
            if len(parts) < 14:
                continue
            _ver, acct, iface, src, dst, sport, dport, proto, _pkts, _bytes, start, _end, action, status = parts[:14]
            ts = _iso_from_epoch(start)
            act = action.upper()
            sev = "warning" if act == "REJECT" else ("debug" if status.upper() in {"NODATA", "SKIPDATA"} else "info")
            msg = f"AWS FlowLog {act} ({status}) {iface} proto={proto} {src}:{sport} -> {dst}:{dport}"
            events.append(
                LogEvent(
                    timestamp=ts,
                    hostname=iface or acct,
                    appname="aws-vpc-flow",
                    severity_raw=sev,
                    message=msg,
                    attrs={"raw": item},
                )
            )
        elif isinstance(item, Mapping):
            act = str(item.get("action") or "ACCEPT").upper()
            status = str(item.get("log-status") or item.get("log_status") or "OK")
            iface = str(item.get("interface-id") or item.get("tgw-id") or item.get("account-id") or "aws-vpc")
            src = str(item.get("srcaddr") or item.get("src_ip") or "")
            dst = str(item.get("dstaddr") or item.get("dst_ip") or "")
            sport = str(item.get("srcport") or "")
            dport = str(item.get("dstport") or "")
            ts = _iso_from_epoch(item.get("start") or item.get("timestamp"))
            sev = "warning" if act == "REJECT" else "info"
            msg = f"AWS FlowLog {act} ({status}) {iface} {src}:{sport} -> {dst}:{dport}"
            events.append(
                LogEvent(
                    timestamp=ts,
                    hostname=iface,
                    appname="aws-vpc-flow",
                    severity_raw=sev,
                    message=msg,
                    attrs={"raw": json.dumps(item, default=str)},
                )
            )
    return events


def normalize_zscaler_nss(payload: str | Mapping[str, Any] | list[Any]) -> list[LogEvent]:
    """Normalize Zscaler NSS JSON or CEF records into ``LogEvent``s."""
    items: list[Any]
    if isinstance(payload, str):
        items = [ln.strip() for ln in payload.splitlines() if ln.strip()]
    elif isinstance(payload, Mapping):
        items = list(payload.get("records") or [payload])
    elif isinstance(payload, list):
        items = payload
    else:
        return []

    events: list[LogEvent] = []
    for item in items:
        if isinstance(item, str) and item.startswith("CEF:"):
            fields = item.split("|", 7)
            if len(fields) < 8:
                continue
            sev_num = fields[6].strip()
            ext = fields[7]
            sev = "err" if sev_num.isdigit() and int(sev_num) >= 7 else (
                "warning" if "block" in ext.lower() or "drop" in ext.lower() else "info"
            )
            events.append(
                LogEvent(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    hostname="zscaler-nss",
                    appname="zscaler-nss",
                    severity_raw=sev,
                    message=f"Zscaler {fields[4]}: {fields[5]} ({ext})",
                    attrs={"raw": item},
                )
            )
        elif isinstance(item, Mapping):
            action = str(item.get("action") or item.get("reason") or "Allowed")
            host = str(item.get("location") or item.get("tunnel") or item.get("device") or "zscaler-nss")
            ts = _iso_from_epoch(item.get("datetime") or item.get("time") or item.get("timestamp"))
            sev = "warning" if any(k in action.lower() for k in ("block", "drop", "deny", "down")) else "info"
            src = str(item.get("srcip") or item.get("clientip") or "")
            dst = str(item.get("dstip") or item.get("url") or "")
            msg = f"Zscaler NSS {action} {src} -> {dst}".strip()
            events.append(
                LogEvent(
                    timestamp=ts,
                    hostname=host,
                    appname="zscaler-nss",
                    severity_raw=sev,
                    message=msg,
                    attrs={"raw": json.dumps(item, default=str)},
                )
            )
    return events


def normalize_cloudflare_logpush(payload: str | Mapping[str, Any] | list[Any]) -> list[LogEvent]:
    """Normalize Cloudflare Logpush JSON/NDJSON records into ``LogEvent``s."""
    items: list[Any] = []
    if isinstance(payload, str):
        for ln in payload.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                items.append(json.loads(ln))
            except ValueError:
                continue
    elif isinstance(payload, Mapping):
        items = list(payload.get("records") or [payload])
    elif isinstance(payload, list):
        items = payload

    events: list[LogEvent] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        ts = _iso_from_epoch(item.get("EdgeStartTimestamp") or item.get("Timestamp") or item.get("timestamp"))
        host = str(item.get("ClientRequestHost") or item.get("EdgeColoCode") or "cloudflare-edge")
        action = str(item.get("Action") or item.get("FirewallMatchesActions") or "")
        status = item.get("EdgeResponseStatus") or 200
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            status_int = 200
        sev = "warning" if ("block" in action.lower() or "drop" in action.lower() or status_int >= 500) else "info"
        client_ip = str(item.get("ClientIP") or "")
        msg = f"Cloudflare {host} status={status_int} action={action or 'allow'} client={client_ip}".strip()
        events.append(
            LogEvent(
                timestamp=ts,
                hostname=host,
                appname="cloudflare-logpush",
                severity_raw=sev,
                message=msg,
                attrs={"raw": json.dumps(item, default=str)},
            )
        )
    return events


_NORMALIZERS: dict[str, Callable[[Any], list[LogEvent]]] = {
    "azure_nsg": normalize_azure_nsg_flow_logs,
    "aws_vpc_flow": normalize_aws_flow_logs,
    "zscaler_nss": normalize_zscaler_nss,
    "cloudflare_logpush": normalize_cloudflare_logpush,
}


class CloudSaseSource:
    """Read-only LogSource for Cloud/SASE connectors."""

    def __init__(self, config: SourceConfig) -> None:
        if config.type not in _NORMALIZERS:
            raise SourceError(f"Unsupported Cloud/SASE source type: {config.type!r}")
        self.name = config.id
        self.kind = config.type
        self._config = config
        self._normalizer = _NORMALIZERS[config.type]
        self._allow_private = source_allow_private(config)

    @classmethod
    def from_config(cls, config: SourceConfig) -> CloudSaseSource:
        return cls(config)

    def test(self) -> tuple[bool, str]:
        return True, f"{self.kind} connector ready"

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
        hf = validate_host_filter(host_filter)
        inline = (self._config.extra or {}).get("records")
        if inline is not None:
            events = self._normalizer(inline)
        elif self._config.url:
            headers = {}
            if self._config.api_token:
                headers["Authorization"] = f"Bearer {self._config.api_token}"
            with guarded_session(verify=self._config.verify_tls, allow_private=self._allow_private) as sess:
                resp = sess.get(self._config.url, headers=headers, timeout=_TIMEOUT_S)
                resp.raise_for_status()
                ct = (resp.headers.get("Content-Type") or "").lower()
                raw: Any = resp.json() if "json" in ct else resp.text
                events = self._normalizer(raw)
        else:
            events = []

        if hf:
            hf_low = hf.lower()
            events = [e for e in events if hf_low in e.hostname.lower()]
        return events[:max(1, limit)]

    def close(self) -> None:
        return None


for _kind in _NORMALIZERS:
    registry.register(_kind, CloudSaseSource.from_config, outbound=False)
