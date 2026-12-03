"""Bidirectional ChatOps integration for Slack and Microsoft Teams.

Provides fail-closed HMAC-SHA256 signature verification (with 5-minute replay
protection for Slack), interactive action dispatch with full audit logging,
and Block Kit / Adaptive Card response formatting.

Actions supported:
    - ``acknowledge``: marks an incident acknowledged in ``state_store.py``.
    - ``deep_triage``: runs ``correlated_changes`` lookup and returns a summary.
    - ``open_itsm``: creates/updates a ServiceNow ticket via ``itsm.py``.
    - ``blast_radius``: computes affected devices and 1-hop topology neighbors.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from ai_log_analyzer import audit, itsm
from ai_log_analyzer import changes as _changes
from ai_log_analyzer import topology as _topology
from ai_log_analyzer.sanitize import sanitize
from ai_log_analyzer.state_store import get_state_db

log = logging.getLogger(__name__)

SLACK_MAX_AGE_S = 300
SUPPORTED_ACTIONS = frozenset({"acknowledge", "deep_triage", "open_itsm", "blast_radius"})


def _clean(value: Any) -> str:
    return sanitize(str(value or ""), mask_pii=True)[0]


def _slack_escape(value: Any) -> str:
    return _clean(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_signing_secret() -> str:
    return os.environ.get("NETLOG_SLACK_SIGNING_SECRET", "").strip()


def teams_hmac_secret() -> str:
    return os.environ.get("NETLOG_TEAMS_HMAC_SECRET", "").strip()


def verify_slack_signature(
    body: bytes,
    timestamp: str,
    signature: str,
    *,
    signing_secret: str | None = None,
    now: float | None = None,
    max_age_s: int = SLACK_MAX_AGE_S,
) -> tuple[bool, str]:
    """Verify Slack ``X-Slack-Signature`` + ``X-Slack-Request-Timestamp``.

    Fail-closed: returns ``(False, 'not_configured')`` if no secret is set.
    """
    secret = slack_signing_secret() if signing_secret is None else signing_secret.strip()
    if not secret:
        return False, "not_configured"
    if not timestamp or not signature:
        return False, "missing_headers"
    try:
        ts = float(timestamp)
    except ValueError:
        return False, "invalid_timestamp"
    cur = time.time() if now is None else now
    if abs(cur - ts) > max_age_s:
        return False, "expired_timestamp"
    basestring = f"v0:{timestamp}:{body.decode('utf-8', errors='replace')}".encode()
    expected = "v0=" + hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.strip()):
        return False, "invalid_signature"
    return True, "ok"


def verify_teams_signature(
    body: bytes,
    auth_header: str,
    *,
    hmac_secret: str | None = None,
) -> tuple[bool, str]:
    """Verify Microsoft Teams ``Authorization: HMAC <b64>`` or ``Bearer <hmac>`` header.

    Fail-closed: returns ``(False, 'not_configured')`` if no secret is set.
    """
    secret = teams_hmac_secret() if hmac_secret is None else hmac_secret.strip()
    if not secret:
        return False, "not_configured"
    header = (auth_header or "").strip()
    if not header:
        return False, "missing_header"
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() not in {"hmac", "bearer"}:
        return False, "invalid_header_format"
    supplied = parts[1].strip()

    candidate_keys: list[bytes] = [secret.encode("utf-8")]
    try:
        decoded = base64.b64decode(secret, validate=True)
        if decoded:
            candidate_keys.append(decoded)
    except Exception:
        pass

    for key in candidate_keys:
        digest = hmac.new(key, body, hashlib.sha256).digest()
        expected_b64 = base64.b64encode(digest).decode("ascii")
        expected_hex = digest.hex()
        if hmac.compare_digest(expected_b64, supplied) or hmac.compare_digest(expected_hex, supplied):
            return True, "ok"
    return False, "invalid_signature"


def parse_slack_payload(raw_body: bytes, content_type: str = "") -> dict[str, Any]:
    """Parse Slack interactive payload (form-encoded ``payload=...`` or JSON)."""
    text = raw_body.decode("utf-8", errors="replace")
    ct = (content_type or "").lower()
    if "application/x-www-form-urlencoded" in ct or text.startswith("payload="):
        form = urllib.parse.parse_qs(text, keep_blank_values=False)
        raw_json = (form.get("payload") or ["{}"])[0]
        data = json.loads(raw_json)
    else:
        data = json.loads(text or "{}")
    if not isinstance(data, dict):
        raise ValueError("invalid Slack payload")

    actions = data.get("actions") or []
    first = actions[0] if actions and isinstance(actions[0], dict) else {}
    action = str(first.get("action_id") or data.get("action") or "").strip()
    raw_value = first.get("value") if "value" in first else data.get("value")
    ctx: dict[str, Any] = {}
    if isinstance(raw_value, dict):
        ctx = dict(raw_value)
    elif isinstance(raw_value, str) and raw_value.strip().startswith("{"):
        try:
            parsed = json.loads(raw_value)
            if isinstance(parsed, dict):
                ctx = parsed
        except ValueError:
            pass
    incident_id = str(
        ctx.get("incident_id")
        or data.get("incident_id")
        or (raw_value if isinstance(raw_value, str) and not raw_value.strip().startswith("{") else "")
        or ""
    ).strip()
    user_obj = data.get("user") if isinstance(data.get("user"), dict) else {}
    actor_name = str(user_obj.get("username") or user_obj.get("name") or user_obj.get("id") or "slack-user")
    return {
        "platform": "slack",
        "action": action,
        "incident_id": incident_id,
        "actor": actor_name,
        "context": {**data.get("context", {}), **ctx} if isinstance(data.get("context"), dict) else ctx,
    }


def parse_teams_payload(raw_body: bytes) -> dict[str, Any]:
    """Parse Microsoft Teams Adaptive Card / Outgoing Webhook JSON payload."""
    data = json.loads(raw_body.decode("utf-8", errors="replace") or "{}")
    if not isinstance(data, dict):
        raise ValueError("invalid Teams payload")
    value = data.get("value") if isinstance(data.get("value"), dict) else {}
    action = str(value.get("action") or data.get("action") or "").strip()
    incident_id = str(value.get("incident_id") or data.get("incident_id") or "").strip()
    from_obj = data.get("from") if isinstance(data.get("from"), dict) else {}
    actor_name = str(from_obj.get("name") or from_obj.get("id") or data.get("user") or "teams-user")
    ctx = data.get("context") if isinstance(data.get("context"), dict) else {}
    merged_ctx = {**ctx, **{k: v for k, v in value.items() if k not in {"action", "incident_id"}}}
    return {
        "platform": "teams",
        "action": action,
        "incident_id": incident_id,
        "actor": actor_name,
        "context": merged_ctx,
    }


def _handle_acknowledge(incident_id: str, actor_name: str, platform: str) -> dict[str, Any]:
    ack_at = datetime.now(timezone.utc).isoformat()
    record = {
        "incident_id": incident_id,
        "acknowledged": True,
        "acknowledged_by": actor_name,
        "acknowledged_at": ack_at,
        "platform": platform,
    }
    db = get_state_db()
    persisted = False
    if db is not None:
        db.kv_set("chatops_ack", incident_id, record)
        persisted = True
    return {
        "ok": True,
        "action": "acknowledge",
        "incident_id": incident_id,
        "persisted": persisted,
        "summary": f"Incident {incident_id} acknowledged by {actor_name} via {platform}.",
        "details": record,
    }


def _handle_deep_triage(incident_id: str, context: dict[str, Any]) -> dict[str, Any]:
    devices = [str(d) for d in (context.get("devices") or []) if d]
    incident = {
        "incident_id": incident_id,
        "devices": devices,
        "generated_at": context.get("generated_at") or datetime.now(timezone.utc).isoformat(),
        "action_items": context.get("action_items") or [],
    }
    raw_changes = context.get("changes")
    if isinstance(raw_changes, list):
        change_objs = [_changes.ChangeEvent(**c) if isinstance(c, dict) else c for c in raw_changes]
    else:
        change_objs = _changes.collect_configured_changes(devices)
    correlated = _changes.correlate_changes(
        incident,
        change_objs,
        topology=context.get("topology"),
    )
    return {
        "ok": True,
        "action": "deep_triage",
        "incident_id": incident_id,
        "summary": (
            f"Deep triage for {incident_id}: {len(devices)} device(s), "
            f"{len(correlated)} correlated change(s)."
        ),
        "details": {
            "devices": devices,
            "correlated_changes": correlated[:5],
        },
    }


def _handle_open_itsm(incident_id: str, context: dict[str, Any]) -> dict[str, Any]:
    site = str(context.get("site") or "default")
    root_device = str(context.get("root_device") or (context.get("devices") or ["unknown"])[0])
    payload = itsm.IncidentEnrichmentPayload(
        site=site,
        root_device=root_device,
        root_layer=str(context.get("root_layer") or "L3_UNDERLAY"),
        root_interface=context.get("root_interface"),
        summary_title=str(context.get("summary") or f"ChatOps escalated incident {incident_id}"),
        rca_rationale=str(context.get("rca_rationale") or f"Escalated from ChatOps for {incident_id}."),
        confidence=float(context.get("confidence") or 0.8),
        affected_devices=[str(d) for d in (context.get("devices") or [root_device])],
    )
    snow_url = (os.environ.get("SERVICENOW_URL") or os.environ.get("SNOW_URL") or "").strip()
    snow_user = (os.environ.get("SERVICENOW_USER") or os.environ.get("SNOW_USER") or "").strip()
    snow_pass = (os.environ.get("SERVICENOW_PASSWORD") or os.environ.get("SNOW_PASSWORD") or "").strip()
    if snow_url and snow_user and snow_pass:
        client = itsm.ServiceNowITSMClient(snow_url, snow_user, snow_pass)
        ticket = client.upsert_incident(payload)
    else:
        ticket = {
            "action": "dry_run",
            "number": payload.fingerprint,
            "sys_id": "",
            "fingerprint": payload.fingerprint,
            "note": "ServiceNow credentials not configured",
        }
    return {
        "ok": True,
        "action": "open_itsm",
        "incident_id": incident_id,
        "summary": f"ITSM {ticket['action']} for {incident_id}: {ticket.get('number', payload.fingerprint)}",
        "details": ticket,
    }


def _handle_blast_radius(incident_id: str, context: dict[str, Any]) -> dict[str, Any]:
    affected = [str(d) for d in (context.get("devices") or []) if d]
    neighbors: set[str] = set()

    configs = context.get("configs")
    topo = context.get("topology")
    if isinstance(configs, list) and configs:
        built = _topology.build_topology(str(context.get("site") or "chatops"), configs)
        affected_set = {d.lower() for d in affected}
        for edge in built.edges:
            if edge.src.lower() in affected_set and edge.dst.lower() not in affected_set:
                neighbors.add(edge.dst)
            elif edge.dst.lower() in affected_set and edge.src.lower() not in affected_set:
                neighbors.add(edge.src)
    elif isinstance(topo, dict):
        affected_set = {d.lower() for d in affected}
        for link in topo.get("links") or topo.get("cables") or []:
            a = str(link.get("src") or link.get("a") or link.get("device_a") or "")
            b = str(link.get("dst") or link.get("b") or link.get("device_b") or "")
            if a and b:
                if a.lower() in affected_set and b.lower() not in affected_set:
                    neighbors.add(b)
                elif b.lower() in affected_set and a.lower() not in affected_set:
                    neighbors.add(a)

    sorted_neighbors = sorted(neighbors)
    return {
        "ok": True,
        "action": "blast_radius",
        "incident_id": incident_id,
        "summary": (
            f"Blast radius for {incident_id}: {len(affected)} direct device(s), "
            f"{len(sorted_neighbors)} 1-hop neighbor(s)."
        ),
        "details": {
            "affected_devices": affected,
            "one_hop_neighbors": sorted_neighbors,
            "total_reach": len(set(affected) | neighbors),
        },
    }


def dispatch_action(
    *,
    platform: str,
    action: str,
    incident_id: str,
    actor_name: str,
    remote: str = "",
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate, audit, and execute one ChatOps interactive action."""
    if action not in SUPPORTED_ACTIONS:
        audit.record(
            f"chatops.{action or 'unknown'}",
            target=incident_id,
            outcome="denied",
            detail={"platform": platform, "reason": "unsupported_action"},
            actor=audit.Actor(name=actor_name, role="chatops", remote=remote),
        )
        raise ValueError(f"unsupported ChatOps action: {action!r}")
    if not incident_id:
        audit.record(
            f"chatops.{action}",
            target="",
            outcome="denied",
            detail={"platform": platform, "reason": "missing_incident_id"},
            actor=audit.Actor(name=actor_name, role="chatops", remote=remote),
        )
        raise ValueError("incident_id is required")

    ctx = context or {}
    actor = audit.Actor(name=actor_name, role="chatops", remote=remote)
    with audit.actor_scope(actor):
        if action == "acknowledge":
            result = _handle_acknowledge(incident_id, actor_name, platform)
        elif action == "deep_triage":
            result = _handle_deep_triage(incident_id, ctx)
        elif action == "open_itsm":
            result = _handle_open_itsm(incident_id, ctx)
        else:
            result = _handle_blast_radius(incident_id, ctx)
        audit.record(
            f"chatops.{action}",
            target=incident_id,
            outcome="ok",
            detail={"platform": platform, "summary": result["summary"]},
            actor=actor,
        )
        return result


def format_slack_response(result: dict[str, Any]) -> dict[str, Any]:
    """Format an action result as a sanitized Slack Block Kit payload."""
    summary = _slack_escape(result.get("summary", ""))
    action = _slack_escape(result.get("action", ""))
    incident_id = _slack_escape(result.get("incident_id", ""))
    return {
        "response_type": "in_channel",
        "text": summary,
        "blocks": [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*netlog-ai ChatOps* (`{action}` · `{incident_id}`)\n{summary}"},
            }
        ],
        "result": result,
    }


def format_teams_response(result: dict[str, Any]) -> dict[str, Any]:
    """Format an action result as a sanitized Microsoft Teams Adaptive Card."""
    summary = _clean(result.get("summary", ""))
    action = _clean(result.get("action", ""))
    incident_id = _clean(result.get("incident_id", ""))
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": f"netlog-ai ChatOps ({action} · {incident_id})",
                            "weight": "Bolder",
                        },
                        {"type": "TextBlock", "text": summary, "wrap": True},
                    ],
                },
            }
        ],
        "result": result,
    }
