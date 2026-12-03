"""Flask Blueprint: OTLP/HTTP JSON logs receiver (/v1/logs)."""
from __future__ import annotations

import json

from flask import Blueprint, jsonify, request

from ai_log_analyzer import metrics
from ai_log_analyzer.sources import otlp

bp = Blueprint("otlp", __name__)


@bp.route("/v1/logs", methods=["POST"])
def api_otlp_v1_logs():
    """Ingest OTLP/HTTP JSON ``resourceLogs`` payloads (opt-in via NETLOG_OTLP_ENABLED)."""
    if not otlp.is_otlp_enabled():
        return jsonify({"ok": False, "error": "OTLP receiver is disabled (set NETLOG_OTLP_ENABLED=1)"}), 503

    ok, reason = otlp.verify_otlp_bearer(request.headers.get("Authorization", ""))
    if not ok:
        return jsonify({"ok": False, "error": f"OTLP auth failed: {reason}"}), 401

    raw_body = request.get_data()
    max_bytes = otlp.otlp_max_payload_bytes()
    if len(raw_body) > max_bytes:
        otlp.get_otlp_buffer().record_oversize()
        return jsonify({"ok": False, "error": f"payload exceeds NETLOG_OTLP_MAX_BYTES ({max_bytes})"}), 413

    try:
        payload = json.loads(raw_body.decode("utf-8", errors="replace") or "{}")
        events = otlp.parse_otlp_logs(payload)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    accepted = otlp.get_otlp_buffer().ingest(events)
    metrics.observe_otlp_events(accepted)
    return jsonify({"accepted": accepted, "partialSuccess": {}})
