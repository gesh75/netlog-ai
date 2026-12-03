"""Flask Blueprint: bidirectional ChatOps endpoints for Slack and Microsoft Teams."""
from __future__ import annotations

from flask import Blueprint, jsonify, request

from ai_log_analyzer import audit, chatops

bp = Blueprint("chatops", __name__)


@bp.route("/api/chatops/slack/interactions", methods=["POST"])
def api_chatops_slack_interactions():
    """Handle Slack interactive Block Kit callbacks (fail-closed HMAC-SHA256)."""
    raw_body = request.get_data()
    ts = request.headers.get("X-Slack-Request-Timestamp", "")
    sig = request.headers.get("X-Slack-Signature", "")
    ok, reason = chatops.verify_slack_signature(raw_body, ts, sig)
    if not ok:
        if reason == "not_configured":
            return jsonify({"ok": False, "error": "Slack signing secret is not configured"}), 503
        audit.record_throttled(
            "chatops.auth_failed",
            key=request.remote_addr or "unknown",
            target="slack",
            detail={"reason": reason},
        )
        return jsonify({"ok": False, "error": f"Slack signature verification failed: {reason}"}), 401

    try:
        parsed = chatops.parse_slack_payload(raw_body, request.content_type or "")
        result = chatops.dispatch_action(
            platform="slack",
            action=parsed["action"],
            incident_id=parsed["incident_id"],
            actor_name=parsed["actor"],
            remote=request.remote_addr or "",
            context=parsed["context"],
        )
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify(chatops.format_slack_response(result))


@bp.route("/api/chatops/teams/interactions", methods=["POST"])
def api_chatops_teams_interactions():
    """Handle Microsoft Teams Adaptive Card / webhook callbacks (fail-closed HMAC-SHA256)."""
    raw_body = request.get_data()
    auth = request.headers.get("Authorization", "")
    ok, reason = chatops.verify_teams_signature(raw_body, auth)
    if not ok:
        if reason == "not_configured":
            return jsonify({"ok": False, "error": "Teams HMAC secret is not configured"}), 503
        audit.record_throttled(
            "chatops.auth_failed",
            key=request.remote_addr or "unknown",
            target="teams",
            detail={"reason": reason},
        )
        return jsonify({"ok": False, "error": f"Teams signature verification failed: {reason}"}), 401

    try:
        parsed = chatops.parse_teams_payload(raw_body)
        result = chatops.dispatch_action(
            platform="teams",
            action=parsed["action"],
            incident_id=parsed["incident_id"],
            actor_name=parsed["actor"],
            remote=request.remote_addr or "",
            context=parsed["context"],
        )
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify(chatops.format_teams_response(result))
