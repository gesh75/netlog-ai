"""Flask Blueprint: v3.1 Practical NetOps Triage Pack API routes (/api/v2/*).

Exposes:
- POST /api/v2/triage/bundle         : Offline show tech-support / support-bundle triage
- POST /api/v2/changes/config-diff   : Semantic before/after config-change forensics
- POST /api/v2/incidents/mtti        : Mean Time to Innocence (MTTI) Proof Pack & Blast-Radius Brief
- POST /api/v2/incidents/verify-pack : Entity-filled read-only Live Verification Command Pack
- POST /api/v2/incidents/feedback    : Engineer triage feedback (confirmed_rca / false_positive / known_noise)
- GET/POST /api/v2/maintenance       : Structured maintenance window management
- DELETE /api/v2/maintenance/<id>    : Remove maintenance window
"""
from __future__ import annotations

import re
from typing import Any

from flask import Blueprint, Response, jsonify, request

from ai_log_analyzer import (
    audit,
    bundle_triage,
    changes,
    live_probe,
    maintenance,
    memory,
    mtti,
    verify_pack,
)
from ai_log_analyzer.sanitize import sanitize
from ai_log_analyzer.web.app import _body_fields, _scrub_tree, require_role

bp = Blueprint("netops_v2", __name__)

_WINDOW_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_DETAIL_MAX_CHARS = 300


def _reject(action: str, exc: Exception, message: str) -> tuple[Any, int]:
    """Audit the validation failure, return a fixed (non-reflective) HTTP 400."""
    detail = sanitize(str(exc)[:_DETAIL_MAX_CHARS])[0]
    audit.record(action, outcome="rejected", detail={"error_type": type(exc).__name__, "error": detail})
    return jsonify({"ok": False, "error": message}), 400


def _strict_bool(body: dict[str, Any], key: str) -> bool | None:
    """Return the JSON boolean for ``key`` (default False); None if it is not a bool."""
    value = body.get(key, False)
    return value if isinstance(value, bool) else None


@bp.route("/api/v2/triage/bundle", methods=["POST"])
@require_role("operator", "triage.bundle", _body_fields("vendor", "format"))
def api_v2_triage_bundle() -> tuple[Any, int] | Any:
    """Analyze a pasted or uploaded multi-section support bundle offline."""
    vendor = ""
    fmt = "json"
    raw_text = ""

    if "file" in request.files:
        upload = request.files["file"]
        raw_bytes = upload.read(bundle_triage.MAX_BUNDLE_BYTES + 1)
        if len(raw_bytes) > bundle_triage.MAX_BUNDLE_BYTES:
            return jsonify({"ok": False, "error": "uploaded bundle exceeds 5 MiB limit"}), 413
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        vendor = str(request.form.get("vendor") or "").strip()
        fmt = str(request.form.get("format") or "json").strip().lower()
    else:
        body = request.get_json(silent=True) or {}
        raw_text = str(body.get("text") or body.get("bundle") or "")
        vendor = str(body.get("vendor") or "").strip()
        fmt = str(body.get("format") or "json").strip().lower()

    if not raw_text.strip():
        return jsonify({"ok": False, "error": "bundle text or file upload is required"}), 400
    try:
        report = bundle_triage.triage_bundle(raw_text, vendor_hint=vendor)
    except ValueError as exc:
        return _reject("triage.bundle", exc, "invalid support bundle")

    cleaned = _scrub_tree(report, {})
    if fmt == "markdown":
        return Response(cleaned.get("tac_summary_markdown", ""), mimetype="text/markdown; charset=utf-8")
    return jsonify({"ok": True, **cleaned})


@bp.route("/api/v2/changes/config-diff", methods=["POST"])
@require_role("operator", "changes.config_diff", _body_fields("vendor", "change_timestamp", "incident_timestamp"))
def api_v2_config_diff() -> tuple[Any, int] | Any:
    """Run semantic before/after config diffing correlated against incident context."""
    body = request.get_json(silent=True) or {}
    before = body.get("before")
    after = body.get("after")
    if not isinstance(before, str) or not isinstance(after, str):
        return jsonify({"ok": False, "error": "'before' and 'after' config strings are required"}), 400

    try:
        result = changes.correlate_config_diff(
            before,
            after,
            incident=body.get("incident") if isinstance(body.get("incident"), dict) else None,
            incident_log=str(body.get("incident_log") or ""),
            vendor_hint=str(body.get("vendor") or ""),
            change_timestamp=str(body.get("change_timestamp") or ""),
            incident_timestamp=str(body.get("incident_timestamp") or ""),
        )
    except ValueError as exc:
        return _reject("changes.config_diff", exc, "invalid config diff input")
    return jsonify({"ok": True, **_scrub_tree(result, {})})


@bp.route("/api/v2/incidents/mtti", methods=["POST"])
@require_role("viewer")
def api_v2_incidents_mtti() -> tuple[Any, int] | Any:
    """Generate a Mean Time to Innocence (MTTI) Proof Pack & Blast-Radius Brief."""
    body = request.get_json(silent=True) or {}
    log_text = str(body.get("log_text") or "")
    if len(log_text.encode("utf-8", errors="ignore")) > bundle_triage.MAX_BUNDLE_BYTES:
        return jsonify({"ok": False, "error": "log_text exceeds 5 MiB limit"}), 413

    proof = mtti.generate_mtti_proof(
        log_text=log_text,
        site=str(body.get("site") or "").strip(),
        device=str(body.get("device") or "").strip(),
        src_ip=str(body.get("src_ip") or "").strip(),
        dst_ip=str(body.get("dst_ip") or "").strip(),
        vrf=str(body.get("vrf") or "").strip(),
        incident_id=str(body.get("incident_id") or "").strip(),
        window_start=str(body.get("window_start") or "").strip(),
        window_end=str(body.get("window_end") or "").strip(),
        netbox=body.get("netbox") if isinstance(body.get("netbox"), dict) else None,
        topology=body.get("topology") if isinstance(body.get("topology"), dict) else None,
    )
    return jsonify({"ok": True, **_scrub_tree(proof, {})})


@bp.route("/api/v2/incidents/verify-pack", methods=["POST"])
@require_role("operator", "incident.verify_pack", _body_fields("device", "vendor", "category", "execute"))
def api_v2_verify_pack() -> tuple[Any, int] | Any:
    """Build (and optionally execute read-only) a Live Verification Command Pack."""
    body = request.get_json(silent=True) or {}
    category = str(body.get("category") or "general").strip()
    root_cause = str(body.get("root_cause") or body.get("description") or "").strip()
    vendor = str(body.get("vendor") or "generic").strip()
    device = str(body.get("device") or "").strip()
    execute = _strict_bool(body, "execute")
    if execute is None:
        return jsonify({"ok": False, "error": "'execute' must be a JSON boolean"}), 400

    pack = verify_pack.build_verification_pack(
        category=category,
        root_cause=root_cause,
        vendor=vendor,
        device=device,
        peer_ip=str(body.get("peer_ip") or "").strip(),
        interface=str(body.get("interface") or "").strip(),
        vrf=str(body.get("vrf") or "").strip(),
        tunnel_id=str(body.get("tunnel_id") or "").strip(),
    )

    execution = None
    if execute:
        if not live_probe.is_live_probe_enabled():
            return jsonify({
                "ok": False,
                "error": "live probe is disabled (set NETLOG_LIVE_PROBE_ENABLED=1)",
                "verification_pack": pack.to_dict(),
            }), 503
        execution = verify_pack.execute_verification_pack(pack)

    payload: dict[str, Any] = {"ok": True, "verification_pack": _scrub_tree(pack.to_dict(), {})}
    if execution is not None:
        payload["execution"] = _scrub_tree(execution, {})
    return jsonify(payload)


@bp.route("/api/v2/incidents/feedback", methods=["POST"])
@require_role(
    "operator",
    "incident.feedback",
    _body_fields("feedback_type", "description", "incident_id", "ticket_id", "create_suppression"),
)
def api_v2_incident_feedback() -> tuple[Any, int] | Any:
    """Record engineer triage feedback, update incident memory, and optionally suppress noise."""
    body = request.get_json(silent=True) or {}
    feedback_type = str(body.get("feedback_type") or "").strip()
    if not feedback_type:
        return jsonify({"ok": False, "error": "feedback_type is required"}), 400
    create_suppression = _strict_bool(body, "create_suppression")
    if create_suppression is None:
        return jsonify({"ok": False, "error": "'create_suppression' must be a JSON boolean"}), 400
    raw_devs = body.get("devices")
    devices = [str(d) for d in raw_devs] if isinstance(raw_devs, list) else []
    try:
        res = memory.submit_engineer_feedback(
            feedback_type=feedback_type,
            description=str(body.get("description") or ""),
            inc_id=str(body.get("incident_id") or ""),
            resolution_note=str(body.get("resolution_note") or body.get("resolution") or ""),
            ticket_id=str(body.get("ticket_id") or ""),
            devices=devices,
            category=str(body.get("category") or ""),
            severity=str(body.get("severity") or "medium"),
            actor=audit.current_actor().name,
            create_suppression=create_suppression,
        )
    except ValueError as exc:
        return _reject("incident.feedback", exc, "invalid feedback submission")
    return jsonify(_scrub_tree(res, {}))


@bp.route("/api/v2/maintenance", methods=["GET"])
@require_role("viewer")
def api_v2_maintenance_list() -> tuple[Any, int] | Any:
    store = maintenance.get_maintenance_store()
    if store is None:
        return jsonify({"ok": True, "configured": False, "windows": []})
    return jsonify({
        "ok": True,
        "configured": True,
        "windows": [w.to_dict() for w in store.list_windows()],
    })


@bp.route("/api/v2/maintenance", methods=["POST"])
@require_role("operator", "maintenance.add", _body_fields("ticket_id", "start_utc", "end_utc"))
def api_v2_maintenance_add() -> tuple[Any, int] | Any:
    store = maintenance.get_maintenance_store()
    if store is None:
        return jsonify({
            "ok": False,
            "error": "maintenance window store not configured (set NETLOG_MAINTENANCE_FILE)",
        }), 503
    body = request.get_json(silent=True) or {}
    payload = dict(body)
    payload.setdefault("created_by", audit.current_actor().name)
    try:
        win = maintenance.MaintenanceWindow.from_dict(payload)
    except ValueError as exc:
        return _reject("maintenance.add", exc, "invalid maintenance window")
    saved = store.add(win)
    return jsonify({"ok": True, "window": saved.to_dict()}), 201


@bp.route("/api/v2/maintenance/<window_id>", methods=["DELETE"])
@require_role("operator", "maintenance.remove")
def api_v2_maintenance_delete(window_id: str) -> tuple[Any, int] | Any:
    if not _WINDOW_ID_RE.fullmatch(window_id):
        return jsonify({"ok": False, "error": "invalid window_id"}), 400
    store = maintenance.get_maintenance_store()
    if store is None:
        return jsonify({
            "ok": False,
            "error": "maintenance window store not configured (set NETLOG_MAINTENANCE_FILE)",
        }), 503
    if not store.remove(window_id):
        return jsonify({"ok": False, "error": f"unknown maintenance window {window_id}"}), 404
    return jsonify({"ok": True, "removed": window_id})
