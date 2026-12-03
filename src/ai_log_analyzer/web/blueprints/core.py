"""Flask Blueprint: core routes (moved verbatim from web/app.py).

Pure restructure — no behaviour change. Shared auth helpers and
app-module state (API_TOKEN, SAMPLES_DIR, ...) are reached through
`ai_log_analyzer.web.app` so tests that monkeypatch that module
keep working.
"""
from __future__ import annotations

from flask import Blueprint, jsonify, send_from_directory

import ai_log_analyzer.web.app as web_app
from ai_log_analyzer import __version__, audit, llm, rbac
from ai_log_analyzer.adapters import network_tool
from ai_log_analyzer.sources.manager import manager as source_manager
from ai_log_analyzer.web.app import require_role

bp = Blueprint('core', __name__)


# ── UI ────────────────────────────────────────────────────────────────
@bp.route("/")
def index():
    return send_from_directory(str(web_app.STATIC_DIR), "index.html")


@bp.route("/static/vendor/<path:filename>")
def static_vendor(filename: str):
    return send_from_directory(str(web_app.STATIC_DIR / "vendor"), filename)

# ── Health + Probes + LLM control ─────────────────────────────────────
@bp.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "ok": True,
        "version": __version__,
        "network_tool_available": network_tool.is_available(),
        "auth": "rbac" if rbac.auth_enabled(web_app.API_TOKEN) else "dev",
        "audit": audit.is_enabled(),
    })


@bp.route("/healthz", methods=["GET"])
def healthz():
    """Lightweight liveness probe (no I/O, no external dependencies)."""
    return jsonify({"ok": True, "status": "alive", "version": __version__})


def _check_sqlite_wal(db: object) -> dict[str, object]:
    if db is None:
        return {"ok": True, "configured": False}
    try:
        conn = db.conn()  # type: ignore[attr-defined]
        mode_row = conn.execute("PRAGMA journal_mode").fetchone()
        conn.execute("SELECT 1").fetchone()
        mode = str(mode_row[0]).lower() if mode_row else ""
        return {"ok": mode == "wal", "configured": True, "journal_mode": mode}
    except Exception as exc:
        return {"ok": False, "configured": True, "error": str(exc)[:200]}


def _check_sources() -> dict[str, object]:
    ids = source_manager.list_ids()
    unhealthy: list[str] = []
    for sid in ids:
        src = source_manager.get(sid)
        if src is None:
            continue
        if hasattr(src, "stats"):
            try:
                st = src.stats()
                if isinstance(st, dict) and st.get("running") is False:
                    unhealthy.append(sid)
            except Exception:
                unhealthy.append(sid)
    return {"ok": len(unhealthy) == 0, "count": len(ids), "unhealthy": unhealthy}


def _check_backpressure(db: object) -> dict[str, object]:
    if db is None:
        return {"ok": True, "enabled": False, "warning": False, "total_drops": 0}
    try:
        bp_status = db.backpressure_status()  # type: ignore[attr-defined]
        warn = bool(bp_status.get("warning", False))
        return {
            "ok": not warn,
            "enabled": bool(bp_status.get("enabled", True)),
            "warning": warn,
            "total_drops": int(bp_status.get("total_drops", 0) or 0),
        }
    except Exception as exc:
        return {"ok": False, "enabled": True, "warning": True, "error": str(exc)[:200]}


@bp.route("/readyz", methods=["GET"])
def readyz():
    """Readiness probe verifying SQLite WAL health, registered sources, and backpressure."""
    from ai_log_analyzer.state_store import get_state_db

    db = get_state_db()
    checks = {
        "sqlite_wal": _check_sqlite_wal(db),
        "sources": _check_sources(),
        "backpressure": _check_backpressure(db),
    }
    ready = all(bool(c.get("ok")) for c in checks.values())
    status_code = 200 if ready else 503
    return jsonify({
        "ok": ready,
        "status": "ready" if ready else "not_ready",
        "version": __version__,
        "checks": checks,
    }), status_code

# ── Dashboard status bar ──────────────────────────────────────────────
@bp.route("/api/status/overview", methods=["GET"])
@require_role("viewer")
def api_status_overview():
    """One cheap poll for the header: spool depth, triage worker, LLM egress
    policy and vault stats, and who the caller is. No provider probing."""
    import time as _time

    from ai_log_analyzer.state_store import get_state_db
    from ai_log_analyzer.triage_worker import get_worker

    now = _time.time()
    db = get_state_db()
    spool: dict = {"enabled": db is not None, "sources": []}
    if db is not None:
        try:
            for row in db.spool_stats():
                row["age_s"] = round(now - row["last_received_at"], 1) if row["last_received_at"] else None
                spool["sources"].append(row)
            spool["rows"] = sum(r["rows"] for r in spool["sources"])
        except Exception as exc:   # sqlite3.Error — the bar must still render
            spool["error"] = str(exc)[:200]
    for sid in source_manager.list_ids():
        src = source_manager.get(sid)
        if hasattr(src, "stats"):
            try:
                spool.setdefault("listeners", []).append({"id": sid, **src.stats()})
            except Exception:
                pass
    worker = get_worker(create=False)
    triage: dict = {"configured": db is not None, "running": False}
    if worker is not None:
        st = worker.status()
        triage.update(running=st["running"], role=st["role"], sinks=st["sinks"],
                      window_events=st["window_events"], totals=st["totals"],
                      last_tick_at=(st.get("last_tick") or {}).get("at"),
                      spool_gap_rows=st.get("spool_gap_rows", {}),
                      pending_deliveries=st.get("pending_deliveries", 0),
                      sink_state=st.get("sink_state", {}))
    if db is not None:
        try:
            triage["tickets"] = db.triage_count()
        except Exception:
            pass
    backpressure: dict = {"enabled": False, "sources": [], "total_drops": 0, "warning": False}
    if db is not None:
        try:
            backpressure = db.backpressure_status()
        except Exception:
            pass
    actor = audit.current_actor()
    return jsonify({
        "generated_at": now,
        "spool": spool,
        "backpressure": backpressure,
        "triage": triage,
        "llm": llm.egress_policy(),
        "identity": {"name": actor.name, "role": actor.role,
                     "auth": "rbac" if rbac.auth_enabled(web_app.API_TOKEN) else "dev"},
        "audit": audit.is_enabled(),
    })
