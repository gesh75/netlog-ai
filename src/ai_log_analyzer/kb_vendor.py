"""Backward-compatible facade delegating vendor KB packs to ``kb_loader.py``."""
from __future__ import annotations

from typing import Any

from ai_log_analyzer import kb_loader

PREPEND: dict[str, dict[str, dict[str, Any]]]
CATEGORIES: dict[str, dict[str, dict[str, Any]]]
PREPEND, CATEGORIES = kb_loader.load_vendor_kb()


def merge_into(kb: dict[str, dict[str, dict[str, Any]]]) -> None:
    """Prepend vendor entries per category and add new categories (idempotent)."""
    kb_loader.merge_into(kb)
