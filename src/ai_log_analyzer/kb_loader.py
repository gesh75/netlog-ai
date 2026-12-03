"""Declarative YAML Knowledge Base loader with schema & ReDoS validation.

Loads built-in vendor rule packs from ``data/kb/vendors/*.yaml`` and optional
user-defined packs from ``NETLOG_CUSTOM_KB_DIR``. Every rule is validated
against ``data/kb/schema.json`` and checked for ReDoS-safe regexes before
compiling.
"""
from __future__ import annotations

import json
import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import regex
import yaml

log = logging.getLogger(__name__)

_KB_DIR = Path(__file__).resolve().parent / "data" / "kb"
SCHEMA_PATH = _KB_DIR / "schema.json"
VENDORS_DIR = _KB_DIR / "vendors"

_REQUIRED_RULE_KEYS = (
    "id",
    "vendor",
    "category",
    "severity",
    "pattern",
    "entity_extractors",
    "rca_hint",
    "remediation_ref",
    "enabled",
)
_VALID_VENDORS = frozenset({"fortinet", "panos", "cisco", "arista", "juniper", "sdwan", "multi"})
_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*(?:\+|\*|\{\d+,\})\s*\)(?:\+|\*|\{\d+,)")
_MAX_PATTERN_LEN = 512
_REDOS_PROBES = ("a" * 32 + "!", "\t" * 32 + "!", "0" * 32 + "x")


def validate_regex_safety(pattern: str) -> regex.Pattern[str]:
    """Compile ``pattern`` after checking for ReDoS nested quantifiers and backtracking."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    if len(pattern) > _MAX_PATTERN_LEN:
        raise ValueError(f"pattern exceeds max length ({_MAX_PATTERN_LEN})")
    if _NESTED_QUANTIFIER_RE.search(pattern):
        raise ValueError(f"unsafe nested quantifier in pattern: {pattern!r}")
    try:
        compiled = regex.compile(pattern, regex.IGNORECASE)
    except regex.error as exc:
        raise ValueError(f"invalid regex {pattern!r}: {exc}") from exc
    for probe in _REDOS_PROBES:
        try:
            compiled.search(probe, timeout=0.05)
        except TimeoutError as exc:
            raise ValueError(f"ReDoS timeout on pattern {pattern!r}") from exc
    return compiled


@lru_cache(maxsize=1)
def load_schema() -> dict[str, Any]:
    """Load the JSON Schema for vendor KB rule packs."""
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validate_rule_structure(rule: dict[str, Any]) -> list[str]:
    """Pure-Python structural validation matching ``schema.json`` (no optional deps)."""
    errors: list[str] = []
    for k in _REQUIRED_RULE_KEYS:
        if k not in rule:
            errors.append(f"missing required field {k!r}")
    if errors:
        return errors
    if not isinstance(rule["id"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*", rule["id"]):
        errors.append("invalid rule id")
    if rule["vendor"] not in _VALID_VENDORS:
        errors.append(f"invalid vendor {rule['vendor']!r}")
    if not isinstance(rule["category"], str) or not rule["category"]:
        errors.append("category must be a non-empty string")
    if rule["severity"] not in _VALID_SEVERITIES:
        errors.append(f"invalid severity {rule['severity']!r}")
    if not isinstance(rule["enabled"], bool):
        errors.append("enabled must be a boolean")
    if not isinstance(rule["entity_extractors"], list):
        errors.append("entity_extractors must be a list")
    return errors


def validate_rule(rule: dict[str, Any]) -> None:
    """Validate one rule against structural schema rules and ReDoS safety."""
    if not isinstance(rule, dict):
        raise ValueError("rule must be a mapping")
    errs = _validate_rule_structure(rule)
    if errs:
        raise ValueError("; ".join(errs))
    validate_regex_safety(rule["pattern"])


def _validate_pack_document(doc: Any) -> list[dict[str, Any]]:
    """Validate a parsed YAML pack document using jsonschema (if available) + ReDoS checks."""
    if not isinstance(doc, dict):
        raise ValueError("YAML pack root must be a mapping")
    try:
        import jsonschema
        jsonschema.validate(instance=doc, schema=load_schema())
    except ImportError:
        pass
    except Exception as exc:
        raise ValueError(f"schema validation failed: {exc}") from exc

    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("pack 'rules' must be a non-empty list")
    validated: list[dict[str, Any]] = []
    for r in rules:
        validate_rule(r)
        if r.get("enabled", True):
            validated.append(r)
    return validated


def load_yaml_pack(path: Path) -> list[dict[str, Any]]:
    """Parse and validate one YAML pack file via ``yaml.safe_load``."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return _validate_pack_document(raw)


def load_custom_kb_rules(custom_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Load optional user YAML packs from ``NETLOG_CUSTOM_KB_DIR`` (fail-closed)."""
    raw_dir = str(custom_dir) if custom_dir is not None else os.environ.get("NETLOG_CUSTOM_KB_DIR", "").strip()
    if not raw_dir:
        return []
    if ".." in Path(raw_dir).parts:
        log.warning("NETLOG_CUSTOM_KB_DIR rejected (path traversal): %r", raw_dir)
        return []
    base = Path(raw_dir).expanduser().resolve()
    if not base.is_dir():
        log.warning("NETLOG_CUSTOM_KB_DIR does not exist or is not a directory: %s", base)
        return []

    rules: list[dict[str, Any]] = []
    for path in sorted(base.glob("*.y*ml")):
        if path.suffix.lower() not in (".yaml", ".yml"):
            continue
        try:
            resolved = path.resolve()
            if not resolved.is_relative_to(base):
                log.warning("Skipping custom KB file outside base dir: %s", path.name)
                continue
            rules.extend(load_yaml_pack(resolved))
        except Exception as exc:
            log.warning("Skipping invalid custom KB pack %s: %s", path.name, exc)
    return rules


def _to_kb_entry(rule: dict[str, Any]) -> dict[str, Any]:
    """Convert a declarative YAML rule back into the legacy ``kb.KB`` entry dict."""
    root_cause = rule.get("root_cause") or rule["rca_hint"]
    risk = rule.get("risk") or f"{rule['severity'].upper()} impact ({rule['remediation_ref']})."
    timeline = rule.get("timeline") or "P2 — investigate and mitigate."
    steps = list(rule.get("resolution_steps") or [rule["rca_hint"]])
    cli_junos = list(rule.get("cli_junos") or [])
    cli_eos = list(rule.get("cli_eos") or [])
    phases = list(rule.get("phases") or [])
    preventive = list(rule.get("preventive_config") or [])
    monitoring = list(rule.get("monitoring") or [])
    return {
        "match": rule["pattern"],
        "root_cause": root_cause,
        "risk": risk,
        "timeline": timeline,
        "rca": {
            "root_cause": root_cause,
            "risk": risk,
            "resolution_steps": steps,
            "cli_junos": cli_junos,
            "cli_eos": cli_eos,
            "timeline": timeline,
        },
        "phases": phases,
        "preventive_config": preventive,
        "monitoring": monitoring,
    }


@lru_cache(maxsize=4)
def _load_cached(custom_dir: str) -> tuple[dict[str, dict[str, dict[str, Any]]], dict[str, dict[str, dict[str, Any]]]]:
    all_rules: list[dict[str, Any]] = []
    for path in sorted(VENDORS_DIR.glob("*.yaml")):
        all_rules.extend(load_yaml_pack(path))
    all_rules.extend(load_custom_kb_rules(custom_dir or None))
    all_rules.sort(key=lambda r: (int(r.get("priority", 100)), r["id"]))

    prepend: dict[str, dict[str, dict[str, Any]]] = {}
    categories: dict[str, dict[str, dict[str, Any]]] = {}
    for rule in all_rules:
        cat = rule["category"]
        key = rule.get("key") or rule["id"].rsplit(".", 1)[-1]
        placement = rule.get("placement", "prepend")
        entry = _to_kb_entry(rule)
        if placement == "category":
            bucket = categories.setdefault(cat, {})
            bucket[key] = entry
            if rule.get("is_default"):
                bucket["_default"] = entry
        else:
            prepend.setdefault(cat, {})[key] = entry
    return prepend, categories


def load_vendor_kb(
    custom_dir: str | None = None,
) -> tuple[dict[str, dict[str, dict[str, Any]]], dict[str, dict[str, dict[str, Any]]]]:
    """Return ``(PREPEND, CATEGORIES)`` built from YAML packs (cached by ``NETLOG_CUSTOM_KB_DIR``)."""
    resolved = custom_dir if custom_dir is not None else os.environ.get("NETLOG_CUSTOM_KB_DIR", "").strip()
    return _load_cached(resolved)


def clear_cache() -> None:
    """Clear the cached KB pack loader (for tests)."""
    _load_cached.cache_clear()
    load_schema.cache_clear()


def merge_into(kb: dict[str, dict[str, dict[str, Any]]]) -> None:
    """Prepend vendor entries per category and add new categories (idempotent)."""
    prepend, categories = load_vendor_kb()
    for category, entries in prepend.items():
        existing = {k: v for k, v in kb.get(category, {}).items() if k not in entries}
        kb[category] = {**entries, **existing}
    for category, entries in categories.items():
        kb[category] = dict(entries)
