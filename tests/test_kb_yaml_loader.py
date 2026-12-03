"""Tests for declarative YAML KB packs, schema validation, ReDoS guard, and custom KB dir."""
from __future__ import annotations

import json
import logging

import jsonschema
import pytest
import yaml

from ai_log_analyzer import kb, kb_loader, kb_vendor

pytestmark = pytest.mark.unit


def test_builtin_yaml_packs_validate_against_schema():
    schema = json.loads(kb_loader.SCHEMA_PATH.read_text(encoding="utf-8"))
    pack_files = sorted(kb_loader.VENDORS_DIR.glob("*.yaml"))
    assert len(pack_files) >= 6
    expected_vendors = {"fortinet.yaml", "panos.yaml", "cisco.yaml", "arista.yaml", "juniper.yaml", "sdwan.yaml"}
    assert expected_vendors.issubset({p.name for p in pack_files})

    for pf in pack_files:
        doc = yaml.safe_load(pf.read_text(encoding="utf-8"))
        jsonschema.validate(instance=doc, schema=schema)


def test_kb_vendor_facade_parity_with_yaml_loader():
    kb_loader.clear_cache()
    prepend, categories = kb_loader.load_vendor_kb()
    assert kb_vendor.PREPEND == prepend
    assert kb_vendor.CATEGORIES == categories
    assert "bgp_max_prefix" in prepend["routing"]
    assert "sdwan" in categories and "firewall" in categories
    assert kb.lookup("sdwan", "SD-WAN SLA probe failed")["root_cause"]
    assert kb.lookup("routing", "BGP hold timer expired")["root_cause"] == prepend["routing"]["bgp_hold_timer"]["root_cause"]


def test_redos_pattern_is_rejected():
    with pytest.raises(ValueError, match="ReDoS|nested quantifier|unsafe"):
        kb_loader.validate_regex_safety(r"(a+)+$")


def test_custom_kb_dir_loads_valid_rule_and_skips_invalid(tmp_path, monkeypatch, caplog):
    valid = {
        "version": 1,
        "vendor": "multi",
        "rules": [
            {
                "id": "custom.test.rule",
                "key": "custom_test_rule",
                "vendor": "multi",
                "category": "routing",
                "placement": "prepend",
                "priority": 5,
                "severity": "high",
                "pattern": r"custom test bgp fault",
                "entity_extractors": ["peer_ip"],
                "rca_hint": "Custom BGP fault detected in test pack.",
                "remediation_ref": "routing/custom_test_rule",
                "enabled": True,
                "root_cause": "Custom BGP fault detected in test pack.",
                "risk": "Test routing risk.",
                "timeline": "P2 — test timeline.",
                "resolution_steps": ["Check custom BGP neighbor"],
                "cli_junos": ["show bgp summary"],
                "cli_eos": ["show ip bgp summary"],
                "phases": [
                    {
                        "name": n,
                        "goal": f"{n} goal",
                        "actions": [{"cli": {"junos": "show bgp summary"}, "expected": "Established"}],
                    }
                    for n in ("Diagnose", "Mitigate", "Remediate", "Verify", "Optimize")
                ],
                "preventive_config": ["# keep custom check"],
                "monitoring": ["Alert on custom fault"],
            }
        ],
    }
    (tmp_path / "custom.yaml").write_text(yaml.safe_dump(valid), encoding="utf-8")
    (tmp_path / "broken.yaml").write_text(":::not: [valid: yaml", encoding="utf-8")
    (tmp_path / "bad_schema.yaml").write_text(yaml.safe_dump({"version": 1, "vendor": "cisco", "rules": [{"id": "x"}]}), encoding="utf-8")

    kb_loader.clear_cache()
    monkeypatch.setenv("NETLOG_CUSTOM_KB_DIR", str(tmp_path))
    with caplog.at_level(logging.WARNING):
        prepend, _ = kb_loader.load_vendor_kb()

    assert "custom_test_rule" in prepend["routing"]
    assert any("broken.yaml" in rec.message or "bad_schema.yaml" in rec.message for rec in caplog.records)
    kb_loader.clear_cache()


def test_custom_kb_dir_rejects_traversal(tmp_path, monkeypatch, caplog):
    kb_loader.clear_cache()
    monkeypatch.setenv("NETLOG_CUSTOM_KB_DIR", str(tmp_path / ".." / "etc"))
    with caplog.at_level(logging.WARNING):
        rules = kb_loader.load_custom_kb_rules()
    assert rules == []
    assert any("traversal" in rec.message.lower() or "does not exist" in rec.message.lower() for rec in caplog.records)
    kb_loader.clear_cache()
