"""Focused tests for the analyzer hardening helpers (fail-closed coercion).

Covers ``_cap_display``, ``_valid_hostnames``, ``_clamp_score``,
``_as_text``, ``_is_complete_phase_set``, ``_split_bullets``, the streaming
``_dedup_events`` contract, and the ``entity_hints`` hostname-token filter.
"""
from __future__ import annotations

import inspect

import pytest

from ai_log_analyzer import analyzer, llm
from ai_log_analyzer.adapters.file import parse_lines

pytestmark = pytest.mark.unit


def test_cap_display_passes_through_at_or_under_cap() -> None:
    assert analyzer._cap_display("short") == "short"
    exact = "x" * analyzer._DISPLAY_CAP
    assert analyzer._cap_display(exact) == exact


def test_cap_display_truncates_to_cap_with_marker() -> None:
    out = analyzer._cap_display("x" * 1000)
    assert len(out) == analyzer._DISPLAY_CAP
    assert out.endswith(analyzer._TRUNCATION_SUFFIX)
    assert out.startswith("x")


def test_valid_hostnames_filters_non_tokens() -> None:
    assert analyzer._valid_hostnames(None) == []
    hosts = ["leaf1", " spine-2 ", "bad host", "host;rm -rf", "", "-lead", "sw_1.example", 42, None]
    assert analyzer._valid_hostnames(hosts) == ["leaf1", "spine-2", "sw_1.example"]


def test_clamp_score() -> None:
    assert analyzer._clamp_score(150) == 100
    assert analyzer._clamp_score(-5) == 0
    assert analyzer._clamp_score(42.9) == 42
    assert analyzer._clamp_score("77") == 77
    assert analyzer._clamp_score("not-a-number") == 0
    assert analyzer._clamp_score(None, default=7) == 7
    assert analyzer._clamp_score(True, default=3) == 3


def test_as_text() -> None:
    assert analyzer._as_text("abc") == "abc"
    assert analyzer._as_text(3) == "3"
    assert analyzer._as_text(2.5) == "2.5"
    assert analyzer._as_text(None, fallback="n/a") == "n/a"
    assert analyzer._as_text(["x"], fallback="n/a") == "n/a"
    assert analyzer._as_text({"k": "v"}, fallback="n/a") == "n/a"


def _phases(*names: str, empty: str = "") -> list[dict]:
    return [
        {"name": name, "actions": [] if name == empty else [{"cli": "show version"}]}
        for name in names
    ]


def test_is_complete_phase_set() -> None:
    complete = _phases("Diagnose", "Mitigate", "Remediate", "Verify", "Optimize")
    assert analyzer._is_complete_phase_set(complete) is True
    missing = _phases("Diagnose", "Mitigate", "Remediate", "Verify")
    assert analyzer._is_complete_phase_set(missing) is False
    empty_actions = _phases("Diagnose", "Mitigate", "Remediate", "Verify", "Optimize", empty="Verify")
    assert analyzer._is_complete_phase_set(empty_actions) is False
    assert analyzer._is_complete_phase_set([]) is False


def test_split_bullets_basic_and_wrapped() -> None:
    text = "• First bullet\n  wrapped onto a second line\n• Second bullet\n"
    assert analyzer._split_bullets(text) == [
        "First bullet wrapped onto a second line",
        "Second bullet",
    ]


def test_split_bullets_numbered_and_preamble() -> None:
    text = "Here is the summary:\n1. First step\n2) Second step\n"
    assert analyzer._split_bullets(text) == ["First step", "Second step"]


def test_split_bullets_drops_truncated_tail_and_caps() -> None:
    text = "• Done properly.\n• Cut off mid senten"
    assert analyzer._split_bullets(text) == ["Done properly."]
    many = "".join(f"• Item {i}.\n" for i in range(8))
    assert len(analyzer._split_bullets(many)) == 6


def test_dedup_events_is_lazy_generator() -> None:
    lines = [
        "<189>Nov  5 10:01:02 host1 Test: interface down\n",
        "<189>Nov  5 10:01:03 host1 Test: interface down\n",
    ]
    result = analyzer._dedup_events(parse_lines(iter(lines)))
    assert inspect.isgenerator(result)
    assert len(list(result)) >= 1


def test_entity_hints_filters_non_token_and_stoplist_hosts() -> None:
    with llm.entity_hints(hosts=["leaf1", "bad host", "host;evil", "-lead", "under_score", "Switch"]):
        hosts = llm._HINTS.get().hosts
    assert hosts == frozenset({"leaf1", "under_score"})
