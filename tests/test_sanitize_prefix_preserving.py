"""Tests for prefix-preserving IPv4 pseudonymization and reversible SanitizeVault."""
from __future__ import annotations

import ipaddress

import pytest

from ai_log_analyzer import sanitize as san_mod
from ai_log_analyzer.sanitize_vault import SanitizeVault

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _clean_pseudonym_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("NETLOG_SANITIZE_PREFIX_PRESERVING", raising=False)
    monkeypatch.setenv("AI_LOG_ANALYZER_PSEUDONYM_KEY", "unit-test-prefix-key-v1")
    san_mod._reset_pseudonym_key()
    yield
    san_mod._reset_pseudonym_key()


def test_prefix_preserving_keeps_same_slash24_and_slash16_subnets() -> None:
    # RFC 5737 documentation addresses.
    a = san_mod.pseudonymize_ipv4_prefix_preserving("198.51.100.10")
    b = san_mod.pseudonymize_ipv4_prefix_preserving("198.51.100.25")
    c = san_mod.pseudonymize_ipv4_prefix_preserving("198.51.200.10")
    d = san_mod.pseudonymize_ipv4_prefix_preserving("203.0.113.10")

    assert a != "198.51.100.10"
    assert a != b

    # Same /24 stays in the same anonymized /24.
    assert ipaddress.IPv4Network(f"{a}/24", strict=False) == ipaddress.IPv4Network(f"{b}/24", strict=False)
    # Different /24 in same /16 stays in the same anonymized /16 but distinct /24.
    assert ipaddress.IPv4Network(f"{a}/16", strict=False) == ipaddress.IPv4Network(f"{c}/16", strict=False)
    assert ipaddress.IPv4Network(f"{a}/24", strict=False) != ipaddress.IPv4Network(f"{c}/24", strict=False)
    # Different /16 maps to a distinct /16.
    assert ipaddress.IPv4Network(f"{a}/16", strict=False) != ipaddress.IPv4Network(f"{d}/16", strict=False)


def test_prefix_preserving_is_bijective_and_key_dependent() -> None:
    key_a = b"session-secret-alpha"
    key_b = b"session-secret-bravo"

    seen: set[str] = set()
    for host_octet in range(1, 101):
        anon = san_mod.pseudonymize_ipv4_prefix_preserving(f"198.51.100.{host_octet}", key=key_a)
        seen.add(anon)
    assert len(seen) == 100

    first_a = san_mod.pseudonymize_ipv4_prefix_preserving("198.51.100.1", key=key_a)
    first_a_repeat = san_mod.pseudonymize_ipv4_prefix_preserving("198.51.100.1", key=key_a)
    first_b = san_mod.pseudonymize_ipv4_prefix_preserving("198.51.100.1", key=key_b)
    assert first_a == first_a_repeat
    assert first_a != first_b


def test_sanitize_gates_prefix_preserving_on_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    # Use public-routable synthetic test IPs (not in Python's is_private/is_reserved set)
    # to test _mask_public_ipv4 behavior directly.
    sample = "bgp neighbor 93.184.216.10 and 93.184.216.20"

    default_out, count_default = san_mod.sanitize(sample, mask_pii=True)
    assert count_default == 2
    assert "PUB-" in default_out

    monkeypatch.setenv("NETLOG_SANITIZE_PREFIX_PRESERVING", "1")
    pfx_out, count_pfx = san_mod.sanitize(sample, mask_pii=True)
    assert count_pfx == 2
    assert "PUB-" not in pfx_out
    assert "93.184.216.10" not in pfx_out
    assert "93.184.216.20" not in pfx_out

    anon_ips = [tok for tok in pfx_out.split() if tok.count(".") == 3]
    assert len(anon_ips) == 2
    assert ipaddress.IPv4Network(f"{anon_ips[0]}/24", strict=False) == ipaddress.IPv4Network(
        f"{anon_ips[1]}/24", strict=False
    )

    # Idempotency: re-sanitizing already-pseudonymized text leaves it unchanged.
    second_out, _ = san_mod.sanitize(pfx_out, mask_pii=True)
    assert second_out == pfx_out


def test_sanitize_vault_prefix_preserving_reversible_roundtrip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETLOG_SANITIZE_PREFIX_PRESERVING", "1")
    vault = SanitizeVault()

    raw = (
        "leaf-01 BGP peer 10.20.30.1 -> 10.20.30.2 in 10.20.30.0/24 "
        "and edge 198.51.100.10 (AS 65101) lost route to 198.51.100.25"
    )
    tokenized = vault.tokenize(raw, hosts=["leaf-01"])

    assert "<HOST_1>" in tokenized
    assert "<ASN_1>" in tokenized
    assert "<IP_1>" not in tokenized
    assert "10.20.30.1" not in tokenized
    assert "10.20.30.2" not in tokenized
    assert "198.51.100.10" not in tokenized
    assert "198.51.100.25" not in tokenized

    m = vault.mapping
    assert ipaddress.IPv4Network(f"{m['10.20.30.1']}/24", strict=False) == ipaddress.IPv4Network(
        f"{m['10.20.30.2']}/24", strict=False
    )
    assert ipaddress.IPv4Network(f"{m['198.51.100.10']}/24", strict=False) == ipaddress.IPv4Network(
        f"{m['198.51.100.25']}/24", strict=False
    )

    # Simulate an LLM response referencing the anonymized IPs plus an unknown IP.
    llm_reply = (
        f"Check <HOST_1> BGP session between {m['10.20.30.1']} and {m['10.20.30.2']} "
        f"plus {m['198.51.100.10']}/24 (ignore hallucinated 203.0.113.99)."
    )
    restored = vault.detokenize(llm_reply)
    assert "leaf-01" in restored
    assert "10.20.30.1" in restored
    assert "10.20.30.2" in restored
    assert "198.51.100.10/24" in restored
    assert "203.0.113.99" in restored


def test_sanitize_vault_clear_and_eviction_drop_reverse_ip_map() -> None:
    vault = SanitizeVault(max_entries=2, prefix_preserving=True, secret_key=b"evict-test-key")
    t1 = vault.tokenize("peer 198.51.100.1")
    _ = vault.tokenize("peer 198.51.100.2")
    _ = vault.tokenize("peer 198.51.100.3")  # evicts 198.51.100.1

    # Evicted IP must not reverse-map.
    assert vault.detokenize(t1) == t1

    vault.clear()
    assert len(vault) == 0
    assert vault.mapping == {}
