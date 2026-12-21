"""Fortinet sanitizer gaps: serials, MACs, geo coordinates, ENC api-keys.

Every value below is synthetic/fabricated — no real serial, MAC,
coordinate or ENC blob from any capture belongs in this file.
"""
import pytest

from ai_log_analyzer.sanitize import sanitize, sanitize_report
from ai_log_analyzer.sanitize_vault import SanitizeVault

pytestmark = pytest.mark.unit

FAKE_ENC = "SH2FakeFakeFakeFakeFake1234567890ab="
FAKE_SERIALS = ["FG1E123456789012", "FGT81E1234567890", "FP221E0000000001", "S108E00000000001"]
FAKE_MACS = ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff"]


# ---------------------------------------------------------------- ENC blobs

def test_fortios_enc_api_key_redacted_by_default():
    out, n = sanitize(f"set api-key ENC {FAKE_ENC}")
    assert FAKE_ENC not in out
    assert out == "set api-key ENC <REDACTED>"
    assert n >= 1


def test_fortios_enc_related_set_lines():
    for key in ("psksecret", "password", "cert-passwd"):
        out, _ = sanitize(f"set {key} ENC {FAKE_ENC}")
        assert FAKE_ENC not in out, key
        assert "<REDACTED>" in out


def test_fortios_enc_idempotent():
    once, _ = sanitize(f"set api-key ENC {FAKE_ENC}")
    twice, n2 = sanitize(once)
    assert twice == once
    assert n2 == 0


def test_fortios_enc_short_token_left_alone():
    line = "set comment ENC short"
    out, _ = sanitize(line)
    assert out == line


# ------------------------------------------------------------------- serials

@pytest.mark.parametrize("serial", FAKE_SERIALS)
def test_fortinet_serials_masked_with_pii(serial):
    out, _ = sanitize(f"asset {serial} rack 4", mask_pii=True)
    assert serial not in out
    assert "<REDACTED-SERIAL>" in out


@pytest.mark.parametrize("serial", FAKE_SERIALS)
def test_fortinet_serials_left_alone_without_pii(serial):
    out, _ = sanitize(f"asset {serial} rack 4")
    assert serial in out


def test_serial_hostname_redacted_preserving_quotes():
    out, _ = sanitize("set hostname FG1E123456789012", mask_pii=True)
    assert out == "set hostname <REDACTED-SERIAL>"
    out, _ = sanitize('set hostname "S108E00000000001"', mask_pii=True)
    assert out == 'set hostname "<REDACTED-SERIAL>"'


def test_normal_hostnames_survive():
    for line in (
        "set hostname edge-fw-01",
        "set hostname branchrouter01",
        "set hostname FortiGate-81F",
        'set hostname "core-switch-01"',
    ):
        out, _ = sanitize(line, mask_pii=True)
        assert out == line, line


def test_serial_false_positives_survive():
    text = (
        "model FG100E on management console, interface Serial0/0, "
        "sha deadbeef01234567 cost 0123456789abcdef0123456789abcdef01234567"
    )
    out, _ = sanitize(text, mask_pii=True)
    assert out == text


# ----------------------------------------------------------------------- MAC

@pytest.mark.parametrize("mac", FAKE_MACS)
def test_mac_formats_masked_with_pii(mac):
    out, _ = sanitize(f"hw {mac} up", mask_pii=True)
    assert mac not in out
    assert "<REDACTED-MAC>" in out


def test_mac_left_alone_without_pii():
    out, _ = sanitize("hw aa:bb:cc:dd:ee:ff up")
    assert "aa:bb:cc:dd:ee:ff" in out


def test_mac_false_positives_survive():
    text = (
        "at 10:01:02 on 2026-12-20, version 7.4.2, release 10.20.30, "
        "uuid 550e8400-e29b-41d4-a716-446655440000"
    )
    out, _ = sanitize(text, mask_pii=True)
    assert out == text


def test_mac_skipped_when_mask_mac_false():
    out, _ = sanitize("hw aa:bb:cc:dd:ee:ff up", mask_pii=True, mask_mac=False)
    assert "aa:bb:cc:dd:ee:ff" in out


def test_gateway_chain_tokenizes_macs_reversibly():
    text = "hw aa:bb:cc:dd:ee:ff and 11:22:33:44:55:66"
    safe, _ = sanitize(text, mask_pii=True, mask_mac=False, mask_public_ip=False)
    vault = SanitizeVault()
    tokenized = vault.tokenize(safe)
    assert "aa:bb:cc:dd:ee:ff" not in tokenized
    assert "11:22:33:44:55:66" not in tokenized
    assert len(vault) >= 2
    assert vault.detokenize(tokenized) == text


def test_mac_roundtrip_via_vault():
    vault = SanitizeVault()
    text = "hw aa:bb:cc:dd:ee:ff up"
    tokenized = vault.tokenize(text)
    assert "aa:bb:cc:dd:ee:ff" not in tokenized
    assert vault.detokenize(tokenized) == text


# ----------------------------------------------------------------------- geo

def test_geo_coordinates_masked_with_pii():
    out, _ = sanitize('set gui-device-latitude "12.345678"', mask_pii=True)
    assert "12.345678" not in out
    assert out == 'set gui-device-latitude "<REDACTED-GEO>"'
    out, _ = sanitize('set gui-device-longitude "-98.765432"', mask_pii=True)
    assert "-98.765432" not in out
    assert out == 'set gui-device-longitude "<REDACTED-GEO>"'


def test_geo_get_output_form_masked():
    out, _ = sanitize("gui-device-latitude : 12.345678", mask_pii=True)
    assert "12.345678" not in out
    assert "<REDACTED-GEO>" in out


def test_geo_left_alone_without_pii():
    line = 'set gui-device-latitude "12.345678"'
    out, _ = sanitize(line)
    assert out == line


def test_geo_false_positives_survive():
    for line in ('set timezone "US/Eastern"', "the latitude offset is noted"):
        out, _ = sanitize(line, mask_pii=True)
        assert out == line, line


# ------------------------------------------------------- whole synthetic block

def test_multiline_fortigate_config_leaves_zero_leaks():
    cfg = "\n".join(
        [
            "config system global",
            "    set hostname FG1E123456789012",
            '    set gui-device-latitude "12.345678"',
            '    set gui-device-longitude "-98.765432"',
            '    set timezone "US/Eastern"',
            "end",
            "config system api-user",
            '    edit "apiuser"',
            f"        set api-key ENC {FAKE_ENC}",
            '        set interface "port1"',
            "    next",
            "end",
            "# uplink aa:bb:cc:dd:ee:ff via aabb.ccdd.eeff, asset FP221E0000000001",
        ]
    )
    report = sanitize_report(cfg, mask_pii=True)
    out = report["sanitized"]
    for leaked in [FAKE_ENC, "12.345678", "-98.765432", "FG1E123456789012",
                   "FP221E0000000001", "aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff"]:
        assert leaked not in out, leaked
    assert 'set timezone "US/Eastern"' in out
    by_rule = report["by_rule"]
    assert by_rule.get("fortios-enc-secret") == 1
    assert by_rule.get("fortios-geo-coordinates") == 2
    assert by_rule.get("serial-hostname") == 1
    assert by_rule.get("fortinet-serial") == 1
    assert by_rule.get("mac-address") == 2
    # Idempotent under the full PII pass as well.
    again, _ = sanitize(out, mask_pii=True)
    assert again == out
