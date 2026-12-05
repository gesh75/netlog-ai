"""Regression tests for the PR #76 review round: CodeQL alerts, Codex findings, mypy fixes."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import ai_log_analyzer.web.app as web_app
from ai_log_analyzer import (
    bundle_triage,
    chatops,
    cli,
    live_probe,
    maintenance,
    mtti,
    suppression,
    verify_pack,
    webhooks,
)
from ai_log_analyzer.classifier import LogEvent, classify_events
from ai_log_analyzer.config_diff import diff_configs
from ai_log_analyzer.sources import SourceConfig, registry
from ai_log_analyzer.topology import Edge
from ai_log_analyzer.web.app import create_app

pytestmark = pytest.mark.unit

OPER_TOK = "oper-review-token-0123456789"


# ── Sources conform to LogSource (kind + healthcheck) ────────────────────────


@pytest.mark.parametrize("kind", ["gnmi", "flow_summary", "otlp", "aws_vpc_flow", "zscaler_nss"])
def test_new_sources_expose_kind_and_healthcheck(kind: str) -> None:
    src = registry.create(SourceConfig(id=f"t-{kind}", type=kind, url="", extra={"records": []}))
    assert src.kind == kind
    assert src.healthcheck() is True


def test_gnmi_events_use_empty_strings_and_string_attrs() -> None:
    from ai_log_analyzer.sources.gnmi_flow import normalize_gnmi_notifications

    events = normalize_gnmi_notifications([{
        "prefix": "interfaces/interface[name=Ethernet1]",
        "timestamp": 1_700_000_000,
        "update": [{"path": "state/counters", "val": {"in-errors": 4, "out-discards": 2}}],
    }])
    assert events
    for ev in events:
        assert isinstance(ev.interface, str) and isinstance(ev.state, str)
        assert all(isinstance(v, str) for v in ev.attrs.values())


# ── chatops: Edge.source / Edge.target ───────────────────────────────────────


def test_blast_radius_uses_edge_source_and_target(monkeypatch: pytest.MonkeyPatch) -> None:
    topo = SimpleNamespace(edges=[
        Edge(source="spine-01", target="leaf-01"),
        Edge(source="leaf-02", target="spine-01"),
        Edge(source="leaf-02", target="edge-01"),
    ])
    monkeypatch.setattr(chatops._topology, "build_topology", lambda site, cfgs: topo)
    out = chatops._handle_blast_radius(
        "INC-1", {"devices": ["spine-01"], "configs": [{"hostname": "spine-01"}]},
    )
    assert out["details"]["one_hop_neighbors"] == ["leaf-01", "leaf-02"]


def test_dict_or_empty_narrows_none() -> None:
    assert chatops._dict_or_empty(None) == {}
    assert chatops._dict_or_empty("x") == {}
    assert chatops._dict_or_empty({"a": 1}) == {"a": 1}


# ── CodeQL: ReDoS-safe patterns ──────────────────────────────────────────────


@pytest.mark.parametrize("rx,payload", [
    (bundle_triage._HOSTNAME_RE, "hostname" + " " * 60_000 + "!"),
    (bundle_triage._CRASH_RE, "last reload reason" + " " * 60_000),
    (bundle_triage._HA_BAD_RE, "redundancy group " + "1" * 60_000 + "x"),
    (bundle_triage._HA_BAD_RE, "ha state" + " " * 60_000),
    (bundle_triage._HA_BAD_RE, "failover state:" + " " * 60_000),
])
def test_bundle_regexes_are_linear_time(rx: Any, payload: str) -> None:
    t0 = time.perf_counter()
    rx.search(payload)
    assert time.perf_counter() - t0 < 0.5


def test_bundle_regexes_keep_matching_real_input() -> None:
    assert bundle_triage._HOSTNAME_RE.match('hostname "core-1"').group("h") == "core-1"
    assert bundle_triage._HOSTNAME_RE.match("set system host-name edge-2").group("h") == "edge-2"
    assert bundle_triage._CRASH_RE.search("Last reload reason: Power failure")
    assert not bundle_triage._CRASH_RE.search("Last reload reason:   Normal")
    assert bundle_triage._HA_BAD_RE.search("Failover state: failed")
    assert bundle_triage._HA_BAD_RE.search("redundancy group 1 peer lost")


# ── CodeQL: no exception text in HTTP responses; strict booleans ─────────────


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(web_app, "API_TOKEN", "")
    monkeypatch.setenv("AI_LOG_ANALYZER_OPERATOR_TOKENS", f"otto:{OPER_TOK}")
    monkeypatch.setenv("NETLOG_MAINTENANCE_FILE", str(tmp_path / "mw.json"))
    monkeypatch.setenv("AI_LOG_ANALYZER_INCIDENT_STORE", str(tmp_path / "inc.jsonl"))
    monkeypatch.delenv("NETLOG_LIVE_PROBE_ENABLED", raising=False)
    return create_app().test_client()


def _auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {OPER_TOK}"}


def test_v2_validation_errors_do_not_reflect_exception_text(
    client: Any, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise ValueError("SECRET-INTERNAL-DETAIL")

    monkeypatch.setattr(bundle_triage, "triage_bundle", boom)
    from ai_log_analyzer import changes
    monkeypatch.setattr(changes, "correlate_config_diff", boom)

    r1 = client.post("/api/v2/triage/bundle", json={"text": "show version"}, headers=_auth())
    r2 = client.post("/api/v2/changes/config-diff", json={"before": "a", "after": "b"}, headers=_auth())
    r3 = client.post(
        "/api/v2/maintenance",
        json={"start_utc": "2026-10-22T12:00:00Z", "end_utc": "2026-10-22T10:00:00Z"},
        headers=_auth(),
    )
    for resp in (r1, r2, r3):
        assert resp.status_code == 400
        assert "SECRET-INTERNAL-DETAIL" not in resp.get_data(as_text=True)
        assert "after start_utc" not in resp.get_data(as_text=True)
    assert r3.get_json()["error"] == "invalid maintenance window"


def test_v2_execute_and_create_suppression_require_json_booleans(client: Any) -> None:
    pack = {"category": "routing", "vendor": "cisco_ios", "device": "r1"}
    for bad in ("false", "true", 1, 0, "no", None):
        r = client.post("/api/v2/incidents/verify-pack", json={**pack, "execute": bad}, headers=_auth())
        assert r.status_code == 400, bad
    ok = client.post("/api/v2/incidents/verify-pack", json={**pack, "execute": False}, headers=_auth())
    assert ok.status_code == 200
    on = client.post("/api/v2/incidents/verify-pack", json={**pack, "execute": True}, headers=_auth())
    assert on.status_code == 503  # live probe disabled → fail closed, not "false" → True

    fb = {"feedback_type": "known_noise", "description": "d", "devices": ["r1"]}
    for bad in ("false", "true", 1):
        r = client.post(
            "/api/v2/incidents/feedback", json={**fb, "create_suppression": bad}, headers=_auth(),
        )
        assert r.status_code == 400, bad


# ── Maintenance: streaming, manifest context ─────────────────────────────────


def _window(**kw: Any) -> maintenance.MaintenanceWindow:
    base = {"ticket_id": "CHG1", "start_utc": "2026-10-22T09:00:00Z", "end_utc": "2026-10-22T11:00:00Z"}
    return maintenance.MaintenanceWindow.from_dict({**base, **kw})


def _classified(host: str, ts: str = "2026-10-22T10:00:00Z", sev: str = "high") -> Any:
    ev = LogEvent(timestamp=ts, hostname=host, appname="x", severity_raw="err", message="BGP down")
    (c,), _, _ = classify_events([ev])
    return type(c)(**{**c.__dict__, "severity": sev})


def test_apply_maintenance_windows_streams_lazily() -> None:
    pulled: list[int] = []

    def gen() -> Any:
        for i in range(3):
            pulled.append(i)
            yield _classified("r1")

    out, summary = maintenance.apply_maintenance_windows(gen(), [_window(devices=["r1"])])
    assert pulled == []  # nothing consumed until iterated
    first = next(iter(out))
    assert pulled == [0] and first.attrs["planned_maintenance"] == "true"
    list(out)
    assert summary["matched_events"] == 3 and summary["tickets"] == ["CHG1"]


def test_apply_maintenance_windows_without_windows_returns_input_untouched() -> None:
    src = (e for e in [_classified("r1")])
    out, summary = maintenance.apply_maintenance_windows(src, [])
    assert out is src and summary["matched_events"] == 0


def test_manifest_context_feeds_site_and_tag_windows() -> None:
    manifest = {"site": "LAB-ALPHA", "devices": [
        {"hostname": "alpha-fw-01a.corp.example", "tags": ["edge", "fw"]},
        {"hostname": "alpha-sw-01", "site": "LAB-BRAVO"},
    ]}
    sites, tags = maintenance.manifest_maintenance_context(manifest)
    assert sites == {"alpha-fw-01a": "LAB-ALPHA", "alpha-sw-01": "LAB-BRAVO"}
    assert tags == {"alpha-fw-01a": ["edge", "fw"]}

    out, summary = maintenance.apply_maintenance_windows(
        [_classified("alpha-fw-01a"), _classified("alpha-sw-01"), _classified("other")],
        [_window(sites=["lab-alpha"])], device_sites=sites, device_tags=tags,
    )
    demoted = {e.hostname for e in out if e.attrs.get("planned_maintenance") == "true"}
    assert demoted == {"alpha-fw-01a"}
    tagged, _ = maintenance.apply_maintenance_windows(
        [_classified("alpha-fw-01a")], [_window(tags=["EDGE"])], device_sites=sites, device_tags=tags,
    )
    assert next(iter(tagged)).attrs["planned_maintenance"] == "true"


# ── Suppression: file locking + webhook gating ───────────────────────────────


def test_noise_store_concurrent_add_rule_is_lossless(tmp_path: Path) -> None:
    path = tmp_path / "rules.json"
    errors: list[Exception] = []

    def add(i: int) -> None:
        try:
            suppression.NoiseSuppressionStore(path).add_rule(
                suppression.NoiseSuppressionRule.from_dict({"description": f"noise {i}", "rule_id": f"SUP-{i}"})
            )
        except Exception as exc:  # pragma: no cover - failure path
            errors.append(exc)

    threads = [threading.Thread(target=add, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    store = suppression.NoiseSuppressionStore(path)
    assert {r.rule_id for r in store.list_rules()} == {f"SUP-{i}" for i in range(16)}
    assert (tmp_path / "rules.json.lock").exists()
    assert store.remove_rule("SUP-3") is True and store.remove_rule("SUP-3") is False
    assert len(store.list_rules()) == 15


def test_is_noise_suppressed_without_store_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETLOG_SUPPRESSION_RULES_FILE", raising=False)
    assert suppression.is_noise_suppressed("anything", devices=["r1"]) is None


def test_suppressed_only_run_does_not_fire_webhook(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AI_LOG_ANALYZER_WEBHOOK_URL", "https://hooks.example.test/x")
    sent: list[Any] = []
    monkeypatch.setattr(webhooks.requests, "post", lambda *a, **k: sent.append(k) or SimpleNamespace(status_code=200))
    suppressed_only = {
        "severity_counts": {"critical": 0, "high": 4, "medium": 0},
        "action_items": [{"severity": "high", "description": "d", "count": 4, "devices": ["r1"],
                          "suppressed_by": "SUP-1"}],
    }
    assert webhooks.notify_analysis(suppressed_only, "t") is False and not sent
    mixed = {
        "severity_counts": {"high": 5},
        "action_items": [
            {"severity": "high", "description": "d", "count": 4, "devices": ["r1"], "suppressed_by": "SUP-1"},
            {"severity": "high", "description": "e", "count": 1, "devices": ["r2"]},
        ],
    }
    assert webhooks.notify_analysis(mixed, "t") is True and len(sent) == 1


# ── MTTI hardening ───────────────────────────────────────────────────────────


def test_mtti_low_severity_optical_dom_is_not_degraded() -> None:
    ev = _classified("r1", sev="low")
    object.__setattr__(ev, "event_type", "optical_dom")
    proof = mtti.generate_mtti_proof(events=[ev], device="r1")
    assert proof["verdict"] == "NETWORK_CLEAN"


def test_mtti_unresolved_site_fails_closed() -> None:
    proof = mtti.generate_mtti_proof(
        log_text="2026-10-22T10:00:01Z r1 rpd[1]: BGP peer 198.51.100.2 changed state to Established",
        site="no-such-site",
    )
    assert proof["verdict"] == "INCONCLUSIVE"
    assert proof["scope_warning"]
    assert proof["blast_radius"]["scope_event_count"] == 0


def test_mtti_ip_match_is_exact_not_substring() -> None:
    log = "2026-10-22T10:00:01Z r1 rpd[1]: BGP peer 192.0.2.10 changed state to Established"
    miss = mtti.generate_mtti_proof(log_text=log, src_ip="192.0.2.1")
    hit = mtti.generate_mtti_proof(log_text=log, src_ip="192.0.2.10")
    assert miss["blast_radius"]["scope_event_count"] == 0
    assert hit["blast_radius"]["scope_event_count"] == 1


def test_mtti_untimestamped_events_excluded_when_window_given() -> None:
    ev = _classified("r1", ts="")
    kwargs = {"ev": ev, "win_start": mtti._parse_iso("2026-10-22T09:00:00Z"), "win_end": None}
    assert mtti._matches_scope(**kwargs) is False
    assert mtti._matches_scope(ev, win_start=None, win_end=None) is True


# ── Config diff ──────────────────────────────────────────────────────────────


FORTI_BEFORE = """\
config router bgp
    set as 65001
    config neighbor
        edit "198.51.100.2"
            set remote-as 65100
        next
    end
end
"""


def test_fortios_nested_config_stays_classified_bgp() -> None:
    after = FORTI_BEFORE.replace("remote-as 65100", "remote-as 65200")
    res = diff_configs(FORTI_BEFORE, after, vendor_hint="fortinet_fortios")
    kinds = {b["kind"] for b in res["changed_blocks"]} if "changed_blocks" in res else set()
    assert kinds == {"bgp"}
    assert any("config neighbor" in b["block_name"] for b in res["changed_blocks"])


def test_entity_correlation_uses_only_changed_lines() -> None:
    before = "router bgp 65001\n neighbor 198.51.100.2 remote-as 65100\n neighbor 203.0.113.9 remote-as 65300\n"
    after = before.replace("203.0.113.9 remote-as 65300", "203.0.113.9 remote-as 65301")
    log = "Oct 22 10:15:01 r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down"  # unchanged-line peer
    res = diff_configs(before, after, incident_log=log)
    block = res["changed_blocks"][0]
    assert "IP/peer:198.51.100.2" not in block["matched_entities"]


# ── Bundle triage: syslog line mapping & raw-syslog detection ────────────────


def test_repeated_syslog_events_cite_distinct_lines() -> None:
    text = "------------------ show logging ------------------\n" + "\n".join(
        f"Oct 22 10:{m:02d}:01 dc1-core-r1 %BGP-5-ADJCHANGE: neighbor 198.51.100.2 Down Hold Timer Expired"
        for m in (1, 2, 3)
    ) + "\n"
    rep = bundle_triage.triage_bundle(text)
    syslog = [a for a in rep["top_anomalies"] if a["section"] == "recent_syslog"]
    assert syslog
    lines = [e["line"] for e in syslog[0]["evidence_lines"]]
    assert len(lines) == len(set(lines)) and len(lines) >= 2


@pytest.mark.parametrize("line,vendor,host", [
    ('date=2026-10-22 time=10:00:01 devname="FGT-HQ" devid="FG100F" logid="0100020007" type="event"',
     "fortinet_fortios", "FGT-HQ"),
    ("<14>Oct 22 10:00:01 PA-FW01 1,2026/10/22 10:00:01,0123456789,TRAFFIC,end,2049,x",
     "paloalto_panos", "PA-FW01"),
    ("Oct 22 10:00:01 mx1 rpd[1234]: RPD_BGP_NEIGHBOR_STATE_CHANGED: peer 192.0.2.1 down",
     "juniper_junos", "mx1"),
    ("Oct 22 10:00:01 eos1 Ebra: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state to down",
     "arista_eos", "eos1"),
    ("Oct 22 10:00:01 sw1 %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down",
     "cisco_ios", "sw1"),
])
def test_raw_syslog_vendor_and_hostname_detection(line: str, vendor: str, host: str) -> None:
    assert bundle_triage.detect_bundle_vendor(line + "\n") == vendor
    rep = bundle_triage.triage_bundle(line + "\n")
    assert rep["device_hostname"] == host


# ── CLI: stat() before read_text() ───────────────────────────────────────────


def test_cli_rejects_oversize_inputs_before_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    big_bundle = tmp_path / "bundle.txt"
    big_bundle.write_bytes(b"x" * (bundle_triage.MAX_BUNDLE_BYTES + 1))
    big_cfg = tmp_path / "big.cfg"
    big_cfg.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    small = tmp_path / "small.cfg"
    small.write_text("hostname r1\n")

    def no_read(*_a: Any, **_k: Any) -> str:
        raise AssertionError("read_text called before the size check")

    monkeypatch.setattr(Path, "read_text", no_read)
    rc = cli.cmd_triage_bundle(SimpleNamespace(file=str(big_bundle), vendor="", format="json"))
    assert rc == 2 and "limit" in capsys.readouterr().err
    rc = cli.cmd_config_diff(SimpleNamespace(
        before=str(big_cfg), after=str(small), incident_log=None, vendor="",
        change_time="", incident_time="", json=True,
    ))
    assert rc == 2 and "limit" in capsys.readouterr().err


# ── Verification pack ────────────────────────────────────────────────────────


@pytest.mark.parametrize("vendor", ["generic", "frr"])
def test_generic_and_frr_packs_only_emit_allowlisted_commands(vendor: str) -> None:
    ha = verify_pack.build_verification_pack(category="ha", root_cause="failover split-brain", vendor=vendor)
    assert all(c.allowlisted for c in ha.commands)
    assert not any("show redundancy" in c.command for c in ha.commands)

    intf = verify_pack.build_verification_pack(
        category="interface", root_cause="CRC errors", vendor=vendor, interface="eth1",
    )
    assert all(c.allowlisted for c in intf.commands)
    assert intf.commands and all("bgp" not in c.command for c in intf.commands)
    assert any("interface" in c.command for c in intf.commands)


def test_cisco_ios_ha_pack_keeps_show_redundancy() -> None:
    pack = verify_pack.build_verification_pack(category="ha", root_cause="failover", vendor="cisco_ios")
    assert any(c.command == "show redundancy" and c.allowlisted for c in pack.commands)


def test_healthy_ha_output_is_not_a_confirmed_fault() -> None:
    healthy = "Local: active  Peer: passive\nrunning-sync: synchronized\nHA1 link: up"
    faulty = "Local: suspended  Peer: non-functional\nrunning-sync: not synchronized"
    assert live_probe._evaluate_verdict("ha failover", healthy) == "refuted"
    assert live_probe._evaluate_verdict("ha failover", faulty) == "confirmed"
    assert live_probe._evaluate_verdict("ha split-brain", "state: active\npeer: standby\nin-sync") == "refuted"
    # Non-HA hypotheses keep the original behaviour.
    assert live_probe._evaluate_verdict("bgp peer down", "Neighbor 10.0.0.1 Idle") == "confirmed"


def test_execute_pack_passes_ha_category_so_normal_pair_is_not_flagged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NETLOG_LIVE_PROBE_ENABLED", "1")
    seen: list[str] = []

    def fake_verify(device: str, hypothesis: str, **kw: Any) -> dict[str, Any]:
        seen.append(hypothesis)
        return {"ok": True, "verdict": live_probe._evaluate_verdict(hypothesis, "state: active peer: standby in-sync")}

    monkeypatch.setattr(live_probe, "verify_incident_hypothesis", fake_verify)
    pack = verify_pack.build_verification_pack(
        category="ha", root_cause="HA pair check", vendor="paloalto_panos", device="fw1",
    )
    res = verify_pack.execute_verification_pack(pack)
    assert seen and "ha" in seen[0].lower()
    assert all(r["verdict"] == "refuted" for r in res["results"])


def test_packs_index_entities_by_device_and_description() -> None:
    def ev(host: str, peer: str) -> Any:
        return SimpleNamespace(hostname=host, vendor="cisco_ios", description="BGP peer down",
                               peer_ip=peer, interface="", vrf="", tunnel_id="")

    packs = verify_pack.build_packs_for_analysis(
        [
            {"description": "BGP peer down", "category": "routing", "devices": ["r2"]},
            {"description": "BGP peer down", "category": "routing", "devices": ["r1"]},
        ],
        [ev("r1", "198.51.100.1"), ev("r2", "198.51.100.2")],
    )
    assert packs[0]["entities"]["peer_ip"] == "198.51.100.2"
    assert packs[1]["entities"]["peer_ip"] == "198.51.100.1"
    assert json.dumps(packs)  # serialisable
