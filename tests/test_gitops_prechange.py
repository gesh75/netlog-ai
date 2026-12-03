"""Tests for GitOps remediation bundle export and PreChangeValidator (Milestone 3)."""
from __future__ import annotations

import subprocess
from unittest.mock import MagicMock, patch

import pytest

from ai_log_analyzer.gitops_remediation import (
    generate_gitops_bundle,
    prepare_gitops_branch,
)
from ai_log_analyzer.prechange_validator import (
    PreChangeValidationError,
    PreChangeValidator,
)
from ai_log_analyzer.remediation import (
    RemediationActionType,
    RemediationGenerator,
    RemediationPlan,
    VendorOS,
)
from ai_log_analyzer.sources.base import SourceError
from ai_log_analyzer.state_store import open_db


def _safe_plan() -> RemediationPlan:
    return RemediationGenerator().build_graceful_link_drain(
        device="core-iosxe-01",
        vendor=VendorOS.CISCO_IOS_XE,
        interface="GigabitEthernet0/1",
        rationale="Drain degraded uplink for optical replacement",
    )


def _dangerous_plan(commands: list[str]) -> RemediationPlan:
    return RemediationPlan(
        plan_id="plan-danger-1",
        device="core-iosxe-01",
        vendor=VendorOS.CISCO_IOS_XE,
        action_type=RemediationActionType.GRACEFUL_LINK_DRAIN,
        rollback_minutes=5,
        rationale="Risky change",
        pre_checks=["show ip route summary"],
        config_commands=commands,
        commit_with_timer_commands=[],
        post_checks=["show ip bgp summary"],
        confirm_commit_commands=[],
        manual_rollback_commands=["ip route 0.0.0.0 0.0.0.0 198.51.100.1"],
        body_commands=commands,
        inverse_commands=["ip route 0.0.0.0 0.0.0.0 198.51.100.1"],
    )


@pytest.mark.parametrize("tool", ["ansible", "nornir", "terraform"])
def test_gitops_bundle_generation_with_rollback_and_post_checks(tool):
    plan = _safe_plan()
    bundle = generate_gitops_bundle(plan, tool=tool)
    assert bundle.tool == tool
    assert bundle.validation.passed is True
    assert bundle.rollback_plan
    assert bundle.post_checks
    assert "core-iosxe-01" in bundle.template


@pytest.mark.parametrize(
    "bad_cmds,expected_rule",
    [
        (["no ip route 0.0.0.0 0.0.0.0 198.51.100.1"], "default_route_withdrawal"),
        (["interface mgmt0", "shutdown"], "management_interface_lockout"),
        (["ip access-list extended IN", "deny ip any any"], "acl_deny_all_guard"),
        (["router ospf 1", "redistribute static"], "routing_loop_risk"),
    ],
)
def test_static_guardrails_block_high_risk_changes(bad_cmds, expected_rule):
    plan = _dangerous_plan(bad_cmds)
    with pytest.raises(PreChangeValidationError, match="pre-change validation failed"):
        generate_gitops_bundle(plan, tool="terraform")

    res = PreChangeValidator().validate(plan)
    assert res.passed is False
    assert any(f["rule"] == expected_rule for f in res.findings)


def test_override_allows_and_audits(tmp_path, monkeypatch):
    db_path = tmp_path / "state.db"
    monkeypatch.setenv("AI_LOG_ANALYZER_STATE_DB", str(db_path))
    plan = _dangerous_plan(["router ospf 1", "redistribute static"])
    bundle = generate_gitops_bundle(plan, tool="terraform", override_reason="Approved CAB-1234")
    assert bundle.override_reason == "Approved CAB-1234"
    db = open_db(str(db_path))
    rows = db.conn().execute("SELECT action, outcome FROM audit_log").fetchall()
    assert any(r[0] == "gitops.validation_override" and r[1] == "override" for r in rows)


def test_batfish_validation_pass_fail_and_ssrf(monkeypatch):
    plan = _safe_plan()

    # SSRF protection on NETLOG_BATFISH_URL
    monkeypatch.delenv("NETLOG_ALLOW_PRIVATE_OUTBOUND", raising=False)
    monkeypatch.setenv("NETLOG_BATFISH_URL", "http://169.254.169.254")
    with pytest.raises(SourceError):
        PreChangeValidator().validate(plan)

    # Mocked Batfish failure
    monkeypatch.setenv("NETLOG_BATFISH_URL", "https://batfish.example.com")
    fake_resp = MagicMock()
    fake_resp.json.return_value = {
        "passed": False,
        "findings": [{"rule": "batfish_bgp_loop", "severity": "critical", "message": "BGP loop detected"}],
    }
    fake_resp.raise_for_status.return_value = None
    fake_sess = MagicMock()
    fake_sess.post.return_value = fake_resp
    fake_sess.__enter__.return_value = fake_sess
    fake_sess.__exit__.return_value = False

    with (
        patch("ai_log_analyzer.prechange_validator.validate_outbound_url", return_value="https://batfish.example.com"),
        patch("ai_log_analyzer.prechange_validator.guarded_session", return_value=fake_sess),
    ):
        res = PreChangeValidator().validate(plan)
    assert res.passed is False
    assert res.checked_by == "static+batfish"
    assert res.risk_level == "critical"


def test_prepare_gitops_branch_in_temp_repo(tmp_path):
    repo = tmp_path / "gitops-repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=str(repo), check=True, capture_output=True)
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    bundle = generate_gitops_bundle(_safe_plan(), tool="ansible")
    res = prepare_gitops_branch(bundle, repo_dir=repo)
    assert res["ok"] is True
    assert res["pushed"] is False
    assert res["branch"].startswith("gitops/")
    assert (repo / "changes" / f"{bundle.plan_id}.yml").exists()
    assert (repo / "changes" / f"{bundle.plan_id}.rollback.txt").exists()
