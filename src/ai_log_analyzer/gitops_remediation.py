"""GitOps remediation bundle export and safe local branch preparation.

Generates Ansible, Nornir, or Terraform change bundles paired with an explicit
rollback plan and post-change verification commands. High-risk remediations that
fail ``PreChangeValidator`` are blocked unless explicitly overridden with an
audited reason. Local Git branch creation never auto-pushes or auto-merges.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ai_log_analyzer import audit
from ai_log_analyzer.prechange_validator import (
    PreChangeValidationError,
    PreChangeValidator,
    ValidationResult,
)
from ai_log_analyzer.remediation import RemediationPlan, validate_plan_id
from ai_log_analyzer.remediation_export import ExportUnsupportedError, export_plan

_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
_TOOL_EXT = {"ansible": "yml", "nornir": "py", "terraform": "tf"}


@dataclass(frozen=True)
class GitOpsBundle:
    plan_id: str
    tool: str
    template: str
    rollback_plan: list[str]
    post_checks: list[str]
    validation: ValidationResult
    override_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "tool": self.tool,
            "template": self.template,
            "rollback_plan": list(self.rollback_plan),
            "post_checks": list(self.post_checks),
            "validation": self.validation.to_dict(),
            "override_reason": self.override_reason,
        }


def _render_terraform(plan: RemediationPlan) -> str:
    cmds = json.dumps(plan.config_commands or plan.body_commands, indent=2)
    rb = json.dumps(plan.manual_rollback_commands or plan.inverse_commands, indent=2)
    checks = json.dumps(plan.post_checks, indent=2)
    res_name = re.sub(r"[^a-zA-Z0-9_]", "_", f"{plan.device}_{plan.plan_id}")
    return (
        f'# GitOps Terraform change bundle for {plan.device} ({plan.vendor.value})\n'
        f'resource "netops_config_change" "{res_name}" {{\n'
        f'  plan_id           = {json.dumps(plan.plan_id)}\n'
        f'  device            = {json.dumps(plan.device)}\n'
        f'  vendor            = {json.dumps(plan.vendor.value)}\n'
        f'  rationale         = {json.dumps(plan.rationale)}\n'
        f'  commands          = {cmds}\n'
        f'  rollback_commands = {rb}\n'
        f'  post_checks       = {checks}\n'
        f'}}\n'
    )


def generate_gitops_bundle(
    plan: RemediationPlan,
    tool: str = "ansible",
    *,
    validator: PreChangeValidator | None = None,
    override_reason: str = "",
) -> GitOpsBundle:
    """Validate ``plan`` and generate a GitOps bundle for Ansible, Nornir, or Terraform."""
    fmt = (tool or "ansible").strip().lower()
    if fmt not in _TOOL_EXT:
        raise ValueError(f"unsupported GitOps tool: {tool!r} (expected ansible, nornir, or terraform)")

    val = (validator or PreChangeValidator()).validate(plan)
    reason = (override_reason or "").strip()
    if not val.passed:
        if not reason:
            raise PreChangeValidationError(
                f"pre-change validation failed ({val.risk_level}): "
                + "; ".join(f["message"] for f in val.findings)
            )
        audit.record(
            "gitops.validation_override",
            target=plan.plan_id,
            outcome="override",
            detail={"risk_level": val.risk_level, "reason": reason, "findings": val.findings},
        )

    if fmt == "terraform":
        template = _render_terraform(plan)
    else:
        try:
            template = export_plan(plan, fmt)
        except ExportUnsupportedError:
            template = json.dumps(plan.to_dict(), indent=2, default=str)

    return GitOpsBundle(
        plan_id=validate_plan_id(plan.plan_id),
        tool=fmt,
        template=template,
        rollback_plan=list(plan.manual_rollback_commands or plan.inverse_commands),
        post_checks=list(plan.post_checks),
        validation=val,
        override_reason=reason,
    )


def _resolve_repo_dir(repo_dir: str | Path | None) -> Path:
    raw = str(repo_dir if repo_dir is not None else os.environ.get("NETLOG_GITOPS_REPO_DIR", "")).strip()
    if not raw:
        raise ValueError("NETLOG_GITOPS_REPO_DIR is not configured")
    if raw.startswith("~") or ".." in Path(raw).parts:
        raise ValueError("invalid GitOps repository path")
    resolved = Path(raw).resolve()
    if not (resolved / ".git").exists():
        raise ValueError(f"not a git repository: {resolved}")
    return resolved


def prepare_gitops_branch(
    bundle: GitOpsBundle,
    *,
    repo_dir: str | Path | None = None,
    branch_name: str = "",
) -> dict[str, Any]:
    """Create a local Git branch with the bundle and rollback plan (never pushes/merges)."""
    repo = _resolve_repo_dir(repo_dir)
    plan_id = validate_plan_id(bundle.plan_id)
    branch = (branch_name or f"gitops/{plan_id}").strip()
    if not _BRANCH_RE.match(branch) or ".." in branch or branch.startswith("-"):
        raise ValueError(f"invalid branch name: {branch!r}")

    changes_dir = (repo / "changes").resolve()
    if not changes_dir.is_relative_to(repo):
        raise ValueError("path traversal rejected")
    changes_dir.mkdir(parents=True, exist_ok=True)

    ext = _TOOL_EXT[bundle.tool]
    bundle_file = (changes_dir / f"{plan_id}.{ext}").resolve()
    rollback_file = (changes_dir / f"{plan_id}.rollback.txt").resolve()
    if not bundle_file.is_relative_to(repo) or not rollback_file.is_relative_to(repo):
        raise ValueError("path traversal rejected")

    bundle_file.write_text(bundle.template, encoding="utf-8")
    rollback_file.write_text("\n".join(bundle.rollback_plan) + "\n", encoding="utf-8")

    def _git(*args: str) -> str:
        res = subprocess.run(
            ["git", *args],
            cwd=str(repo),
            shell=False,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        return res.stdout.strip()

    _git("checkout", "-b", branch)
    _git("add", str(bundle_file.relative_to(repo)), str(rollback_file.relative_to(repo)))
    _git("commit", "-m", f"chore(gitops): stage remediation {plan_id}")
    commit_sha = _git("rev-parse", "--short", "HEAD")

    audit.record(
        "gitops.branch_prepared",
        target=plan_id,
        outcome="ok",
        detail={"branch": branch, "commit": commit_sha, "tool": bundle.tool},
    )
    return {
        "ok": True,
        "branch": branch,
        "commit": commit_sha,
        "files": [str(bundle_file.relative_to(repo)), str(rollback_file.relative_to(repo))],
        "pushed": False,
    }
