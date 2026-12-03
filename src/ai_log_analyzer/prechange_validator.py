"""Pluggable pre-change safety validator with optional Batfish dry-run support.

Runs deterministic static safety checks (default-route withdrawal, management
interface lockout, ACL deny-all, routing-loop risk) and optionally queries a
Batfish validation endpoint (``NETLOG_BATFISH_URL``, validated through
``sources.base.validate_outbound_url``).
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any

from ai_log_analyzer.remediation import RemediationPlan
from ai_log_analyzer.sources.base import env_flag, guarded_session, validate_outbound_url

log = logging.getLogger(__name__)

_DEFAULT_ROUTE_WITHDRAW_RE = re.compile(
    r"(?:no\s+ip\s+route\s+0\.0\.0\.0|no\s+ipv6\s+route\s+::/0|"
    r"delete\s+routing-options\s+static\s+route\s+0\.0\.0\.0/0)",
    re.IGNORECASE,
)
_MGMT_LOCKOUT_RE = re.compile(
    r"(?:interface\s+(?:mgmt0|fxp0|me0|management\d*|loopback0)\b[\s\S]{0,120}\bshutdown\b|"
    r"\bno\s+(?:ip\s+)?ssh\b)",
    re.IGNORECASE,
)
_ACL_DENY_ALL_RE = re.compile(
    r"\bdeny\s+(?:ip\s+)?any\s+any\b|\bdefault-action\s+drop\b",
    re.IGNORECASE,
)
_ROUTING_LOOP_RE = re.compile(
    r"\bredistribute\s+static\b(?!.*(?:route-map|policy))|\bno\s+split-horizon\b",
    re.IGNORECASE,
)

_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class PreChangeValidationError(ValueError):
    """Raised when a remediation plan fails pre-change validation without an override."""


@dataclass(frozen=True)
class ValidationResult:
    passed: bool
    risk_level: str  # low | medium | high | critical
    findings: list[dict[str, Any]] = field(default_factory=list)
    checked_by: str = "static"

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "risk_level": self.risk_level,
            "findings": list(self.findings),
            "checked_by": self.checked_by,
        }


def batfish_url() -> str:
    return os.environ.get("NETLOG_BATFISH_URL", "").strip()


class PreChangeValidator:
    """Runs static and optional Batfish pre-change checks on a ``RemediationPlan``."""

    def __init__(self, *, allow_private: bool = False, timeout: float = 10.0) -> None:
        self.allow_private = allow_private
        self.timeout = timeout

    def _static_checks(self, plan: RemediationPlan) -> list[dict[str, Any]]:
        text = "\n".join([*plan.config_commands, *plan.body_commands])
        findings: list[dict[str, Any]] = []

        if _DEFAULT_ROUTE_WITHDRAW_RE.search(text):
            findings.append(
                {
                    "rule": "default_route_withdrawal",
                    "severity": "critical",
                    "message": "Plan withdraws the default route (0.0.0.0/0 or ::/0).",
                }
            )
        if _MGMT_LOCKOUT_RE.search(text):
            findings.append(
                {
                    "rule": "management_interface_lockout",
                    "severity": "critical",
                    "message": "Plan risks management interface or SSH lockout.",
                }
            )
        if _ACL_DENY_ALL_RE.search(text) and "permit" not in text.lower():
            findings.append(
                {
                    "rule": "acl_deny_all_guard",
                    "severity": "high",
                    "message": "Plan introduces a blanket ACL deny-all without an explicit permit.",
                }
            )
        if _ROUTING_LOOP_RE.search(text):
            findings.append(
                {
                    "rule": "routing_loop_risk",
                    "severity": "high",
                    "message": "Plan redistributes static routes without a route-map/policy or disables split-horizon.",
                }
            )
        return findings

    def _batfish_check(self, plan: RemediationPlan) -> tuple[list[dict[str, Any]], bool]:
        url = batfish_url()
        if not url:
            return [], False
        allow_priv = self.allow_private or env_flag("NETLOG_ALLOW_PRIVATE_OUTBOUND")
        target = validate_outbound_url(url, allow_private=allow_priv)
        endpoint = f"{target.rstrip('/')}/api/v1/validate"
        try:
            with guarded_session(allow_private=allow_priv) as sess:
                resp = sess.post(
                    endpoint,
                    json={
                        "plan_id": plan.plan_id,
                        "device": plan.device,
                        "vendor": plan.vendor.value,
                        "commands": plan.config_commands or plan.body_commands,
                    },
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            log.warning("Batfish validation unreachable (%s); continuing with static checks", exc)
            return [], False

        findings: list[dict[str, Any]] = []
        for f in data.get("findings") or []:
            if isinstance(f, dict):
                findings.append(
                    {
                        "rule": str(f.get("rule") or "batfish_check"),
                        "severity": str(f.get("severity") or "high").lower(),
                        "message": str(f.get("message") or "Batfish validation finding"),
                    }
                )
        if data.get("passed") is False and not findings:
            findings.append(
                {
                    "rule": "batfish_validation_failed",
                    "severity": "high",
                    "message": "Batfish simulation rejected the proposed change.",
                }
            )
        return findings, True

    def validate(self, plan: RemediationPlan) -> ValidationResult:
        findings = self._static_checks(plan)
        bf_findings, bf_used = self._batfish_check(plan)
        findings.extend(bf_findings)

        highest = "low"
        for f in findings:
            sev = str(f.get("severity") or "low").lower()
            if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(highest, 0):
                highest = sev if sev in _SEV_RANK else "high"
        passed = _SEV_RANK.get(highest, 0) < _SEV_RANK["high"]
        return ValidationResult(
            passed=passed,
            risk_level=highest,
            findings=findings,
            checked_by="static+batfish" if bf_used else "static",
        )
