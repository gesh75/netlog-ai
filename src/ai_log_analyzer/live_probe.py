"""Strictly read-only live diagnostic probing for closed-loop verification.

Validates every command against a per-vendor read-only allowlist and an
explicit deny list of config/write/exec keywords and shell metacharacters.
Fail-closed when ``NETLOG_LIVE_PROBE_ENABLED`` is not enabled, and validates
``NETLOG_LIVE_PROBE_MCP_URL`` through ``sources.base.validate_outbound_url``.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import Any

from ai_log_analyzer import metrics
from ai_log_analyzer.adapters import network_tool
from ai_log_analyzer.sanitize import sanitize
from ai_log_analyzer.sources.base import env_flag, guarded_session, validate_outbound_url

log = logging.getLogger(__name__)

_SHELL_META_RE = re.compile(r"[;|&$`><\n\r()\\]")
_SAFE_ARG_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")

# Explicit config / write / destructive / debug keywords that must NEVER pass.
_FORBIDDEN_KEYWORDS = (
    "configure",
    "conf t",
    "commit",
    "delete",
    "reload",
    "clear",
    "debug",
    "set ",
    "unset ",
    "write ",
    "erase",
    "shutdown",
    "no ",
    "copy ",
    "request system",
    "execute reboot",
)

# Exact or prefix allowlisted read-only diagnostic commands per vendor.
ALLOWLIST_BY_VENDOR: dict[str, tuple[str, ...]] = {
    "cisco_ios": (
        "show bgp summary",
        "show bgp vpnv4 unicast vrf",
        "show ip bgp summary",
        "show ip bgp neighbors",
        "show ip ospf neighbor",
        "show interfaces counters errors",
        "show interfaces transceiver detail",
        "show interfaces status",
        "show interfaces",
        "show redundancy",
        "show crypto isakmp sa",
        "show crypto ipsec sa",
    ),
    "cisco_nxos": (
        "show bgp summary",
        "show bgp vrf",
        "show ip bgp summary",
        "show ip bgp neighbors",
        "show ip ospf neighbor",
        "show interface counters errors",
        "show interface transceiver details",
        "show interface",
        "show nve peers",
        "show vpc",
    ),
    "arista_eos": (
        "show bgp summary",
        "show ip bgp summary",
        "show ip bgp neighbors",
        "show ip ospf neighbor",
        "show interfaces counters errors",
        "show interfaces transceiver detail",
        "show interfaces",
        "show bgp evpn summary",
        "show vxlan vtep",
        "show mlag",
    ),
    "juniper_junos": (
        "show bgp summary",
        "show bgp neighbor",
        "show ospf neighbor",
        "show interfaces extensive",
        "show interfaces diagnostics optics",
        "show chassis cluster status",
        "show evpn instance",
        "show security ike security-associations",
        "show security ipsec security-associations",
    ),
    "fortinet_fortios": (
        "get router info bgp summary",
        "get router info bgp neighbors",
        "get router info ospf neighbor",
        "get system ha status",
        "get vpn ipsec tunnel summary",
        "get vpn ipsec tunnel name",
        "get system interface transceiver",
        "get system performance status",
    ),
    "paloalto_panos": (
        "show high-availability state",
        "show routing protocol bgp summary",
        "show routing protocol bgp peer",
        "show vpn flow",
        "show vpn ike-sa",
        "show vpn ipsec-sa",
        "show interface all",
        "show interface",
    ),
    "frr": (
        "show bgp summary",
        "show bgp vrf",
        "show ip bgp summary",
        "show ip bgp neighbors",
        "show ip ospf neighbor",
        "show interface",
    ),
    "generic": (
        "show bgp summary",
        "show ip bgp summary",
        "show ip bgp neighbors",
        "show interfaces counters errors",
        "show interfaces",
        "show ospf neighbor",
        "show ip ospf neighbor",
        "get router info bgp summary",
        "show high-availability state",
    ),
}

_VENDOR_ALIASES = {
    "ios": "cisco_ios",
    "iosxe": "cisco_ios",
    "cisco": "cisco_ios",
    "nxos": "cisco_nxos",
    "eos": "arista_eos",
    "arista": "arista_eos",
    "junos": "juniper_junos",
    "juniper": "juniper_junos",
    "fortios": "fortinet_fortios",
    "fortinet": "fortinet_fortios",
    "panos": "paloalto_panos",
    "paloalto": "paloalto_panos",
}


class UnsafeProbeCommandError(ValueError):
    """Raised when a command is not on the read-only allowlist or contains unsafe tokens."""


@dataclass(frozen=True)
class ProbeResult:
    ok: bool
    device: str
    command: str
    output: str
    verdict: str  # confirmed | refuted | inconclusive
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "device": self.device,
            "command": self.command,
            "output": self.output,
            "verdict": self.verdict,
            "error": self.error,
        }


def is_live_probe_enabled() -> bool:
    return env_flag("NETLOG_LIVE_PROBE_ENABLED")


def live_probe_mcp_url() -> str:
    return os.environ.get("NETLOG_LIVE_PROBE_MCP_URL", "").strip()


def _canonical_vendor(vendor: str) -> str:
    key = (vendor or "generic").strip().lower()
    return _VENDOR_ALIASES.get(key, key if key in ALLOWLIST_BY_VENDOR else "generic")


def validate_readonly_command(command: str, *, vendor: str = "generic") -> str:
    """Validate that ``command`` is strictly read-only and on the vendor allowlist."""
    cmd = " ".join((command or "").strip().split())
    if not cmd:
        raise UnsafeProbeCommandError("empty command")
    if _SHELL_META_RE.search(cmd):
        raise UnsafeProbeCommandError("shell metacharacters are forbidden in live probe commands")
    lower = cmd.lower()
    for kw in _FORBIDDEN_KEYWORDS:
        if lower == kw.strip() or lower.startswith(kw) or f" {kw}" in f" {lower}":
            raise UnsafeProbeCommandError(f"forbidden keyword {kw.strip()!r} in live probe command")

    canon_vendor = _canonical_vendor(vendor)
    allowed = ALLOWLIST_BY_VENDOR[canon_vendor] + ALLOWLIST_BY_VENDOR["generic"]
    for prefix in allowed:
        if lower == prefix:
            return cmd
        if lower.startswith(prefix + " "):
            suffix = cmd[len(prefix) + 1:].strip()
            parts = suffix.split()
            if len(parts) <= 2 and all(_SAFE_ARG_RE.match(p) for p in parts):
                return cmd
    raise UnsafeProbeCommandError(f"command {cmd!r} is not in the read-only allowlist for {canon_vendor}")


def default_probe_command(hypothesis: str, *, vendor: str = "generic") -> str:
    """Pick a safe allowlisted diagnostic command matching ``hypothesis``."""
    h = (hypothesis or "").lower()
    cv = _canonical_vendor(vendor)
    if "ha" in h or "failover" in h or "split" in h:
        if cv == "fortinet_fortios":
            return "get system ha status"
        if cv == "paloalto_panos":
            return "show high-availability state"
        if cv == "juniper_junos":
            return "show chassis cluster status"
    if "ospf" in h:
        if cv == "fortinet_fortios":
            return "get router info ospf neighbor"
        if cv == "juniper_junos":
            return "show ospf neighbor"
        return "show ip ospf neighbor"
    if "interface" in h or "optical" in h or "crc" in h or "link" in h:
        if cv in {"cisco_ios", "arista_eos"}:
            return "show interfaces counters errors"
        if cv == "cisco_nxos":
            return "show interface counters errors"
    if cv == "fortinet_fortios":
        return "get router info bgp summary"
    if cv == "paloalto_panos":
        return "show routing protocol bgp summary"
    return "show bgp summary"


_HA_HYPOTHESIS_RE = re.compile(
    r"\b(?:ha|high[- ]availability|failover|split[- ]brain|cluster|redundancy|mlag|vpc)\b"
)
_HA_FAULT_RE = re.compile(
    r"split[- ]brain|out[- ]of[- ]sync|not[- ]synchroni[sz]ed|unsynchroni[sz]ed|suspended|non-functional|"
    r"ineligible|\blost\b|inactive|disabled|\bfailed\b|heartbeat[^\n]{0,20}\bdown\b|"
    r"peer[- ]link[^\n]{0,20}\bdown\b|secondary-hold|weight[=: ]+0\b"
)
_HA_HEALTHY_RE = re.compile(
    r"\b(?:in[- ]sync|synchroni[sz]ed|active|standby|passive|primary|secondary|connected)\b|health status:\s*ok"
)


def _evaluate_ha_verdict(text: str) -> str:
    """HA output in context: ``active``/``standby``/``passive`` are the *healthy*
    roles of a normal pair; only genuine fault markers confirm a problem."""
    if _HA_FAULT_RE.search(text):
        return "confirmed"
    if _HA_HEALTHY_RE.search(text):
        return "refuted"
    return "inconclusive"


def _evaluate_verdict(hypothesis: str, output: str) -> str:
    """Heuristically classify probe output against the hypothesis."""
    text = (output or "").lower()
    if not text.strip():
        return "inconclusive"
    h = (hypothesis or "").lower()
    if _HA_HYPOTHESIS_RE.search(h):
        return _evaluate_ha_verdict(text)
    if any(w in text for w in ("idle", "active", "connect", "down", "hold timer", "standby", "split-brain", "err-disabled")):
        return "confirmed"
    if ("bgp" in h or "ospf" in h or "peer" in h) and ("established" in text or "full" in text) and "0/0" not in text:
        return "refuted"
    if ("ha" in h or "failover" in h) and ("in-sync" in text or "synchronized" in text):
        return "refuted"
    return "inconclusive"


def run_read_only_probe(
    device: str,
    command: str,
    *,
    vendor: str = "generic",
    allow_private: bool = False,
    timeout: float = 10.0,
) -> ProbeResult:
    """Execute one allowlisted read-only diagnostic command (fail-closed)."""
    safe_cmd = validate_readonly_command(command, vendor=vendor)
    if not device or not _SAFE_ARG_RE.match(device.strip()):
        raise UnsafeProbeCommandError(f"invalid device identifier: {device!r}")
    if not is_live_probe_enabled():
        return ProbeResult(
            ok=False,
            device=device,
            command=safe_cmd,
            output="",
            verdict="inconclusive",
            error="live probe disabled (set NETLOG_LIVE_PROBE_ENABLED=1)",
        )

    metrics.observe_live_probe()
    mcp_url = live_probe_mcp_url()
    if mcp_url:
        allow_priv = allow_private or env_flag("NETLOG_ALLOW_PRIVATE_OUTBOUND")
        target = validate_outbound_url(mcp_url, allow_private=allow_priv)
        try:
            with guarded_session(allow_private=allow_priv) as sess:
                resp = sess.post(
                    target,
                    json={"device": device, "command": safe_cmd, "read_only": True},
                    timeout=timeout,
                )
                resp.raise_for_status()
                body = resp.json() if "json" in (resp.headers.get("Content-Type") or "").lower() else {"output": resp.text}
                raw_out = str(body.get("output") or body.get("result") or "")
        except Exception as exc:
            return ProbeResult(ok=False, device=device, command=safe_cmd, output="", verdict="inconclusive", error=str(exc))
        cleaned = sanitize(raw_out, mask_pii=True)[0][:4000]
        return ProbeResult(ok=True, device=device, command=safe_cmd, output=cleaned, verdict="inconclusive")

    res = network_tool.run_command(device, safe_cmd, timeout=timeout)
    cleaned = sanitize(res.output, mask_pii=True)[0][:4000] if res.output else ""
    return ProbeResult(
        ok=res.ok,
        device=device,
        command=safe_cmd,
        output=cleaned,
        verdict="inconclusive",
        error=res.error,
    )


def verify_incident_hypothesis(
    device: str,
    hypothesis: str,
    *,
    vendor: str = "generic",
    command: str = "",
    incident: dict[str, Any] | None = None,
    allow_private: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run a read-only probe to verify ``hypothesis`` and optionally attach to ``incident``."""
    chosen_cmd = command.strip() if command.strip() else default_probe_command(hypothesis, vendor=vendor)
    probe = run_read_only_probe(device, chosen_cmd, vendor=vendor, allow_private=allow_private, timeout=timeout)
    verdict = _evaluate_verdict(hypothesis, probe.output) if probe.ok else "inconclusive"
    verification = {
        "ok": probe.ok,
        "device": device,
        "command": probe.command,
        "output": probe.output,
        "verdict": verdict,
        "error": probe.error,
    }
    if incident is not None:
        incident["live_verification"] = verification
    return verification
