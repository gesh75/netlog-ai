"""Arista EOS dedicated syslog parser.

Extracts structured fields from Arista EOS agent syslog messages
(``Bgp``, ``Mlag``, ``Evpn``, ``VxlanSwFwd``, ``LacpTxAgent``, ``Lag``,
``Ebra``, ``Xcvr``, ``Rib``, ``Stp``, ``Ospf``, ``Bfd``, ``ConfigAgent``,
``PhyEthtool``, etc.) while preserving ``base_event`` fields byte-for-byte.

Structured extractions:
- EOS agent name, facility, and mnemonic
- EVPN / VXLAN VNI and VTEP IP
- MLAG peer-link / state transitions
- BGP / OSPF / LACP / BFD peer, ASN, VRF, interface
- Transceiver / optical DOM & hardware environment alerts
"""
from __future__ import annotations

import re

from ai_log_analyzer.classifier import LogEvent
from ai_log_analyzer.parsers.base import Envelope
from ai_log_analyzer.parsers.entities import (
    _CAMEL_RE,
    _EOS_AGENTS,
    enrich_netos,
    extract_interface,
    valid_ip,
)
from ai_log_analyzer.parsers.generic import base_event, with_structure

_SYSLOG_FORMATS = frozenset({"rfc5424", "rfc3164", "junos", "loose"})

_EOS_MNEM_RE = re.compile(r"%(?P<fac>[A-Z][A-Z0-9_]{0,31})-(?P<sev>[0-7])-(?P<mnem>[A-Z0-9_]{1,48})")
_EOS_FACILITIES = frozenset({
    "MLAG", "VXLAN", "EVPN", "XCVR", "TRANSCEIVER", "LACP", "LAG", "LINEPROTO", "ETH",
    "HARDWARE", "ENVMON", "FAN", "POWER", "TEMP", "CAPACITY", "BGP", "OSPF", "BFD",
})
_VTEP_RE = re.compile(
    r"\b(?:vtep|remote[- ]?vtep|vxlan[- ]?peer|flood[- ]?vtep)\s*[:=]?\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b",
    re.IGNORECASE,
)
_MLAG_STATE_RE = re.compile(
    r"\b(?P<state>active|inactive|disabled|connected|disconnected|peer[- ]?link\s+(?:up|down)|"
    r"heartbeat\s+(?:lost|timeout|restored)|config[- ]?sanity)\b",
    re.IGNORECASE,
)
_DOM_LEVEL_RE = re.compile(
    r"\b(?P<level>high[- ]?alarm|low[- ]?alarm|high[- ]?warning|low[- ]?warning|"
    r"rx\s+power|tx\s+power|temperature|voltage|laser\s+bias|unsupported|fault|absent)\b",
    re.IGNORECASE,
)
_DOM_VAL_RE = re.compile(r"(?P<val>-?\d{1,4}(?:\.\d{1,3})?)\s*(?P<unit>dBm|mW|mA|C|V)\b")
_HW_ALERT_RE = re.compile(
    r"\b(?P<hw>fan\s+fail\w*|power\s+supply\s+fail\w*|over[- ]?temp\w*|thermal\s+alert|"
    r"tcam\s+(?:full|exhaust\w*|utilization)|mac\s+table\s+full|asic\s+error)\b",
    re.IGNORECASE,
)


def _is_arista_line(app: str, msg: str) -> bool:
    app_s = (app or "").strip()
    app_l = app_s.lower()
    if app_l in _EOS_AGENTS:
        return True
    if app_s and _CAMEL_RE.match(app_s) and "%" in msg:
        return True
    if "%" in msg:
        m = _EOS_MNEM_RE.search(msg)
        if m and m.group("fac") in ("MLAG", "VXLAN", "EVPN", "XCVR"):
            return True
    return False


class AristaParser:
    """First-class Arista EOS syslog parser."""

    name = "arista"
    priority = 47

    def parse(self, line: str, env: Envelope, default_host: str) -> LogEvent | None:
        if env.fmt not in _SYSLOG_FORMATS:
            return None
        app = env.appname or ""
        msg = env.body.strip()
        if not _is_arista_line(app, msg):
            return None

        ev = base_event(env, default_host)
        low = f"{app} {ev.message}".lower()
        fields = enrich_netos(ev.appname, ev.message)
        fields["vendor"] = "arista"

        attrs: dict[str, str] = {"agent": app or "eos"}
        m = _EOS_MNEM_RE.search(f"{app} {ev.message}")
        fac = ""
        if m:
            fac = m.group("fac")
            attrs["facility"] = fac
            attrs["mnemonic"] = m.group("mnem")
        if fields.get("attr:audit") == "cli":
            return with_structure(ev, fields, self.name, attrs=attrs)

        if not fields.get("interface"):
            intf = extract_interface(ev.message)
            if intf:
                fields["interface"] = intf

        # VXLAN / EVPN VTEP IP.
        if "vtep" in low or "vxlan" in low or "evpn" in low:
            vm = _VTEP_RE.search(ev.message)
            if vm:
                ip = valid_ip(vm.group("ip"))
                if ip:
                    attrs["vtep_ip"] = ip
                    fields.setdefault("peer_ip", ip)
            if "evpn" in low or "vxlan" in low:
                fields.setdefault("event_type", "evpn")
                if any(w in low for w in ("down", "unreachable", "removed", "lost", "flap")):
                    fields.setdefault("state", "down")
                elif any(w in low for w in ("up", "established", "learned", "restored")):
                    fields.setdefault("state", "up")

        # MLAG events.
        if fac == "MLAG" or app.lower() == "mlag" or "mlag" in low:
            fields["event_type"] = "mlag_state"
            ms = _MLAG_STATE_RE.search(ev.message)
            if ms:
                attrs["mlag_state"] = ms.group("state").lower()
            if any(w in low for w in ("inactive", "down", "lost", "disconnected", "timeout", "inconsistent")):
                fields["state"] = "down"
            elif any(w in low for w in ("active", "connected", "restored", "up")):
                fields["state"] = "up"

        # Transceiver / DOM alerts.
        if fac in ("XCVR", "TRANSCEIVER") or app.lower() in ("xcvr", "phyethtool") or "transceiver" in low:
            dl = _DOM_LEVEL_RE.search(ev.message)
            fields["event_type"] = "optical_dom"
            if dl:
                attrs["dom_alarm"] = dl.group("level").lower()
            dv = _DOM_VAL_RE.search(ev.message)
            if dv:
                attrs["dom_value"] = f"{dv.group('val')}{dv.group('unit')}"
            if any(w in low for w in ("alarm", "fault", "unsupported", "absent", "down", "fail")):
                fields.setdefault("state", "down")

        # Hardware / environment / TCAM alerts.
        hw = _HW_ALERT_RE.search(ev.message)
        if hw or fac in ("HARDWARE", "ENVMON", "FAN", "POWER", "TEMP", "CAPACITY"):
            fields.setdefault("event_type", "hardware_alert")
            if hw:
                attrs["hardware_alert"] = hw.group("hw").lower()
            if any(w in low for w in ("fail", "over", "full", "exhaust", "error", "alert", "crit")):
                fields.setdefault("state", "down")

        return with_structure(ev, fields, self.name, attrs=attrs)
