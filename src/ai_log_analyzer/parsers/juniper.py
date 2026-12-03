"""Juniper Junos dedicated syslog parser.

Handles Junos daemons (``rpd``, ``chassisd``, ``kernel``, ``iked``, ``kmd``,
``jsrp`` / ``jsrpd``, ``dcd``, ``lacpd``, ``mib2d``, ``l2ald``, ``pfed``,
``jddosd``, ``alarmd``, ``mgd``, ``eswd``, ``eventd``) and Junos structured
event tags (``RPD_*``, ``CHASSISD_*``, ``JSRPD_*``, ``KMD_*``, etc.).

Preserves ``base_event`` fields byte-for-byte for legacy compatibility while
adding structured extractions for:
- daemon & Junos event tag
- routing-instance / VRF (mapping ``master`` -> ``default``)
- BGP / OSPF peer, ASN, and OSPF area
- FPC / PIC slot numbers and Junos interface names
- Optical / DOM alarms (``chassisd`` / transceiver warnings)
- SRX HA chassis cluster failover & redundancy-group transitions
"""
from __future__ import annotations

import re

from ai_log_analyzer.classifier import LogEvent
from ai_log_analyzer.parsers.base import Envelope
from ai_log_analyzer.parsers.entities import (
    _JUNOS_APPS,
    _JUNOS_TAG_RE,
    enrich_netos,
    extract_interface,
)
from ai_log_analyzer.parsers.generic import base_event, with_structure

_SYSLOG_FORMATS = frozenset({"rfc5424", "rfc3164", "junos", "loose"})

_JUNOS_DAEMONS = _JUNOS_APPS | frozenset({
    "jsrpd", "jsrp", "eswd", "bfdd", "snmpd", "cfmd", "rtlogd", "pfe", "fpc",
})
_JUNOS_KERNEL_HINTS = (
    "if_pfe", "jsrp", "rpd_", "chassisd_", "xe-", "et-", "ge-", "ae", "reth", "irb.", "st0.", "fpc",
)

# Bounded, ReDoS-safe extractors.
_FPC_PIC_RE = re.compile(
    r"\bfpc\s*(?P<fpc>\d{1,2})(?:[/,\s]+pic\s*(?P<pic>\d{1,2}))?\b"
    r"|\b(?:xe|et|ge|mge)-(?P<fpc2>\d{1,2})/(?P<pic2>\d{1,2})/\d{1,3}",
    re.IGNORECASE,
)
_RETH_RE = re.compile(r"\b(?P<if>reth\d{1,3}(?:\.\d{1,5})?|lo\d{1,2}(?:\.\d{1,5})?)\b")
_OSPF_AREA_RE = re.compile(r"\barea\s+(?P<area>\d{1,10}(?:\.\d{1,3}){0,3})\b", re.IGNORECASE)
_RG_RE = re.compile(r"\bredundancy[- ]?group\s+(?P<rg>\d{1,3})\b", re.IGNORECASE)
_HA_STATE_RE = re.compile(
    r"\b(?P<state>primary|secondary(?:-hold)?|lost|ineligible|disabled|hold|failover)\b",
    re.IGNORECASE,
)
_DOM_LEVEL_RE = re.compile(
    r"\b(?P<level>high[- ]?alarm|low[- ]?alarm|high[- ]?warning|low[- ]?warning|"
    r"rx\s+los|tx\s+fault|over\s+temperature)\b",
    re.IGNORECASE,
)
_DOM_METRIC_FALLBACK_RE = re.compile(
    r"\b(?P<level>laser\s+bias|optical\s+power)\b",
    re.IGNORECASE,
)
_DOM_VAL_RE = re.compile(r"(?P<val>-?\d{1,4}(?:\.\d{1,3})?)\s*(?P<unit>dBm|mW|mA|C|V)\b")


def _is_junos_line(app: str, msg: str) -> bool:
    app_l = (app or "").strip().lower()
    if app_l in _JUNOS_APPS or app_l in ("jsrpd", "jsrp", "eswd"):
        return True
    if _JUNOS_TAG_RE.search(msg):
        return True
    if app_l == "kernel":
        low = msg.lower()
        return any(h in low for h in _JUNOS_KERNEL_HINTS)
    return False


class JuniperParser:
    """First-class Juniper Junos syslog parser."""

    name = "juniper"
    priority = 46

    def parse(self, line: str, env: Envelope, default_host: str) -> LogEvent | None:
        if env.fmt not in _SYSLOG_FORMATS:
            return None
        app = env.appname or ""
        msg = env.body.strip()
        if not _is_junos_line(app, msg):
            return None

        ev = base_event(env, default_host)
        low = f"{app} {ev.message}".lower()
        fields = enrich_netos(ev.appname, ev.message)
        fields["vendor"] = "juniper"

        daemon = app.lower()
        attrs: dict[str, str] = {"daemon": daemon or "junos"}
        tag_m = _JUNOS_TAG_RE.search(ev.message)
        if tag_m:
            attrs["junos_tag"] = tag_m.group(0)
        if fields.get("attr:audit") == "cli":
            return with_structure(ev, fields, self.name, attrs=attrs)

        # Interface fallback including reth/lo0.
        if not fields.get("interface"):
            intf = extract_interface(ev.message)
            if not intf:
                rm = _RETH_RE.search(ev.message)
                if rm:
                    intf = rm.group("if")
            if intf:
                fields["interface"] = intf

        # FPC / PIC slot extraction.
        fp = _FPC_PIC_RE.search(ev.message)
        if fp:
            fpc = fp.group("fpc") or fp.group("fpc2")
            pic = fp.group("pic") or fp.group("pic2")
            if fpc is not None:
                attrs["fpc"] = fpc
            if pic is not None:
                attrs["pic"] = pic

        # OSPF area.
        if "ospf" in low:
            am = _OSPF_AREA_RE.search(ev.message)
            if am:
                attrs["ospf_area"] = am.group("area")

        # Optical / DOM alarms from chassisd or transceiver logs.
        if daemon == "chassisd" or "chassisd_" in low or "xcvr" in low or "optic" in low or "sfp" in low:
            dl = _DOM_LEVEL_RE.search(ev.message) or _DOM_METRIC_FALLBACK_RE.search(ev.message)
            if dl or any(k in low for k in ("rx power", "tx power", "dom", "optical", "transceiver")):
                fields["event_type"] = "optical_dom"
                if dl:
                    attrs["dom_alarm"] = dl.group("level").lower()
                dv = _DOM_VAL_RE.search(ev.message)
                if dv:
                    attrs["dom_value"] = f"{dv.group('val')}{dv.group('unit')}"
                if any(w in low for w in ("alarm", "fault", "los", "fail", "over")):
                    fields.setdefault("state", "down")

        # SRX HA cluster failover (jsrp / jsrpd).
        if daemon in ("jsrp", "jsrpd") or "jsrpd_" in low or "redundancy group" in low or "redundancy-group" in low:
            fields["event_type"] = "ha_state"
            rg = _RG_RE.search(ev.message)
            if rg:
                attrs["redundancy_group"] = rg.group("rg")
            hs = _HA_STATE_RE.search(ev.message)
            if hs:
                attrs["ha_state"] = hs.group("state").lower()
            if any(w in low for w in ("lost", "fail", "ineligible", "down", "disabled", "secondary-hold")):
                fields["state"] = "down"
            elif "primary" in low or "ready" in low:
                fields.setdefault("state", "up")

        # IKE / IPsec from iked.
        if daemon == "iked" and "event_type" not in fields:
            fields["event_type"] = "ipsec_tunnel"

        return with_structure(ev, fields, self.name, attrs=attrs)
