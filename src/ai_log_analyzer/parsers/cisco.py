"""Cisco enterprise syslog parser (IOS-XE, IOS-XR, NX-OS, ASA, FTD).

Extracts structured fields from Cisco ``%FACILITY-SEV-MNEMONIC`` messages while
preserving legacy ``base_event`` fields (timestamp, hostname, appname,
severity_raw, message) for full backward compatibility.

Structured extractions:
- facility, mnemonic, numeric severity, and OS family (ios / nxos / asa / ftd)
- VRF, BGP peer & ASN (keeping NX-OS local process ASN separate from remote ASN)
- OSPF neighbor & area
- Interface, CRC / input error counters
- Optical DOM / transceiver alarms
- HA / redundancy / vPC / failover state transitions
- ASA / FTD packet drop reasons, source/dest IPs, and policy names
"""
from __future__ import annotations

import re

from ai_log_analyzer.classifier import LogEvent
from ai_log_analyzer.parsers.base import Envelope, pri_to_severity
from ai_log_analyzer.parsers.entities import (
    _CAMEL_RE,
    _EOS_AGENTS,
    _NXOS_FACILITIES,
    enrich_netos,
    extract_interface,
    valid_ip,
)
from ai_log_analyzer.parsers.generic import base_event, with_structure

# Bounded, ReDoS-safe Cisco syslog mnemonic matchers.
# Handles standard "%FAC-SEV-MNEM", IOS-XR "%FAC1-FAC2-SEV-MNEM", and ASA/FTD "%ASA-4-106023".
_CISCO_MNEM_RE = re.compile(
    r"%(?P<fac>[A-Z][A-Z0-9_]{0,31})(?:-(?P<subfac>[A-Z][A-Z0-9_]{0,31}))?-"
    r"(?P<sev>[0-7])-(?P<mnem>[A-Z0-9_]{1,48})"
)
_SYSLOG_FORMATS = frozenset({"rfc5424", "rfc3164", "junos", "loose"})

# Cisco numeric syslog severities 0..7 map directly to RFC 5424 severity names.
_CISCO_SEV = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")

_ASA_FACILITIES = frozenset({"ASA", "PIX"})
_FTD_FACILITIES = frozenset({"FTD", "NGFW"})
_HA_FACILITIES = frozenset({"RF", "REDUNDANCY", "HSRP", "VRRP", "GLBP", "VPC", "HA", "HA_EM", "FAILOVER", "SSO"})
_DOM_FACILITIES = frozenset({"DOM", "TRANSCEIVER", "SFP", "OPTICS", "CFP", "QSFP", "ENTITY_ALARM"})

# Entity extractors (all linear-time with bounded quantifiers / negated char classes).
_OSPF_AREA_RE = re.compile(r"\barea\s+(?P<area>\d{1,10}(?:\.\d{1,3}){0,3})\b", re.IGNORECASE)
_CRC_COUNT_RE = re.compile(r"\b(?P<count>\d{1,10})\s+CRC\b|\bCRC(?:[-_ ]?errors?)?\s*[:=]\s*(?P<count2>\d{1,10})\b", re.IGNORECASE)
_INPUT_ERR_RE = re.compile(
    r"\b(?P<count>\d{1,10})\s+input\s+errors?\b|\binput[-_ ]?errors?\s*[:=]\s*(?P<count2>\d{1,10})\b",
    re.IGNORECASE,
)
_DOM_METRIC_RE = re.compile(
    r"\b(?P<metric>Rx\s+power|Tx\s+power|Rx\s+optical\s+power|Tx\s+optical\s+power|bias\s+current|temperature|voltage)\b",
    re.IGNORECASE,
)
_DOM_VAL_RE = re.compile(r"(?P<val>-?\d{1,4}(?:\.\d{1,3})?)\s*(?P<unit>dBm|mW|mA|C|V)\b")
_DOM_LEVEL_RE = re.compile(
    r"\b(?P<level>high[- ]?alarm|low[- ]?alarm|high[- ]?warning|low[- ]?warning|"
    r"rx\s+los|tx\s+fault|signal\s+lost|unsupported\s+transceiver)\b",
    re.IGNORECASE,
)
_HA_STATE_RE = re.compile(
    r"\b(?P<state>active|standby(?:\s+ready)?|failed|split[- ]?brain|failover|switchover|"
    r"peer[- ]?unreachable|peer[- ]?link\s+down|dual[- ]?active)\b",
    re.IGNORECASE,
)
_ASA_DROP_REASON_RE = re.compile(
    r"(?:reason|drop[- ]?reason)\s*[:=]\s*(?P<reason>[^,;()]{2,80})"
    r"|(?P<reason2>Deny\s+(?:tcp|udp|icmp|ip|inbound|outbound)|"
    r"Teardown\s+\w+\s+connection|No\s+translation\s+group\s+found|"
    r"Asymmetric\s+NAT|SYN\s+flood|Reverse-path\s+verify\s+failed|"
    r"Spoof\s+attack|Drop\s+rate-\d+\s+exceeded)",
    re.IGNORECASE,
)
_ASA_POLICY_RE = re.compile(
    r"\b(?:access-group|by\s+access-list|ACL|policy)\s+[\"\']?(?P<pol>[A-Za-z0-9_.-]{1,64})[\"\']?",
    re.IGNORECASE,
)
_ASA_SRC_DST_RE = re.compile(
    r"\bsrc\s+(?:[A-Za-z0-9_.-]+:)?(?P<src>\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,5})?"
    r".{0,40}?\bdst\s+(?:[A-Za-z0-9_.-]+:)?(?P<dst>\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,5})?",
    re.IGNORECASE,
)
_ASA_FLOW_RE = re.compile(
    r"\bfrom\s+(?:[A-Za-z0-9_.-]+:)?(?P<src>\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,5})?"
    r"\s+to\s+(?:[A-Za-z0-9_.-]+:)?(?P<dst>\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,5})?",
    re.IGNORECASE,
)
_NXOS_BGP_PROC_RE = re.compile(r"\bbgp-\d{1,10}\s+\[\d{1,7}\]")


def _detect_os_family(fac: str, subfac: str, msg: str) -> str:
    if fac in _FTD_FACILITIES:
        return "cisco_ftd"
    if fac in _ASA_FACILITIES:
        return "cisco_asa"
    if fac in _NXOS_FACILITIES or subfac in _NXOS_FACILITIES or _NXOS_BGP_PROC_RE.search(msg):
        return "cisco_nxos"
    return "cisco_ios"


def _is_arista_line(app: str, fac: str, subfac: str = "") -> bool:
    if subfac:
        return False
    app_l = (app or "").strip().lower()
    if app_l in _EOS_AGENTS:
        return True
    if app and _CAMEL_RE.match(app):
        return True
    return fac in ("MLAG", "VXLAN", "EVPN", "XCVR") and not app_l.startswith("nx")


class CiscoParser:
    """First-class Cisco IOS-XE / IOS-XR / NX-OS / ASA / FTD syslog parser."""

    name = "cisco"
    priority = 45

    def parse(self, line: str, env: Envelope, default_host: str) -> LogEvent | None:
        app = env.appname or ""
        body = env.body or line
        probe = f"{app} {body}" if app else body
        if "%" not in probe:
            return None
        m = _CISCO_MNEM_RE.search(probe)
        if not m:
            return None

        fac = m.group("fac")
        subfac = m.group("subfac") or ""
        sev_num = int(m.group("sev"))
        mnem = m.group("mnem")

        # Never steal Arista EOS or FRR unprefixed "%ADJCHANGE:" lines.
        if _is_arista_line(app, fac, subfac):
            return None
        if app.lower() in ("bgpd", "ospfd", "zebra", "bfdd", "isisd", "frr"):
            return None

        if env.fmt in _SYSLOG_FORMATS:
            ev = base_event(env, default_host)
        else:
            sev = pri_to_severity(env.pri) if env.pri is not None else _CISCO_SEV[sev_num]
            ev = LogEvent(
                timestamp="",
                hostname=env.hostname or default_host,
                appname=f"%{fac}-{sev_num}-{mnem}",
                severity_raw=sev,
                message=body.strip(),
            )

        msg = ev.message
        low = f"{fac} {mnem} {msg}".lower()
        os_family = _detect_os_family(fac, subfac, msg)
        fields = enrich_netos(ev.appname, msg)
        fields["vendor"] = os_family

        attrs: dict[str, str] = {
            "facility": f"{fac}-{subfac}" if subfac else fac,
            "mnemonic": mnem,
            "cisco_severity": str(sev_num),
            "os_family": os_family,
        }
        if fields.get("attr:audit") == "cli":
            return with_structure(ev, fields, self.name, attrs=attrs)

        # OSPF area extraction.
        if "ospf" in low:
            am = _OSPF_AREA_RE.search(msg)
            if am:
                attrs["ospf_area"] = am.group("area")

        # Interface extraction fallback for DOM / errors / HA lines.
        if not fields.get("interface"):
            intf = extract_interface(msg)
            if intf:
                fields["interface"] = intf

        # CRC & input error counts.
        if "crc" in low:
            cm = _CRC_COUNT_RE.search(msg)
            if cm:
                attrs["crc_errors"] = cm.group("count") or cm.group("count2") or ""
                fields.setdefault("event_type", "interface_errors")
        if "input" in low and "error" in low:
            im = _INPUT_ERR_RE.search(msg)
            if im:
                attrs["input_errors"] = im.group("count") or im.group("count2") or ""
                fields.setdefault("event_type", "interface_errors")

        # Optical DOM / transceiver alarms.
        if fac in _DOM_FACILITIES or subfac in _DOM_FACILITIES or any(
            k in low for k in ("transceiver", "rx power", "tx power", "dom_", "optical", "sfp", "qsfp")
        ):
            dm = _DOM_METRIC_RE.search(msg)
            dv = _DOM_VAL_RE.search(msg)
            dl = _DOM_LEVEL_RE.search(msg)
            if dm or dl or fac in _DOM_FACILITIES:
                fields["event_type"] = "optical_dom"
                if dm:
                    attrs["dom_metric"] = dm.group("metric").lower()
                if dv:
                    attrs["dom_value"] = f"{dv.group('val')}{dv.group('unit')}"
                if dl:
                    attrs["dom_alarm"] = dl.group("level").lower()
                if "alarm" in low or "fault" in low or "los" in low or "fail" in low:
                    fields.setdefault("state", "down")

        # HA / Failover / Redundancy / vPC state.
        if fac in _HA_FACILITIES or subfac in _HA_FACILITIES or (
            os_family in ("cisco_asa", "cisco_ftd") and "failover" in low
        ) or ("switchover" in low or "failover" in low or "vpc" in low and "peer" in low):
            fields["event_type"] = "ha_state"
            hm = _HA_STATE_RE.search(msg)
            if hm:
                attrs["ha_state"] = hm.group("state").lower()
            if any(w in low for w in ("fail", "down", "lost", "split", "dual-active", "unreachable")):
                fields.setdefault("state", "down")
            elif any(w in low for w in ("ready", "sync", "up", "active")):
                fields.setdefault("state", "up")

        # ASA / FTD firewall drop / deny reasons.
        if os_family in ("cisco_asa", "cisco_ftd") and any(
            k in low for k in ("deny", "drop", "blocked", "teardown", "spoof", "flood", "reverse-path", "asymmetric")
        ):
            if "event_type" not in fields:
                fields["event_type"] = "firewall_drop"
            fields["action"] = "drop"
            dr = _ASA_DROP_REASON_RE.search(msg)
            if dr:
                attrs["drop_reason"] = (dr.group("reason") or dr.group("reason2") or "").strip()
            pm = _ASA_POLICY_RE.search(msg)
            if pm:
                attrs["policy"] = pm.group("pol")
            fm = _ASA_SRC_DST_RE.search(msg) or _ASA_FLOW_RE.search(msg)
            if fm:
                src = valid_ip(fm.group("src"))
                dst = valid_ip(fm.group("dst"))
                if src:
                    attrs["src_ip"] = src
                if dst:
                    attrs["dst_ip"] = dst

        return with_structure(ev, fields, self.name, attrs=attrs)
