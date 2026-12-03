"""Pluggable log-source connectors.

Each source implements the `LogSource` Protocol from `base.py` and emits
`LogEvent` instances (defined in `ai_log_analyzer.classifier`). The registry
allows dynamic discovery without modifying core code.

Built-in connectors (each registers itself on import):
  - kibana / elasticsearch  Elasticsearch _search API
  - splunk                  Splunk REST oneshot search
  - loki                    Grafana Loki query_range API
  - syslog                  UDP/TCP syslog listener with ring buffer
  - snmp                    SNMP trap receiver (UDP 162, v1/v2c/v3) with ring buffer
  - librenms                LibreNMS REST API eventlog
  - servicenow              ServiceNow Table API (em_alert, incident, syslog)
  - solarwinds              SolarWinds Orion SWIS (parameterized SWQL) + Observability SaaS logs/alerts

Custom connectors register themselves with `registry.register(kind, factory)`.
"""
from __future__ import annotations

# Trigger self-registration of all built-in connectors. Import order matters
# only for which alias wins when there are duplicates — currently none.
from ai_log_analyzer.sources import (  # noqa: F401,E402
    cloud_sase,
    gnmi_flow,
    kibana,
    librenms,
    loki,
    otlp,
    servicenow,
    snmp,
    solarwinds,
    splunk,
    syslog,
)
from ai_log_analyzer.sources.base import (  # noqa: F401
    LogSource,
    SourceAuthError,
    SourceConfig,
    SourceError,
    SourceTimeoutError,
    registry,
    validate_outbound_url,
)

__all__ = [
    "LogSource",
    "SourceConfig",
    "SourceError",
    "SourceTimeoutError",
    "SourceAuthError",
    "registry",
    "validate_outbound_url",
    "servicenow",
    "solarwinds",
]
