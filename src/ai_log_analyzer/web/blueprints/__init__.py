"""Flask Blueprints for the web app (see web/app.py create_app())."""
from ai_log_analyzer.web.blueprints import (
    admin,
    analysis,
    auth,
    chatops,
    core,
    incidents,
    llm,
    netops_v2,
    otlp,
    rag,
    remediation,
    sites,
    sources,
    triage,
)

__all__ = ['admin', 'analysis', 'auth', 'chatops', 'core', 'incidents', 'llm', 'netops_v2', 'otlp', 'rag', 'remediation', 'sites', 'sources', 'triage']
