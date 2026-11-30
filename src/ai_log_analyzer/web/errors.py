"""Client-safe error messages for the web API (CodeQL py/stack-trace-exposure).

Exception text must never reach an API client: it can carry filesystem
paths, SQL fragments, or upstream internals. Log the full detail
server-side (with traceback) and return a generic message instead.
"""
from __future__ import annotations

import logging

log = logging.getLogger(__name__)

_GENERIC_MESSAGE = "Request failed — see server logs for details."


def safe_error_message(exc: BaseException, *, context: str) -> str:
    """Log ``exc`` server-side and return a client-safe generic message.

    Call from inside an ``except`` block so ``exc_info`` captures the
    traceback. The returned string is safe to put in any JSON error body.
    """
    log.warning("%s failed: %s", context, exc, exc_info=True)
    return _GENERIC_MESSAGE
