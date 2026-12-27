"""Logging filter to redact live signing & completion tokens from Uvicorn access and error logs."""

from __future__ import annotations

import logging
from typing import Any

from .security import redact_signing_links


def _redact_arg(val: Any) -> Any:
    if isinstance(val, str):
        return redact_signing_links(val)
    if isinstance(val, tuple):
        return tuple(_redact_arg(v) for v in val)
    if isinstance(val, list):
        return [_redact_arg(v) for v in val]
    if isinstance(val, dict):
        return {k: _redact_arg(v) for k, v in val.items()}
    return val


class SigningTokenLogFilter(logging.Filter):
    """Redact /sign/<token> and /api/v1/public/sign/<token> in log messages and args."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_signing_links(record.msg)
        if record.args:
            record.args = _redact_arg(record.args)
        return True


_FILTER_SINGLETON = SigningTokenLogFilter()


def install_access_log_redaction() -> None:
    """Attach token-redacting filter idempotently to Uvicorn access/error loggers and their handlers."""
    for logger_name in ("uvicorn.access", "uvicorn.error", "uvicorn"):
        lg = logging.getLogger(logger_name)
        if _FILTER_SINGLETON not in lg.filters:
            lg.addFilter(_FILTER_SINGLETON)
        for handler in lg.handlers:
            if _FILTER_SINGLETON not in handler.filters:
                handler.addFilter(_FILTER_SINGLETON)
