"""Operational logging with secret redaction (rotating file for the desktop app, optional for the CLI).

Every registered secret (API keys, passwords) is replaced with "[redacted]" in every record before it
is written, including exception text, so log files are safe to attach to a support ticket.
"""
from __future__ import annotations

import logging
import logging.handlers
import os
import threading
from pathlib import Path
from typing import Optional

LOGGER_NAME = "panos_evaluator"
_secrets: set = set()
_lock = threading.Lock()


def register_secret(value: Optional[str]) -> None:
    if value and len(value) >= 3:
        with _lock:
            _secrets.add(value)


def redact(text: str) -> str:
    with _lock:
        secrets = sorted(_secrets, key=len, reverse=True)
    for secret in secrets:
        text = text.replace(secret, "[redacted]")
    for variable in ("PANOS_API_KEY", "PANOS_PASSWORD", "PANOS_SSH_PASSWORD"):
        value = os.environ.get(variable)
        if value and len(value) >= 3:
            text = text.replace(value, "[redacted]")
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if record.exc_info:
            formatter = logging.Formatter()
            message = message + "\n" + formatter.formatException(record.exc_info)
            record.exc_info = None
            record.exc_text = None
        record.msg, record.args = redact(message), ()
        return True


def get_logger(name: str = "") -> logging.Logger:
    return logging.getLogger(LOGGER_NAME + ("." + name if name else ""))


def configure(log_file: Optional[os.PathLike] = None, verbose: bool = False, console: bool = False) -> logging.Logger:
    """Attach handlers to the application logger (idempotent)."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    formatter = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8")
        handler.setLevel(logging.DEBUG if verbose else logging.INFO)
        handler.setFormatter(formatter)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
    if console:
        stream = logging.StreamHandler()
        stream.setLevel(logging.DEBUG if verbose else logging.WARNING)
        stream.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        stream.addFilter(RedactingFilter())
        logger.addHandler(stream)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger
