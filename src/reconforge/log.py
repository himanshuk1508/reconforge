"""Logging setup with redaction and optional JSON output.

Operational logs go to stderr so machine-readable command output on stdout stays
clean. Audit logging (append-only, authorization-relevant events) arrives with
storage in Phase 2.
"""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.logging import RichHandler

from reconforge.config.secrets import is_sensitive_key, redact_mapping, redact_text
from reconforge.core.text import strip_control

_RESERVED_ATTRS = frozenset(vars(logging.LogRecord("", 0, "", 0, "", (), None)).keys()) | {
    "message",
    "asctime",
}


class RedactionFilter(logging.Filter):
    """Remove control characters and credential-shaped substrings from records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = strip_control(redact_text(record.msg))
        if isinstance(record.args, Mapping):
            record.args = {
                key: strip_control(redact_text(value)) if isinstance(value, str) else value
                for key, value in record.args.items()
            }
        elif isinstance(record.args, tuple):
            record.args = tuple(
                strip_control(redact_text(arg)) if isinstance(arg, str) else arg
                for arg in record.args
            )
        return True


class JsonFormatter(logging.Formatter):
    """Render log records as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": strip_control(redact_text(record.getMessage())),
        }
        for key, value in record.__dict__.items():
            if key in _RESERVED_ATTRS or key.startswith("_"):
                continue
            payload[key] = "***" if is_sensitive_key(key) else redact_mapping(value)
        if record.exc_info:
            payload["exception"] = strip_control(redact_text(self.formatException(record.exc_info)))
        return json.dumps(payload, default=str)


def configure_logging(
    level: str = "INFO",
    *,
    verbose: bool = False,
    debug: bool = False,
    json_logs: bool = False,
    log_file: Path | None = None,
) -> logging.Logger:
    """Configure and return the ``reconforge`` package logger.

    Idempotent: calling it again replaces handlers instead of duplicating output.
    """

    effective = "DEBUG" if (debug or verbose) else level.upper()
    if not isinstance(getattr(logging, effective, None), int):
        raise ValueError(f"invalid log level: {level!r}")

    logger = logging.getLogger("reconforge")
    logger.setLevel(effective)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    if json_logs:
        stream_handler: logging.Handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(JsonFormatter())
    else:
        console = Console(stderr=True, soft_wrap=True)
        stream_handler = RichHandler(
            console=console,
            show_time=True,
            show_path=debug,
            markup=False,
            rich_tracebacks=True,
            tracebacks_show_locals=debug,
        )
        stream_handler.setFormatter(logging.Formatter("%(message)s"))

    stream_handler.addFilter(RedactionFilter())
    logger.addHandler(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(
            JsonFormatter()
            if json_logs
            else logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
        file_handler.addFilter(RedactionFilter())
        logger.addHandler(file_handler)

    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger without configuring global state."""

    return logging.getLogger(f"reconforge.{name}")
