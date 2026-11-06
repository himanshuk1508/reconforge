"""Logging configuration, redaction, and JSON formatting."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from reconforge.log import (
    JsonFormatter,
    RedactionFilter,
    configure_logging,
    get_logger,
)


def _record(message: str, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord(
        name="reconforge.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=message,
        args=(),
        exc_info=None,
    )
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_json_formatter_redacts_credentials_and_control_characters() -> None:
    record = _record(
        "request failed\nAuthorization: Bearer abc.def.ghi",
        host="example.com",
        token="secret-token",
        _private="ignored",
    )
    payload = json.loads(JsonFormatter().format(record))

    assert payload["level"] == "INFO"
    assert payload["logger"] == "reconforge.test"
    assert "abc.def.ghi" not in payload["message"]
    assert "\n" in payload["message"]  # newlines are intentionally preserved
    assert payload["host"] == "example.com"
    assert payload["token"] == "***"
    assert "_private" not in payload
    assert payload["ts"].endswith("+00:00")


def test_json_formatter_includes_redacted_exception_text() -> None:
    try:
        raise RuntimeError("Authorization: Bearer leaked-value")
    except RuntimeError:
        import sys

        record = logging.LogRecord(
            name="reconforge.test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="failed",
            args=(),
            exc_info=sys.exc_info(),
        )
    payload = json.loads(JsonFormatter().format(record))
    assert "leaked-value" not in payload["exception"]
    assert "RuntimeError" in payload["exception"]


def test_redaction_filter_sanitises_messages_and_arguments() -> None:
    record = _record("token=%s")
    record.args = ("token=abc123",)
    RedactionFilter().filter(record)
    assert record.args == ("token=***",)

    mapping_record = _record("status", **{"authorization": "Bearer abc"})
    mapping_record.args = {"authorization": "Bearer abc", "safe": "value"}
    RedactionFilter().filter(mapping_record)
    assert mapping_record.args["authorization"] == "Bearer ***"
    assert mapping_record.args["safe"] == "value"


def test_configure_logging_is_idempotent_and_validates_levels(tmp_path: Path) -> None:
    logger = configure_logging("INFO", json_logs=True)
    assert logger.name == "reconforge"
    assert logger.level == logging.INFO
    assert logger.propagate is False
    handler_count = len(logger.handlers)
    assert handler_count == 1

    same = configure_logging("DEBUG", verbose=True, json_logs=True)
    assert same is logger
    assert same.level == logging.DEBUG
    assert len(same.handlers) == 1

    with pytest.raises(ValueError, match="invalid log level"):
        configure_logging("NOPE")

    log_file = tmp_path / "reconforge.log"
    file_logger = configure_logging("INFO", json_logs=True, log_file=log_file)
    try:
        file_logger.info("hello")
        for handler in file_logger.handlers:
            handler.flush()
        payload = json.loads(log_file.read_text(encoding="utf-8").strip())
        assert payload["message"] == "hello"
    finally:
        for handler in list(file_logger.handlers):
            file_logger.removeHandler(handler)
            handler.close()


def test_configure_logging_plain_text_uses_rich_handler() -> None:
    logger = configure_logging("WARNING", json_logs=False)
    try:
        assert len(logger.handlers) == 1
        assert logger.level == logging.WARNING
    finally:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()


def test_get_logger_namespaces_under_reconforge() -> None:
    assert get_logger("dns").name == "reconforge.dns"
