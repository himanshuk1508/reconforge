"""Error taxonomy, exit codes, and text sanitisation."""

from __future__ import annotations

import pytest

from reconforge import __version__
from reconforge.core.errors import (
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_PARTIAL,
    EXIT_SCOPE_DENIED,
    EXIT_USAGE,
    AuthorizationRequired,
    ConfigError,
    NetworkError,
    ReconForgeError,
    RequestTimeout,
    ResponseTooLarge,
    ScanCancelled,
    ScopeError,
    ScopeViolation,
    StorageError,
    UnresolvableTarget,
    ValidationError,
    exit_code_for,
)
from reconforge.core.text import strip_control
from reconforge.net.useragent import build_user_agent


def test_exit_code_constants_are_stable() -> None:
    assert (EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_SCOPE_DENIED) == (0, 1, 2, 3)
    assert EXIT_PARTIAL == 4
    assert EXIT_INTERRUPTED == 130


def test_error_string_includes_optional_detail() -> None:
    plain = ReconForgeError("something failed")
    assert str(plain) == "something failed"
    assert plain.detail is None

    detailed = ReconForgeError("something failed", detail="because")
    assert str(detailed) == "something failed (because)"
    assert detailed.detail == "because"


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (ConfigError("bad config"), "config.invalid", EXIT_USAGE),
        (ValidationError("bad input"), "input.invalid", EXIT_USAGE),
        (AuthorizationRequired("no"), "scope.authorization_required", EXIT_SCOPE_DENIED),
        (ScopeViolation("no"), "scope.denied", EXIT_SCOPE_DENIED),
        (UnresolvableTarget("no"), "scope.unresolvable", EXIT_SCOPE_DENIED),
        (NetworkError("no"), "network.error", EXIT_ERROR),
        (RequestTimeout("no"), "network.timeout", EXIT_ERROR),
        (ResponseTooLarge("no"), "network.response_too_large", EXIT_ERROR),
        (StorageError("no"), "storage.error", EXIT_ERROR),
        (ScanCancelled("stop"), "scan.cancelled", EXIT_INTERRUPTED),
    ],
)
def test_error_codes_and_exit_codes(error: ReconForgeError, code: str, exit_code: int) -> None:
    assert error.code == code
    assert error.exit_code == exit_code
    assert exit_code_for(error) == exit_code


def test_scope_violation_carries_context() -> None:
    error = ScopeViolation(
        "denied",
        target="https://example.com/",
        reason="port_not_allowed",
        detail="port 81",
    )
    assert isinstance(error, ScopeError)
    assert error.target == "https://example.com/"
    assert error.reason == "port_not_allowed"
    assert "port 81" in str(error)


def test_unknown_errors_map_to_the_generic_exit_code() -> None:
    assert exit_code_for(RuntimeError("boom")) == EXIT_ERROR


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("plain", "plain"),
        ("\x1b[31mred\x1b[0m", "red"),
        ("null\x00byte", "nullbyte"),
        ("tab\tkept? yes", "tab\tkept? yes"),
        ("line\nbreak", "line\nbreak"),
        ("\x1b]0;title\x07", "]0;title"),
    ],
)
def test_strip_control(raw: str, expected: str) -> None:
    assert strip_control(raw) == expected


def test_user_agent_default_and_override() -> None:
    assert build_user_agent() == f"ReconForge/{__version__} (authorized reconnaissance)"
    assert build_user_agent("custom-agent") == "custom-agent"
