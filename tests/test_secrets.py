"""Secret references, redaction, and environment-backed credential lookup."""

from __future__ import annotations

import pytest

from reconforge.config.schema import AppConfig
from reconforge.config.secrets import (
    Secret,
    SecretStore,
    is_sensitive_key,
    redact_mapping,
    redact_text,
)
from reconforge.core.errors import ConfigError


@pytest.mark.parametrize(
    "key",
    ["authorization", "Authorization", "api_key", "api-key", "apikey", "access_token", "secret"],
)
def test_sensitive_keys(key: str) -> None:
    assert is_sensitive_key(key) is True


@pytest.mark.parametrize("key", ["user_agent", "timeout", "profile", "provider"])
def test_non_sensitive_keys(key: str) -> None:
    assert is_sensitive_key(key) is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Authorization: Bearer abc.def.ghi", "Authorization: *** ***"),
        ("token=supersecret", "token=***"),
        ("https://example.com/?api_key=abc123&x=1", "https://example.com/?api_key=***&x=1"),
        ("password: hunter2", "password: ***"),
        ("no secrets here", "no secrets here"),
    ],
)
def test_redact_text(raw: str, expected: str) -> None:
    assert redact_text(raw) == expected


def test_redact_mapping_is_recursive_and_does_not_mutate() -> None:
    original = {
        "api_key": "abc",
        "nested": {"token": "def", "headers": [{"cookie": "ghi"}, {"safe": "value"}]},
        "profile": "safe",
    }
    redacted = redact_mapping(original)
    assert redacted == {
        "api_key": "***",
        "nested": {"token": "***", "headers": [{"cookie": "***"}, {"safe": "value"}]},
        "profile": "safe",
    }
    assert original["api_key"] == "abc"


def test_secret_never_renders_its_value() -> None:
    secret = Secret("top-secret-value")
    assert secret.reveal() == "top-secret-value"
    assert str(secret) == "***"
    assert repr(secret) == "Secret(***)"
    assert "top-secret-value" not in repr(secret)


def _config() -> AppConfig:
    return AppConfig.from_mapping(
        {
            "providers": {
                "shodan": {"token_env": "SHODAN_TOKEN"},
                "virustotal": {"token_env": "VT_TOKEN", "enabled": False},
                "public": {},
            }
        }
    )


def test_secret_store_resolves_only_from_the_environment() -> None:
    store = SecretStore(_config(), {"SHODAN_TOKEN": "shodan-value", "VT_TOKEN": ""})
    assert store.configured_providers() == ("public", "shodan", "virustotal")
    assert store.get("shodan") == Secret("shodan-value")
    assert store.get("virustotal") is None
    assert store.get("public") is None
    assert store.get("missing") is None


def test_secret_store_require_reports_actionable_errors() -> None:
    store = SecretStore(_config(), {})
    with pytest.raises(ConfigError, match="unknown provider"):
        store.require("missing")
    with pytest.raises(ConfigError, match="does not declare token_env"):
        store.require("public")
    with pytest.raises(ConfigError, match="SHODAN_TOKEN"):
        store.require("shodan")

    resolved = SecretStore(_config(), {"SHODAN_TOKEN": "value"}).require("shodan")
    assert resolved.reveal() == "value"
