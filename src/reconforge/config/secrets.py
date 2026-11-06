"""Secret references, redaction, and environment-backed credentials.

ReconForge never stores credential values in configuration files, the database,
or reports. Configuration holds only the *name* of an environment variable, and
values are resolved at runtime into a redacting wrapper.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from reconforge.config.schema import AppConfig
from reconforge.core.errors import ConfigError

_SENSITIVE_KEY = re.compile(
    r"(?i)(authorization|api[-_]?key|apikey|access[-_]?token|token|secret|password|passwd|cookie)"
)
_BEARER = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+")
_QUERY = re.compile(
    r"(?i)([?&](?:api[_-]?key|apikey|access_token|token|secret|password|key)=)[^&\s]+"
)
_ASSIGN = re.compile(
    r"(?i)\b(authorization|api[-_]?key|apikey|access_token|refresh_token|token|secret"
    r"|password|passwd|set-cookie|cookie)(\s*[:=]\s*)([^\s,;&\"']+)"
)


def is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY.search(key))


def redact_text(value: str) -> str:
    """Redact common credential shapes from free-form log text."""

    redacted = _BEARER.sub(r"\1 ***", value)
    redacted = _QUERY.sub(r"\1***", redacted)
    return _ASSIGN.sub(r"\1\2***", redacted)


def redact_mapping(value: Any) -> Any:
    """Return a copy of ``value`` with sensitive mapping keys redacted."""

    if isinstance(value, Mapping):
        return {
            key: ("***" if isinstance(key, str) and is_sensitive_key(key) else redact_mapping(item))
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_mapping(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class Secret:
    """A credential that never renders itself in logs or tracebacks."""

    value: str = field(repr=False)

    def reveal(self) -> str:
        return self.value

    def __str__(self) -> str:
        return "***"

    def __repr__(self) -> str:
        return "Secret(***)"


class SecretStore:
    """Resolves provider credentials from environment variables on demand."""

    def __init__(self, config: AppConfig, env: Mapping[str, str] | None = None) -> None:
        self._config = config
        self._env = dict(os.environ if env is None else env)

    def get(self, provider: str) -> Secret | None:
        provider_config = self._config.providers.get(provider)
        if provider_config is None or provider_config.token_env is None:
            return None
        raw = self._env.get(provider_config.token_env)
        if not raw:
            return None
        return Secret(raw)

    def require(self, provider: str) -> Secret:
        provider_config = self._config.providers.get(provider)
        if provider_config is None:
            raise ConfigError(f"unknown provider: {provider}")
        if provider_config.token_env is None:
            raise ConfigError(f"provider {provider} does not declare token_env")
        secret = self.get(provider)
        if secret is None:
            raise ConfigError(
                f"provider {provider} requires environment variable {provider_config.token_env}"
            )
        return secret

    def configured_providers(self) -> tuple[str, ...]:
        return tuple(sorted(self._config.providers))
