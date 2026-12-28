"""Built-in defaults and environment variable overrides."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from reconforge.config.schema import AppConfig
from reconforge.core.errors import ConfigError

DEFAULT_CONFIG = AppConfig()

ENV_PREFIX = "RECONFORGE_"

# Environment variables that influence loading rather than configuration values.
PATH_ENV_VARS = frozenset({"RECONFORGE_CONFIG", "RECONFORGE_DATA_DIR"})

# name -> (config path, value type). Deliberately explicit: an environment
# variable typo should not silently change a safety setting.
ENV_OVERRIDES: dict[str, tuple[tuple[str, ...], type]] = {
    "RECONFORGE_PROFILE": (("profile",), str),
    "RECONFORGE_OFFLINE": (("offline",), bool),
    "RECONFORGE_HTTP_TIMEOUT_S": (("http", "timeout_s"), float),
    "RECONFORGE_HTTP_MAX_RESPONSE_BYTES": (("http", "max_response_bytes"), int),
    "RECONFORGE_HTTP_MAX_REDIRECTS": (("http", "max_redirects"), int),
    "RECONFORGE_HTTP_RETRIES": (("http", "retries"), int),
    "RECONFORGE_HTTP_VERIFY_TLS": (("http", "verify_tls"), bool),
    "RECONFORGE_GLOBAL_RPS": (("rate_limit", "global_rps"), float),
    "RECONFORGE_PER_HOST_RPS": (("rate_limit", "per_host_rps"), float),
    "RECONFORGE_BURST": (("rate_limit", "burst"), int),
    "RECONFORGE_MAX_CONCURRENCY": (("rate_limit", "max_concurrency"), int),
    "RECONFORGE_DB_NAME": (("storage", "db_name"), str),
    "RECONFORGE_STORAGE_RETENTION_DAYS": (("storage", "retention_days"), int),
    "RECONFORGE_LOG_LEVEL": (("logging", "level"), str),
    "RECONFORGE_JSON_LOGS": (("logging", "json_logs"), bool),
    "RECONFORGE_TOOLS_ENABLED": (("tools", "enabled"), bool),
    "RECONFORGE_PLUGINS_ENABLED": (("plugins", "enabled"), bool),
    "RECONFORGE_BROWSER_ENABLED": (("browser", "enabled"), bool),
    "RECONFORGE_BROWSER_TIMEOUT_S": (("browser", "timeout_s"), float),
    "RECONFORGE_BROWSER_WIDTH": (("browser", "width"), int),
    "RECONFORGE_BROWSER_HEIGHT": (("browser", "height"), int),
}


def parse_bool(name: str, value: str) -> bool:
    lowered = value.strip().casefold()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be a boolean (true/false, 1/0, yes/no, on/off)")


def _parse(name: str, value: str, kind: type) -> Any:
    try:
        if kind is bool:
            return parse_bool(name, value)
        if kind is int:
            return int(value.strip())
        if kind is float:
            return float(value.strip())
        return value.strip()
    except ValueError as exc:
        raise ConfigError(f"{name} has an invalid value: {value!r}") from exc


def env_overrides(env: Mapping[str, str]) -> dict[str, Any]:
    """Translate recognized ``RECONFORGE_*`` variables into a nested mapping."""

    overrides: dict[str, Any] = {}
    for name, (path, kind) in ENV_OVERRIDES.items():
        raw = env.get(name)
        if raw is None or not raw.strip():
            continue
        parsed = _parse(name, raw, kind)
        cursor = overrides
        for segment in path[:-1]:
            cursor = cursor.setdefault(segment, {})
        cursor[path[-1]] = parsed
    return overrides
