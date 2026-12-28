"""Typed configuration models with strict validation.

Unknown keys are rejected: a silently ignored safety setting is worse than a
startup error. Every section exposes ``from_mapping`` and ``to_dict`` so the
loader can merge raw YAML early and validate exactly once.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from reconforge.core.errors import ConfigError

_PROFILE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")
_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
_SUPPORTED_VERSION = 1


def _mapping(value: Any, path: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{path} must be a mapping")
    for key in value:
        if not isinstance(key, str):
            raise ConfigError(f"{path} contains a non-string key: {key!r}")
    return value


def _unknown(mapping: Mapping[str, Any], allowed: set[str], path: str) -> None:
    extra = sorted(set(mapping) - allowed)
    if extra:
        joined = ", ".join(extra)
        raise ConfigError(f"unknown configuration key(s) at {path}: {joined}")


def _get_bool(mapping: Mapping[str, Any], key: str, default: bool, path: str) -> bool:
    value = mapping.get(key, default)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().casefold()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off"}:
            return False
    raise ConfigError(f"{path}.{key} must be a boolean")


def _get_int(
    mapping: Mapping[str, Any],
    key: str,
    default: int,
    path: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    value = mapping.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{path}.{key} must be an integer")
    if not minimum <= value <= maximum:
        raise ConfigError(f"{path}.{key} must be between {minimum} and {maximum}")
    return value


def _get_float(
    mapping: Mapping[str, Any],
    key: str,
    default: float,
    path: str,
    *,
    minimum: float,
    maximum: float,
) -> float:
    value = mapping.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ConfigError(f"{path}.{key} must be a number")
    number = float(value)
    if not minimum <= number <= maximum:
        raise ConfigError(f"{path}.{key} must be between {minimum} and {maximum}")
    return number


def _get_str(mapping: Mapping[str, Any], key: str, default: str | None, path: str) -> str | None:
    value = mapping.get(key, default)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{path}.{key} must be a string")
    stripped = value.strip()
    if not stripped:
        raise ConfigError(f"{path}.{key} must not be empty")
    return stripped


def _get_str_tuple(
    mapping: Mapping[str, Any], key: str, default: tuple[str, ...], path: str
) -> tuple[str, ...]:
    value = mapping.get(key, default)
    if not isinstance(value, list | tuple):
        raise ConfigError(f"{path}.{key} must be a list of strings")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"{path}.{key} must contain non-empty strings")
        items.append(item.strip())
    return tuple(items)


@dataclass(frozen=True, slots=True)
class HttpConfig:
    timeout_s: float = 10.0
    max_response_bytes: int = 10 * 1024 * 1024
    max_redirects: int = 5
    retries: int = 2
    backoff_base_s: float = 0.5
    verify_tls: bool = True
    user_agent: str | None = None

    @classmethod
    def from_mapping(cls, value: Any, path: str = "http") -> HttpConfig:
        data = _mapping(value, path)
        _unknown(
            data,
            {
                "timeout_s",
                "max_response_bytes",
                "max_redirects",
                "retries",
                "backoff_base_s",
                "verify_tls",
                "user_agent",
            },
            path,
        )
        user_agent = _get_str(data, "user_agent", None, path)
        if user_agent is not None and len(user_agent) > 256:
            raise ConfigError(f"{path}.user_agent must be at most 256 characters")
        return cls(
            timeout_s=_get_float(data, "timeout_s", 10.0, path, minimum=0.1, maximum=300.0),
            max_response_bytes=_get_int(
                data,
                "max_response_bytes",
                10 * 1024 * 1024,
                path,
                minimum=1024,
                maximum=1024 * 1024 * 1024,
            ),
            max_redirects=_get_int(data, "max_redirects", 5, path, minimum=0, maximum=20),
            retries=_get_int(data, "retries", 2, path, minimum=0, maximum=5),
            backoff_base_s=_get_float(data, "backoff_base_s", 0.5, path, minimum=0.0, maximum=10.0),
            verify_tls=_get_bool(data, "verify_tls", True, path),
            user_agent=user_agent,
        )


@dataclass(frozen=True, slots=True)
class RateLimitConfig:
    global_rps: float = 2.0
    per_host_rps: float = 1.0
    burst: int = 2
    max_concurrency: int = 8

    @classmethod
    def from_mapping(cls, value: Any, path: str = "rate_limit") -> RateLimitConfig:
        data = _mapping(value, path)
        _unknown(
            data,
            {"global_rps", "per_host_rps", "burst", "max_concurrency"},
            path,
        )
        return cls(
            global_rps=_get_float(data, "global_rps", 2.0, path, minimum=0.1, maximum=100.0),
            per_host_rps=_get_float(data, "per_host_rps", 1.0, path, minimum=0.1, maximum=100.0),
            burst=_get_int(data, "burst", 2, path, minimum=1, maximum=100),
            max_concurrency=_get_int(data, "max_concurrency", 8, path, minimum=1, maximum=64),
        )


@dataclass(frozen=True, slots=True)
class StorageConfig:
    data_dir: str | None = None
    db_name: str = "reconforge.db"
    retention_days: int | None = None

    @classmethod
    def from_mapping(cls, value: Any, path: str = "storage") -> StorageConfig:
        data = _mapping(value, path)
        _unknown(data, {"data_dir", "db_name", "retention_days"}, path)
        db_name = _get_str(data, "db_name", "reconforge.db", path)
        if db_name is None:  # pragma: no cover - default is not None
            raise ConfigError(f"{path}.db_name is required")
        if db_name in {".", ".."} or any(sep in db_name for sep in ("/", "\\")):
            raise ConfigError(f"{path}.db_name must be a plain file name")
        if not db_name.endswith((".db", ".sqlite", ".sqlite3")):
            raise ConfigError(f"{path}.db_name must end with .db, .sqlite, or .sqlite3")
        data_dir = _get_str(data, "data_dir", None, path)
        retention_days = data.get("retention_days")
        if retention_days is not None:
            if isinstance(retention_days, bool) or not isinstance(retention_days, int):
                raise ConfigError(f"{path}.retention_days must be an integer or null")
            if not 1 <= retention_days <= 3650:
                raise ConfigError(f"{path}.retention_days must be between 1 and 3650")
        return cls(
            data_dir=data_dir,
            db_name=db_name,
            retention_days=retention_days,
        )


@dataclass(frozen=True, slots=True)
class LoggingConfig:
    level: str = "INFO"
    json_logs: bool = False
    log_file: str | None = None

    @classmethod
    def from_mapping(cls, value: Any, path: str = "logging") -> LoggingConfig:
        data = _mapping(value, path)
        _unknown(data, {"level", "json_logs", "log_file"}, path)
        level = _get_str(data, "level", "INFO", path)
        if level is None:  # pragma: no cover - default is not None
            raise ConfigError(f"{path}.level is required")
        level = level.upper()
        if level not in _LOG_LEVELS:
            allowed = ", ".join(sorted(_LOG_LEVELS))
            raise ConfigError(f"{path}.level must be one of: {allowed}")
        return cls(
            level=level,
            json_logs=_get_bool(data, "json_logs", False, path),
            log_file=_get_str(data, "log_file", None, path),
        )


@dataclass(frozen=True, slots=True)
class ToolsConfig:
    enabled: bool = True
    timeout_s: int = 300

    @classmethod
    def from_mapping(cls, value: Any, path: str = "tools") -> ToolsConfig:
        data = _mapping(value, path)
        _unknown(data, {"enabled", "timeout_s"}, path)
        return cls(
            enabled=_get_bool(data, "enabled", True, path),
            timeout_s=_get_int(data, "timeout_s", 300, path, minimum=1, maximum=3600),
        )


@dataclass(frozen=True, slots=True)
class PluginsConfig:
    enabled: bool = False
    allowlist: tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, value: Any, path: str = "plugins") -> PluginsConfig:
        data = _mapping(value, path)
        _unknown(data, {"enabled", "allowlist"}, path)
        return cls(
            enabled=_get_bool(data, "enabled", False, path),
            allowlist=_get_str_tuple(data, "allowlist", (), path),
        )


@dataclass(frozen=True, slots=True)
class ProviderConfig:
    enabled: bool = True
    token_env: str | None = None
    timeout_s: float = 10.0

    @classmethod
    def from_mapping(cls, value: Any, path: str) -> ProviderConfig:
        data = _mapping(value, path)
        _unknown(data, {"enabled", "token_env", "timeout_s"}, path)
        token_env = _get_str(data, "token_env", None, path)
        if token_env is not None and not _ENV_NAME_RE.match(token_env):
            raise ConfigError(f"{path}.token_env must be an upper-case environment name")
        return cls(
            enabled=_get_bool(data, "enabled", True, path),
            token_env=token_env,
            timeout_s=_get_float(data, "timeout_s", 10.0, path, minimum=0.1, maximum=300.0),
        )


@dataclass(frozen=True, slots=True)
class BrowserConfig:
    """Optional headless browser settings; disabled by default."""

    enabled: bool = False
    timeout_s: float = 8.0
    width: int = 1280
    height: int = 720

    @classmethod
    def from_mapping(cls, value: Any, path: str = "browser") -> BrowserConfig:
        data = _mapping(value, path)
        _unknown(data, {"enabled", "timeout_s", "width", "height"}, path)
        return cls(
            enabled=_get_bool(data, "enabled", False, path),
            timeout_s=_get_float(data, "timeout_s", 8.0, path, minimum=0.1, maximum=120.0),
            width=_get_int(data, "width", 1280, path, minimum=1, maximum=4096),
            height=_get_int(data, "height", 720, path, minimum=1, maximum=4096),
        )


@dataclass(frozen=True, slots=True)
class AppConfig:
    version: int = 1
    profile: str = "safe"
    offline: bool = False
    http: HttpConfig = field(default_factory=HttpConfig)
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    tools: ToolsConfig = field(default_factory=ToolsConfig)
    plugins: PluginsConfig = field(default_factory=PluginsConfig)
    browser: BrowserConfig = field(default_factory=BrowserConfig)
    providers: Mapping[str, ProviderConfig] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, value: Any, path: str = "config") -> AppConfig:
        data = _mapping(value, path)
        _unknown(
            data,
            {
                "version",
                "profile",
                "offline",
                "http",
                "rate_limit",
                "storage",
                "logging",
                "tools",
                "plugins",
                "browser",
                "providers",
            },
            path,
        )
        version = _get_int(data, "version", 1, path, minimum=1, maximum=1)
        if version != _SUPPORTED_VERSION:
            raise ConfigError(f"{path}.version {version} is not supported")

        profile = _get_str(data, "profile", "safe", path)
        if profile is None:  # pragma: no cover - default is not None
            raise ConfigError(f"{path}.profile is required")
        if not _PROFILE_RE.match(profile):
            raise ConfigError(
                f"{path}.profile must be lower-case and may contain letters, digits, '-' and '_'"
            )

        raw_providers = _mapping(data.get("providers"), f"{path}.providers")
        providers: dict[str, ProviderConfig] = {}
        for name, provider_value in raw_providers.items():
            if not _PROFILE_RE.match(name):
                raise ConfigError(f"{path}.providers has an invalid provider name: {name!r}")
            providers[name] = ProviderConfig.from_mapping(
                provider_value, f"{path}.providers.{name}"
            )

        return cls(
            version=version,
            profile=profile,
            offline=_get_bool(data, "offline", False, path),
            http=HttpConfig.from_mapping(data.get("http"), f"{path}.http"),
            rate_limit=RateLimitConfig.from_mapping(data.get("rate_limit"), f"{path}.rate_limit"),
            storage=StorageConfig.from_mapping(data.get("storage"), f"{path}.storage"),
            logging=LoggingConfig.from_mapping(data.get("logging"), f"{path}.logging"),
            tools=ToolsConfig.from_mapping(data.get("tools"), f"{path}.tools"),
            plugins=PluginsConfig.from_mapping(data.get("plugins"), f"{path}.plugins"),
            browser=BrowserConfig.from_mapping(data.get("browser"), f"{path}.browser"),
            providers=providers,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "profile": self.profile,
            "offline": self.offline,
            "http": {
                "timeout_s": self.http.timeout_s,
                "max_response_bytes": self.http.max_response_bytes,
                "max_redirects": self.http.max_redirects,
                "retries": self.http.retries,
                "backoff_base_s": self.http.backoff_base_s,
                "verify_tls": self.http.verify_tls,
                "user_agent": self.http.user_agent,
            },
            "rate_limit": {
                "global_rps": self.rate_limit.global_rps,
                "per_host_rps": self.rate_limit.per_host_rps,
                "burst": self.rate_limit.burst,
                "max_concurrency": self.rate_limit.max_concurrency,
            },
            "storage": {
                "data_dir": self.storage.data_dir,
                "db_name": self.storage.db_name,
                "retention_days": self.storage.retention_days,
            },
            "logging": {
                "level": self.logging.level,
                "json_logs": self.logging.json_logs,
                "log_file": self.logging.log_file,
            },
            "tools": {
                "enabled": self.tools.enabled,
                "timeout_s": self.tools.timeout_s,
            },
            "plugins": {
                "enabled": self.plugins.enabled,
                "allowlist": list(self.plugins.allowlist),
            },
            "browser": {
                "enabled": self.browser.enabled,
                "timeout_s": self.browser.timeout_s,
                "width": self.browser.width,
                "height": self.browser.height,
            },
            "providers": {
                name: {
                    "enabled": provider.enabled,
                    "token_env": provider.token_env,
                    "timeout_s": provider.timeout_s,
                }
                for name, provider in self.providers.items()
            },
        }
