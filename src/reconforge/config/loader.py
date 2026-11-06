"""Configuration loading with an explicit precedence chain.

Order (highest wins): CLI overrides > ``RECONFORGE_*`` environment variables >
workspace config > user YAML > built-in defaults. The workspace layer is read
from the ``config`` block of ``<data>/workspaces/<slug>/workspace.yml``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from reconforge.config.defaults import env_overrides
from reconforge.config.schema import AppConfig
from reconforge.config.secrets import SecretStore
from reconforge.core.errors import ConfigError

_MAX_CONFIG_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class AppPaths:
    """Resolved XDG-style locations used by the application."""

    config_dir: Path
    config_file: Path
    data_dir: Path
    db_path: Path
    cache_dir: Path
    state_dir: Path
    log_dir: Path

    def ensure_directories(self) -> None:
        """Create runtime directories with owner-only permissions."""

        for directory in (
            self.config_dir,
            self.data_dir,
            self.cache_dir,
            self.state_dir,
            self.log_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            if os.name == "posix":
                directory.chmod(0o700)


@dataclass(frozen=True, slots=True)
class LoadedConfig:
    config: AppConfig
    paths: AppPaths
    sources: tuple[str, ...]

    def secret_store(self, env: Mapping[str, str] | None = None) -> SecretStore:
        return SecretStore(self.config, env)


def _base_dir(env: Mapping[str, str], variable: str, fallback: Path) -> Path:
    raw = env.get(variable)
    if raw:
        candidate = Path(raw).expanduser()
        if candidate.is_absolute():
            return candidate
    return fallback


def _absolute(path: Path) -> Path:
    expanded = path.expanduser()
    return expanded if expanded.is_absolute() else (Path.cwd() / expanded).resolve()


def build_paths(config: AppConfig, env: Mapping[str, str] | None = None) -> AppPaths:
    """Resolve config, data, cache, and state locations for ``config``."""

    environment = os.environ if env is None else env
    home = Path.home()

    config_base = _base_dir(environment, "XDG_CONFIG_HOME", home / ".config")
    config_dir = config_base / "reconforge"

    raw_config_file = environment.get("RECONFORGE_CONFIG")
    config_file = _absolute(Path(raw_config_file)) if raw_config_file else config_dir / "config.yml"

    raw_data_dir = environment.get("RECONFORGE_DATA_DIR") or config.storage.data_dir
    if raw_data_dir:
        data_dir = _absolute(Path(raw_data_dir))
    else:
        data_base = _base_dir(environment, "XDG_DATA_HOME", home / ".local" / "share")
        data_dir = data_base / "reconforge"

    cache_base = _base_dir(environment, "XDG_CACHE_HOME", home / ".cache")
    state_base = _base_dir(environment, "XDG_STATE_HOME", home / ".local" / "state")

    return AppPaths(
        config_dir=config_dir,
        config_file=config_file,
        data_dir=data_dir,
        db_path=data_dir / config.storage.db_name,
        cache_dir=cache_base / "reconforge",
        state_dir=state_base / "reconforge",
        log_dir=state_base / "reconforge" / "logs",
    )


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file: {path}", detail=str(exc)) from exc
    if size > _MAX_CONFIG_BYTES:
        raise ConfigError(f"configuration file is too large: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"cannot read configuration file: {path}", detail=str(exc)) from exc
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in configuration file: {path}", detail=str(exc)) from exc
    if loaded is None:
        return {}
    if not isinstance(loaded, Mapping):
        raise ConfigError(f"configuration file must contain a mapping: {path}")
    return {str(key): value for key, value in loaded.items()}


def deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively merge ``override`` into ``base`` without mutating either."""

    merged: dict[str, Any] = dict(base)
    for key, value in override.items():
        existing = merged.get(key)
        if isinstance(value, Mapping) and isinstance(existing, Mapping):
            merged[key] = deep_merge(existing, value)
        else:
            merged[key] = value
    return merged


def read_workspace_config(path: Path) -> dict[str, Any]:
    """Return the ``config`` block of a workspace document.

    The block is merged below environment variables and CLI flags. Workspace
    files are user-editable, so the shape is validated here rather than being
    trusted by the merge.
    """

    document = _read_yaml(path)
    version = document.get("version", 1)
    if version != 1:
        raise ConfigError(
            f"unsupported workspace document version in {path}: {version!r}",
            detail="this build understands version 1",
        )
    config = document.get("config")
    if config is None:
        return {}
    if not isinstance(config, Mapping):
        raise ConfigError(f"workspace config must be a mapping: {path}")
    return {str(key): value for key, value in config.items()}


def workspace_config_file(paths: AppPaths, slug: str) -> Path:
    """Return the workspace document path for ``slug`` under ``paths``."""

    return paths.data_dir / "workspaces" / slug / "workspace.yml"


def _prune_none(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _prune_none(item) for key, item in value.items() if item is not None}
    return value


def load_config(
    config_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    cli_overrides: Mapping[str, Any] | None = None,
    workspace_config: Mapping[str, Any] | None = None,
) -> LoadedConfig:
    """Load and validate configuration, returning resolved paths."""

    environment = dict(os.environ if env is None else env)
    provisional = build_paths(AppConfig(), environment)

    explicit = config_path
    if explicit is None and environment.get("RECONFORGE_CONFIG"):
        explicit = Path(environment["RECONFORGE_CONFIG"])
    if explicit is not None:
        explicit = _absolute(explicit)
        if not explicit.exists():
            raise ConfigError(f"configuration file does not exist: {explicit}")
        selected = explicit
    else:
        selected = provisional.config_file

    sources: list[str] = ["defaults"]
    file_data: dict[str, Any] = {}
    if selected.exists():
        file_data = _read_yaml(selected)
        sources.append(str(selected))

    workspace_data = _prune_none(dict(workspace_config or {}))
    if workspace_data:
        sources.append("workspace")

    env_data = env_overrides(environment)
    if env_data:
        sources.append("environment")

    cli_data = _prune_none(dict(cli_overrides or {}))
    if cli_data:
        sources.append("cli")

    merged = deep_merge(file_data, workspace_data)
    merged = deep_merge(merged, env_data)
    merged = deep_merge(merged, cli_data)
    config = AppConfig.from_mapping(merged)
    paths = build_paths(config, environment)
    return LoadedConfig(config=config, paths=paths, sources=tuple(sources))
