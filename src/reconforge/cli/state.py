"""Shared CLI state, lazy configuration loading, and workspace helpers."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import typer

from reconforge.config.loader import (
    LoadedConfig,
    load_config,
    read_workspace_config,
    workspace_config_file,
)
from reconforge.core.errors import ConfigError, WorkspaceNotFound
from reconforge.core.workspaces import WorkspaceService, read_current_slug, validate_slug
from reconforge.log import configure_logging
from reconforge.storage import AuditLog, Storage


@dataclass
class CliOptions:
    """Global options captured before a subcommand runs."""

    config_path: Path | None = None
    json_output: bool = False
    verbose: bool = False
    debug: bool = False
    offline: bool = False
    workspace: str | None = None
    _loaded: LoadedConfig | None = field(default=None, repr=False)
    _workspace_slug: str | None = field(default=None, repr=False)

    def load(self) -> LoadedConfig:
        """Load configuration once per invocation, including workspace settings."""

        if self._loaded is not None:
            return self._loaded

        overrides = {"offline": True} if self.offline else None
        base = load_config(self.config_path, cli_overrides=overrides)
        loaded = base

        slug = self.workspace or read_current_slug(base.paths.state_dir)
        if slug is not None:
            slug = validate_slug(slug)
            path = workspace_config_file(base.paths, slug)
            if path.exists():
                workspace_data = read_workspace_config(path)
                if workspace_data:
                    merged = load_config(
                        self.config_path,
                        cli_overrides=overrides,
                        workspace_config=workspace_data,
                    )
                    # A workspace file must not relocate the database that stores
                    # the workspace index itself.
                    if (
                        merged.paths.data_dir != base.paths.data_dir
                        or merged.paths.db_path != base.paths.db_path
                    ):
                        raise ConfigError(
                            "workspace config must not change storage paths",
                            detail="move storage settings to the user config instead",
                        )
                    loaded = merged
            elif self.workspace is not None:
                raise WorkspaceNotFound(
                    f"workspace not found: {slug}",
                    detail="create it with 'reconforge workspace create'",
                )
            self._workspace_slug = slug

        log_file = loaded.config.logging.log_file
        configure_logging(
            loaded.config.logging.level,
            verbose=self.verbose,
            debug=self.debug,
            json_logs=loaded.config.logging.json_logs,
            log_file=Path(log_file).expanduser() if log_file else None,
        )
        self._loaded = loaded
        return loaded

    @property
    def workspace_slug(self) -> str | None:
        """The workspace selected by ``--workspace`` or the current pointer."""

        if self._loaded is None:
            self.load()
        return self._workspace_slug


def options_from(ctx: typer.Context) -> CliOptions:
    if not isinstance(ctx.obj, CliOptions):
        raise RuntimeError("CLI state was not initialised")
    return ctx.obj


@contextmanager
def workspace_service(options: CliOptions) -> Iterator[WorkspaceService]:
    """Open the workspace service and close its database afterwards."""

    loaded = options.load()
    loaded.paths.ensure_directories()
    storage = Storage.open(
        loaded.paths.db_path,
        audit_log=AuditLog(loaded.paths.state_dir / "audit.jsonl"),
    )
    try:
        yield WorkspaceService(storage, loaded.paths)
    finally:
        storage.close()


def run_async[T](awaitable: Coroutine[Any, Any, T]) -> T:
    """Run one coroutine from a synchronous Typer command."""

    return asyncio.run(awaitable)


__all__ = [
    "CliOptions",
    "options_from",
    "run_async",
    "workspace_service",
]
