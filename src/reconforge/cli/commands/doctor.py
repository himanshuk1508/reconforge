"""``reconforge doctor`` - environment, configuration, and dependency checks."""

from __future__ import annotations

import asyncio
import importlib.metadata
import platform
import sqlite3
import sys
from dataclasses import dataclass
from typing import Literal

import typer
from rich.console import Console
from rich.table import Table

from reconforge.cli.render import print_json
from reconforge.cli.state import options_from
from reconforge.config.loader import LoadedConfig
from reconforge.core.errors import EXIT_ERROR, ReconForgeError
from reconforge.core.text import strip_control
from reconforge.integrations.adapters import ADAPTERS, ToolAdapter, tool_specs
from reconforge.integrations.tools import (
    ToolAvailability,
    ToolAvailabilityStatus,
    ToolRunner,
    format_version,
)
from reconforge.net.dns import DnsAddressResolver

CheckStatus = Literal["ok", "info", "warn", "fail"]

_DEPENDENCIES = (
    "typer",
    "rich",
    "httpx",
    "dnspython",
    "beautifulsoup4",
    "PyYAML",
    "jinja2",
    "tldextract",
)


@dataclass(frozen=True, slots=True)
class DoctorTool:
    """One row of the optional-tool capability matrix."""

    name: str
    title: str
    binary: str
    status: str
    path: str | None
    version: str | None
    min_version: str
    capabilities: tuple[str, ...]
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "title": self.title,
            "binary": self.binary,
            "status": self.status,
            "path": self.path,
            "version": self.version,
            "min_version": self.min_version,
            "capabilities": list(self.capabilities),
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    name: str
    status: CheckStatus
    detail: str
    tools: tuple[DoctorTool, ...] = ()


async def _probe_network() -> str:
    resolver = DnsAddressResolver(timeout_s=3.0)
    addresses = await resolver.resolve("example.com")
    shown = ", ".join(str(address) for address in addresses[:2])
    return f"resolved example.com to {shown}"


async def _probe_tools(adapters: tuple[ToolAdapter, ...]) -> tuple[ToolAvailability, ...]:
    runner = ToolRunner(tool_specs())
    return tuple(await asyncio.gather(*(runner.detect(adapter.spec) for adapter in adapters)))


def _tool_rows(
    adapters: tuple[ToolAdapter, ...],
    availabilities: tuple[ToolAvailability, ...],
) -> tuple[DoctorTool, ...]:
    rows: list[DoctorTool] = []
    for adapter, availability in zip(adapters, availabilities, strict=True):
        spec = availability.spec
        rows.append(
            DoctorTool(
                name=adapter.name,
                title=adapter.title,
                binary=spec.binary,
                status=availability.status.value,
                path=availability.path,
                version=availability.version_text,
                min_version=format_version(spec.min_version) or "0",
                capabilities=tuple(sorted(spec.capabilities)),
                detail=availability.detail,
            )
        )
    return tuple(rows)


def run_checks(
    loaded: LoadedConfig | None,
    config_error: str | None,
    *,
    include_tools: bool = True,
    check_network: bool = False,
) -> list[DoctorCheck]:
    """Run deterministic checks; network access is opt-in."""

    checks: list[DoctorCheck] = []

    python_version = platform.python_version()
    checks.append(
        DoctorCheck(
            "python",
            "ok" if sys.version_info >= (3, 12) else "fail",
            f"{python_version} (requires 3.12+)",
        )
    )

    checks.append(
        DoctorCheck(
            "platform",
            "ok" if sys.platform.startswith("linux") else "warn",
            platform.platform()
            + ("" if sys.platform.startswith("linux") else " (target platform is Linux)"),
        )
    )

    checks.append(DoctorCheck("sqlite", "ok", f"SQLite {sqlite3.sqlite_version}"))

    missing_dependencies: list[str] = []
    versions: list[str] = []
    for package in _DEPENDENCIES:
        try:
            versions.append(f"{package}={importlib.metadata.version(package)}")
        except importlib.metadata.PackageNotFoundError:
            missing_dependencies.append(package)
    checks.append(
        DoctorCheck(
            "dependencies",
            "fail" if missing_dependencies else "ok",
            (
                f"missing: {', '.join(missing_dependencies)}"
                if missing_dependencies
                else f"{len(_DEPENDENCIES)} packages available"
            ),
        )
    )

    if config_error is not None:
        checks.append(DoctorCheck("configuration", "fail", config_error))
    elif loaded is not None:
        checks.append(
            DoctorCheck(
                "configuration",
                "ok",
                f"valid ({', '.join(loaded.sources)})",
            )
        )
    else:
        checks.append(DoctorCheck("configuration", "warn", "not loaded"))

    if loaded is None:
        checks.append(
            DoctorCheck("directories", "warn", "skipped because configuration is invalid")
        )
    else:
        try:
            loaded.paths.ensure_directories()
            probe = loaded.paths.data_dir / ".doctor-probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            checks.append(DoctorCheck("directories", "ok", f"{loaded.paths.data_dir} is writable"))
        except OSError as exc:
            checks.append(DoctorCheck("directories", "fail", str(exc)))

    if include_tools:
        adapters = tuple(ADAPTERS)
        availabilities = asyncio.run(_probe_tools(adapters))
        rows = _tool_rows(adapters, availabilities)
        found = [row for row in rows if row.path is not None]
        missing = [row.name for row in rows if row.path is None]
        degraded = [
            row.name
            for row in rows
            if row.path is not None and row.status != ToolAvailabilityStatus.AVAILABLE.value
        ]
        if missing:
            status: CheckStatus = "info"
        elif degraded:
            status = "warn"
        else:
            status = "ok"
        detail = f"{len(found)}/{len(rows)} optional tools found"
        if missing:
            detail += f"; missing: {', '.join(missing)}"
        if degraded:
            detail += f"; {len(degraded)} version probe issue(s)"
        checks.append(DoctorCheck("external tools", status, detail, tools=rows))

    if check_network:
        try:
            detail = asyncio.run(_probe_network())
            checks.append(DoctorCheck("network", "ok", detail))
        except Exception as exc:  # network diagnostics must not crash doctor
            checks.append(DoctorCheck("network", "warn", f"probe failed: {exc}"))

    return checks


def _render(checks: list[DoctorCheck], *, json_output: bool) -> bool:
    failed = any(check.status == "fail" for check in checks)
    if json_output:
        payload_checks: list[dict[str, object]] = []
        for check in checks:
            item: dict[str, object] = {
                "name": check.name,
                "status": check.status,
                "detail": check.detail,
            }
            if check.tools:
                item["tools"] = [tool.to_dict() for tool in check.tools]
            payload_checks.append(item)
        print_json({"ok": not failed, "checks": payload_checks})
        return not failed

    table = Table(title="ReconForge doctor", header_style="bold")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Detail", overflow="fold")
    colors = {"ok": "green", "info": "blue", "warn": "yellow", "fail": "red"}
    for check in checks:
        color = colors[check.status]
        table.add_row(
            strip_control(check.name),
            f"[{color}]{check.status}[/{color}]",
            strip_control(check.detail),
        )
    Console().print(table)

    tool_rows = [tool for check in checks for tool in check.tools]
    if tool_rows:
        tool_table = Table(title="External tool capabilities", header_style="bold")
        tool_table.add_column("Tool")
        tool_table.add_column("Status")
        tool_table.add_column("Version")
        tool_table.add_column("Required")
        tool_table.add_column("Path", overflow="fold")
        tool_table.add_column("Capabilities", overflow="fold")
        tool_colors = {
            "available": "green",
            "missing": "dim",
            "unsupported": "yellow",
            "error": "yellow",
        }
        for tool in tool_rows:
            color = tool_colors.get(tool.status, "dim")
            tool_table.add_row(
                strip_control(f"{tool.title} ({tool.name})"),
                f"[{color}]{strip_control(tool.status)}[/{color}]",
                strip_control(tool.version or "-"),
                strip_control(tool.min_version),
                strip_control(tool.path or "-"),
                strip_control(", ".join(tool.capabilities)),
            )
        Console().print(tool_table)
    return not failed


def register(app: typer.Typer) -> None:
    @app.command("doctor")
    def doctor_command(
        ctx: typer.Context,
        network: bool = typer.Option(
            False, "--network", help="Run an external DNS reachability probe."
        ),
        tools: bool = typer.Option(
            True, "--tools/--no-tools", help="Detect optional external tools and versions."
        ),
    ) -> None:
        """Check Python, dependencies, configuration, paths, and tools."""

        options = options_from(ctx)
        loaded: LoadedConfig | None
        config_error: str | None = None
        try:
            loaded = options.load()
        except ReconForgeError as exc:
            loaded = None
            config_error = str(exc)

        checks = run_checks(
            loaded,
            config_error,
            include_tools=tools,
            check_network=network,
        )
        healthy = _render(checks, json_output=options.json_output)
        if not healthy:
            raise typer.Exit(EXIT_ERROR)


__all__ = ["DoctorCheck", "DoctorTool", "run_checks"]
