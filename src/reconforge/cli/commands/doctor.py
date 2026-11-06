"""``reconforge doctor`` - environment, configuration, and dependency checks."""

from __future__ import annotations

import asyncio
import importlib.metadata
import platform
import shutil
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
from reconforge.net.dns import DnsAddressResolver

CheckStatus = Literal["ok", "info", "warn", "fail"]

_OPTIONAL_TOOLS = (
    "subfinder",
    "amass",
    "httpx",
    "nmap",
    "naabu",
    "ffuf",
    "nuclei",
)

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
class DoctorCheck:
    name: str
    status: CheckStatus
    detail: str


async def _probe_network() -> str:
    resolver = DnsAddressResolver(timeout_s=3.0)
    addresses = await resolver.resolve("example.com")
    shown = ", ".join(str(address) for address in addresses[:2])
    return f"resolved example.com to {shown}"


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
        found = [tool for tool in _OPTIONAL_TOOLS if shutil.which(tool)]
        missing = [tool for tool in _OPTIONAL_TOOLS if tool not in found]
        status: CheckStatus = "ok" if not missing else "info"
        detail = f"{len(found)}/{len(_OPTIONAL_TOOLS)} optional tools found"
        if missing:
            detail += f"; missing: {', '.join(missing)}"
        checks.append(DoctorCheck("external tools", status, detail))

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
        print_json(
            {
                "ok": not failed,
                "checks": [
                    {
                        "name": check.name,
                        "status": check.status,
                        "detail": check.detail,
                    }
                    for check in checks
                ],
            }
        )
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
    return not failed


def register(app: typer.Typer) -> None:
    @app.command("doctor")
    def doctor_command(
        ctx: typer.Context,
        network: bool = typer.Option(
            False, "--network", help="Run an external DNS reachability probe."
        ),
        tools: bool = typer.Option(
            True, "--tools/--no-tools", help="Detect optional external tools."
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


__all__ = ["DoctorCheck", "run_checks"]
