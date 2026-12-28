"""ReconForge command-line entry point."""

from __future__ import annotations

from pathlib import Path

import typer

from reconforge.cli.commands import config as config_commands
from reconforge.cli.commands import doctor as doctor_commands
from reconforge.cli.commands import report as report_commands
from reconforge.cli.commands import scan as scan_commands
from reconforge.cli.commands import version as version_commands
from reconforge.cli.commands import workspace as workspace_commands
from reconforge.cli.state import CliOptions

app = typer.Typer(
    name="reconforge",
    help=(
        "ReconForge - modular reconnaissance for authorized security testing.\n\n"
        "Includes environment and configuration checks, workspaces, storage, the "
        "resumable scan engine, passive and active modules, OSINT and "
        "vulnerability intelligence, versioned reports, scan comparison, and "
        "retention cleanup."
    ),
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)


@app.callback()
def root(
    ctx: typer.Context,
    config_path: Path | None = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to a YAML configuration file.",
        envvar="RECONFORGE_CONFIG",
    ),
    workspace: str | None = typer.Option(
        None,
        "--workspace",
        "-w",
        help="Workspace slug to use for this invocation.",
    ),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON on stdout."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
    debug: bool = typer.Option(False, "--debug", help="Enable verbose tracebacks."),
    offline: bool = typer.Option(
        False, "--offline", help="Disable network operations for this invocation."
    ),
) -> None:
    """Global options must appear before the subcommand."""

    ctx.obj = CliOptions(
        config_path=config_path,
        json_output=json_output,
        verbose=verbose,
        debug=debug,
        offline=offline,
        workspace=workspace,
    )


version_commands.register(app)
doctor_commands.register(app)
config_commands.register(app)
workspace_commands.register(app)
scan_commands.register(app)
report_commands.register(app)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
