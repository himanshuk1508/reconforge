"""``reconforge version``."""

from __future__ import annotations

import platform
import sys

import typer
from rich.console import Console

from reconforge import __version__
from reconforge.cli.render import print_json
from reconforge.cli.state import options_from


def register(app: typer.Typer) -> None:
    @app.command("version")
    def version_command(ctx: typer.Context) -> None:
        """Print version and runtime information."""

        options = options_from(ctx)
        info = {
            "name": "reconforge",
            "version": __version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "executable": sys.executable,
        }
        if options.json_output:
            print_json(info)
            return

        console = Console()
        console.print(f"[bold]ReconForge[/bold] {__version__}")
        console.print(f"Python {info['python']} on {info['platform']}")
