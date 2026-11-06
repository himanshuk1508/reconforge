"""Rich rendering and machine-readable output helpers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from reconforge.core.errors import ReconForgeError
from reconforge.core.text import strip_control

console = Console()
error_console = Console(stderr=True)


def print_json(data: Any) -> None:
    """Write pretty JSON to stdout, keeping it free of Rich decorations."""

    typer.echo(json.dumps(data, indent=2, default=str, ensure_ascii=False))


def print_error(error: ReconForgeError, *, json_output: bool) -> None:
    """Render an expected error to stderr with an appropriate exit code."""

    message = strip_control(error.message)
    detail = strip_control(error.detail) if error.detail else None
    if json_output:
        payload = {
            "ok": False,
            "error": {"code": error.code, "message": message, "detail": detail},
        }
        typer.echo(json.dumps(payload, indent=2, ensure_ascii=False), err=True)
        return
    rendered = escape(message)
    if detail:
        rendered = f"{rendered} ({escape(detail)})"
    error_console.print(f"[bold red]error:[/bold red] {rendered}")


def print_table(title: str, columns: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
    table = Table(title=title, header_style="bold", show_lines=False)
    for column in columns:
        table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*(strip_control(cell) for cell in row))
    console.print(table)
