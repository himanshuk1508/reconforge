"""``reconforge config`` - inspect and validate configuration."""

from __future__ import annotations

import typer
import yaml
from rich.console import Console

from reconforge.cli.render import print_error, print_json, print_table
from reconforge.cli.state import options_from
from reconforge.config.secrets import redact_mapping
from reconforge.core.errors import EXIT_USAGE, ReconForgeError

config_app = typer.Typer(
    help="Inspect and validate configuration.",
    no_args_is_help=True,
)


@config_app.command("show")
def show(
    ctx: typer.Context,
    output_format: str | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Output format: yaml or json. Defaults to json when --json is set.",
    ),
) -> None:
    """Print the merged configuration with sensitive values redacted."""

    options = options_from(ctx)
    try:
        loaded = options.load()
    except ReconForgeError as exc:
        print_error(exc, json_output=options.json_output)
        raise typer.Exit(exc.exit_code) from exc

    selected = (output_format or ("json" if options.json_output else "yaml")).strip().casefold()
    data = redact_mapping(loaded.config.to_dict())
    if selected == "json":
        print_json(data)
        return
    if selected != "yaml":
        message = "format must be 'yaml' or 'json'"
        typer.echo(f"error: {message}", err=True)
        raise typer.Exit(EXIT_USAGE)
    typer.echo(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), nl=False)


@config_app.command("validate")
def validate(ctx: typer.Context) -> None:
    """Validate the merged configuration and report its sources."""

    options = options_from(ctx)
    try:
        loaded = options.load()
    except ReconForgeError as exc:
        print_error(exc, json_output=options.json_output)
        raise typer.Exit(exc.exit_code) from exc

    if options.json_output:
        print_json(
            {
                "ok": True,
                "sources": list(loaded.sources),
                "profile": loaded.config.profile,
                "offline": loaded.config.offline,
            }
        )
        return
    console = Console()
    console.print("[green]configuration valid[/green]")
    console.print(f"profile: {loaded.config.profile}")
    console.print(f"sources: {', '.join(loaded.sources)}")


@config_app.command("paths")
def paths(ctx: typer.Context) -> None:
    """Show resolved configuration, data, cache, and state paths."""

    options = options_from(ctx)
    try:
        loaded = options.load()
    except ReconForgeError as exc:
        print_error(exc, json_output=options.json_output)
        raise typer.Exit(exc.exit_code) from exc

    resolved = loaded.paths
    data = {
        "config_dir": str(resolved.config_dir),
        "config_file": str(resolved.config_file),
        "data_dir": str(resolved.data_dir),
        "database": str(resolved.db_path),
        "cache_dir": str(resolved.cache_dir),
        "state_dir": str(resolved.state_dir),
        "log_dir": str(resolved.log_dir),
    }
    if options.json_output:
        print_json(data)
        return
    print_table(
        "Paths",
        ("Name", "Path"),
        [(key.replace("_", " "), value) for key, value in data.items()],
    )


def register(app: typer.Typer) -> None:
    app.add_typer(config_app, name="config", help="Inspect and validate configuration.")


__all__ = ["config_app", "register"]
