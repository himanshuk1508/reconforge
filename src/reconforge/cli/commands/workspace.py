"""``reconforge workspace`` - create, inspect, and select workspaces."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.markup import escape

from reconforge.cli.render import console, print_error, print_json, print_table
from reconforge.cli.state import options_from, run_async, workspace_service
from reconforge.core.errors import ReconForgeError, ValidationError, WorkspaceNotFound
from reconforge.core.workspaces import CleanupOutcome, Workspace
from reconforge.scope.models import load_scope_file

workspace_app = typer.Typer(
    help="Create and manage workspaces.",
    no_args_is_help=True,
)

_SCOPE_HELP = "YAML scope file that defines what this workspace may touch."


def _fail(exc: ReconForgeError, *, json_output: bool) -> typer.Exit:
    print_error(exc, json_output=json_output)
    return typer.Exit(exc.exit_code)


def _print_workspace(workspace: Workspace) -> None:
    console.print(f"[bold]{escape(workspace.name)}[/bold] ({escape(workspace.slug)})")
    rows = [
        ("id", workspace.id),
        ("path", str(workspace.path)),
        ("created", workspace.record.created_at.isoformat(timespec="seconds")),
        ("updated", workspace.record.updated_at.isoformat(timespec="seconds")),
        ("authorization", workspace.record.authorization_ref or "-"),
        ("scope digest", workspace.record.scope_digest),
    ]
    for label, value in rows:
        console.print(f"  {label}: {escape(str(value))}")


@workspace_app.command("create")
def create(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Human-readable workspace name."),
    scope: Path = typer.Option(..., "--scope", "-s", help=_SCOPE_HELP),
    slug: str | None = typer.Option(
        None,
        "--slug",
        help="Explicit slug; defaults to one derived from the name.",
    ),
    authorization_ref: str | None = typer.Option(
        None,
        "--authorization-ref",
        help="Ticket or contract reference recorded in the audit trail.",
    ),
    use: bool = typer.Option(
        True,
        "--use/--no-use",
        help="Select the new workspace as the current one.",
    ),
) -> None:
    """Create a workspace from a scope file."""

    options = options_from(ctx)
    try:
        spec = load_scope_file(scope)
        with workspace_service(options) as service:
            workspace = run_async(
                service.create(
                    name,
                    spec,
                    slug=slug,
                    authorization_ref=authorization_ref,
                    use=use,
                )
            )
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json({"ok": True, "workspace": workspace.to_dict()})
        return
    console.print(f"[green]created workspace[/green] {escape(workspace.slug)}")
    if use:
        console.print(f"selected workspace: {escape(workspace.slug)}")


@workspace_app.command("list")
def list_workspaces(ctx: typer.Context) -> None:
    """List workspaces known to the local database."""

    options = options_from(ctx)
    try:
        with workspace_service(options) as service:
            records = run_async(service.list())
            current = service.current_slug()
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json(
            {
                "ok": True,
                "current": current,
                "workspaces": [record.to_dict() for record in records],
            }
        )
        return
    if not records:
        console.print("no workspaces yet")
        return
    print_table(
        "Workspaces",
        ("", "Slug", "Name", "Created", "Authorization"),
        [
            (
                "*" if record.slug == current else "",
                escape(record.slug),
                escape(record.name),
                record.created_at.date().isoformat(),
                escape(record.authorization_ref or "-"),
            )
            for record in records
        ],
    )


@workspace_app.command("show")
def show(
    ctx: typer.Context,
    slug: str | None = typer.Argument(None, help="Workspace slug; defaults to the current one."),
) -> None:
    """Show a workspace and its scope."""

    options = options_from(ctx)
    try:
        with workspace_service(options) as service:
            workspace = run_async(service.open(slug))
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json({"ok": True, "workspace": workspace.to_dict()})
        return
    _print_workspace(workspace)


@workspace_app.command("current")
def current(ctx: typer.Context) -> None:
    """Print the selected workspace."""

    options = options_from(ctx)
    try:
        with workspace_service(options) as service:
            workspace = run_async(service.current())
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if workspace is None:
        error = WorkspaceNotFound(
            "no workspace selected",
            detail="run 'reconforge workspace use <slug>' or 'reconforge workspace create'",
        )
        raise _fail(error, json_output=options.json_output)

    if options.json_output:
        print_json({"ok": True, "workspace": workspace.record.to_dict()})
        return
    console.print(f"current workspace: {escape(workspace.slug)}")


@workspace_app.command("use")
def use(
    ctx: typer.Context,
    slug: str = typer.Argument(..., help="Workspace slug to select."),
) -> None:
    """Select the workspace used when no ``--workspace`` is given."""

    options = options_from(ctx)
    try:
        with workspace_service(options) as service:
            run_async(service.set_current(slug))
            workspace = run_async(service.open(slug))
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json({"ok": True, "workspace": workspace.record.to_dict()})
        return
    console.print(f"selected workspace: {escape(workspace.slug)}")


@workspace_app.command("update")
def update(
    ctx: typer.Context,
    slug: str = typer.Argument(..., help="Workspace slug to update."),
    scope: Path = typer.Option(..., "--scope", "-s", help=_SCOPE_HELP),
    authorization_ref: str | None = typer.Option(
        None,
        "--authorization-ref",
        help="Replacement ticket or contract reference.",
    ),
) -> None:
    """Replace a workspace's scope after an explicit, audited review."""

    options = options_from(ctx)
    try:
        spec = load_scope_file(scope)
        with workspace_service(options) as service:
            workspace = run_async(
                service.update_scope(slug, spec, authorization_ref=authorization_ref)
            )
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json({"ok": True, "workspace": workspace.to_dict()})
        return
    console.print(f"[green]updated scope for[/green] {escape(workspace.slug)}")
    console.print(f"scope digest: {workspace.record.scope_digest}")


@workspace_app.command("remove")
def remove(
    ctx: typer.Context,
    slug: str = typer.Argument(..., help="Workspace slug to remove."),
    keep_files: bool = typer.Option(
        False,
        "--keep-files",
        help="Delete the database record but leave workspace files on disk.",
    ),
) -> None:
    """Remove a workspace and, by default, its files."""

    options = options_from(ctx)
    try:
        with workspace_service(options) as service:
            run_async(service.delete(slug, purge=not keep_files))
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json({"ok": True, "slug": slug, "purged": not keep_files})
        return
    console.print(f"[green]removed workspace[/green] {escape(slug)}")
    if not keep_files:
        console.print("workspace files were deleted")


def _print_cleanup(outcome: CleanupOutcome) -> None:
    plan = outcome.plan
    mode = "preview" if plan.dry_run else "deleted"
    console.print(
        f"[bold]cleanup {mode}[/bold] for workspace {escape(plan.workspace_id)} "
        f"(older than {plan.older_than_days} days)"
    )
    rows = [
        ("cutoff", plan.cutoff.isoformat(timespec="seconds")),
        ("scans", str(plan.scans)),
        ("assets", str(plan.assets)),
        ("findings", str(plan.findings)),
        ("reports", str(plan.reports)),
        ("cache entries", str(plan.cache_entries)),
    ]
    for label, value in rows:
        console.print(f"  {label}: {escape(value)}")
    if plan.dry_run:
        console.print("preview only; re-run with --confirm to delete")
    else:
        console.print(f"removed report files: {len(outcome.removed_files)}")
        if outcome.skipped_files:
            console.print(f"skipped report files: {len(outcome.skipped_files)}")
        console.print(f"vacuumed: {'yes' if outcome.vacuumed else 'no'}")


@workspace_app.command("cleanup")
def cleanup(
    ctx: typer.Context,
    slug: str | None = typer.Argument(None, help="Workspace slug; defaults to the current one."),
    older_than_days: int | None = typer.Option(
        None,
        "--older-than-days",
        help="Delete terminal scans, assets, findings, and reports older than this many days.",
    ),
    confirm: bool = typer.Option(
        False,
        "--confirm",
        help="Apply the cleanup; without this flag only a preview is shown.",
    ),
    vacuum: bool = typer.Option(
        False,
        "--vacuum",
        help="Run SQLite VACUUM after a confirmed cleanup.",
    ),
) -> None:
    """Preview or apply retention cleanup for a workspace."""

    options = options_from(ctx)
    try:
        loaded = options.load()
        days = older_than_days
        if days is None:
            days = loaded.config.storage.retention_days
        if days is None:
            raise ValidationError(
                "cleanup requires --older-than-days",
                detail="or configure storage.retention_days",
            )
        with workspace_service(options) as service:
            workspace = run_async(service.open(slug))
            outcome = run_async(
                service.cleanup(
                    workspace.slug,
                    older_than_days=days,
                    confirm=confirm,
                    vacuum=vacuum,
                )
            )
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json({"ok": True, "cleanup": outcome.to_dict()})
        return
    _print_cleanup(outcome)


def register(app: typer.Typer) -> None:
    app.add_typer(workspace_app, name="workspace", help="Create and manage workspaces.")


__all__ = ["register", "workspace_app"]
