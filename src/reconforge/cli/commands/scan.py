"""``reconforge scan`` - run a reconnaissance profile inside a workspace."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import typer
from rich.markup import escape

from reconforge.cli.render import console, print_error, print_json, print_table
from reconforge.cli.state import CliOptions, options_from, run_async, workspace_service
from reconforge.config.loader import LoadedConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.engine import ScanEngine, ScanRequest, ScanSummary
from reconforge.core.errors import (
    EXIT_INTERRUPTED,
    EXIT_PARTIAL,
    ReconForgeError,
    ScanStateError,
    ValidationError,
)
from reconforge.core.profiles import Profile, resolve_profile
from reconforge.core.registry import ModuleRegistry, default_registry
from reconforge.core.workspaces import Workspace, WorkspaceService
from reconforge.integrations.adapters import default_tool_runner
from reconforge.models.assets import normalize_host
from reconforge.models.enums import ScanStatus
from reconforge.net.browser_impl import build_browser
from reconforge.net.client import build_scoped_client
from reconforge.net.dns import DnsAddressResolver, DnsRecordClient
from reconforge.net.ports import TcpConnector
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.net.tls import TlsInspector
from reconforge.plugins.loader import PluginLoadResult, load_plugins
from reconforge.providers.cache import StorageProviderCache
from reconforge.providers.http import build_provider_client
from reconforge.providers.runtime import ProviderRuntime
from reconforge.scope.guard import ScopeGuard
from reconforge.storage.storage import Storage

_logger = logging.getLogger("reconforge.scan")

_STATUS_EXIT = {
    ScanStatus.COMPLETED: 0,
    ScanStatus.PARTIAL: EXIT_PARTIAL,
    ScanStatus.FAILED: 1,
    ScanStatus.CANCELLED: EXIT_INTERRUPTED,
}


def _fail(exc: ReconForgeError, *, json_output: bool) -> typer.Exit:
    print_error(exc, json_output=json_output)
    return typer.Exit(exc.exit_code)


def _selected_profile(
    name: str,
    *,
    base_dir: Path,
    modules: list[str],
    registry: ModuleRegistry,
) -> Profile:
    """Resolve a built-in/YAML profile and optionally narrow it to modules."""

    resolved = resolve_profile(name, base_dir=base_dir)
    if not modules:
        return resolved

    seen: list[str] = []
    requires_authorization = False
    for slug in modules:
        module_class = registry.get(slug)
        if slug not in seen:
            seen.append(slug)
            requires_authorization = requires_authorization or module_class.requires_authorization
    return dataclasses.replace(
        resolved,
        modules=tuple(seen),
        categories=(),
        requires_authorization=requires_authorization,
    )


async def _record_plugin_audit(
    storage: Storage,
    workspace: Workspace,
    result: PluginLoadResult,
) -> None:
    """Record every plugin trust decision for the workspace audit trail."""

    for plugin in result.loaded:
        await storage.record_audit(
            "plugin.loaded",
            workspace_id=workspace.id,
            target=plugin.name,
            decision="allow",
            reason=plugin.reason,
            detail=plugin.audit_detail(),
        )
    for refusal in result.refused:
        await storage.record_audit(
            "plugin.refused",
            workspace_id=workspace.id,
            target=refusal.name,
            decision="deny",
            reason=refusal.reason,
            detail=refusal.to_dict(),
        )


async def _resume_workspace(
    service: WorkspaceService,
    scan_id: str,
    *,
    explicit_slug: str | None,
) -> Workspace:
    """Resolve the workspace a resumed scan was created in."""

    storage = service.storage
    scan = await storage.require_scan(scan_id)
    record = await storage.get_workspace(scan.workspace_id)
    if record is None:
        raise ScanStateError(
            f"workspace for scan {scan_id} no longer exists",
            detail="the scan cannot be resumed",
        )
    if explicit_slug is not None and explicit_slug != record.slug:
        raise ValidationError(
            f"scan {scan_id} belongs to workspace {record.slug}",
            detail=f"remove --workspace {explicit_slug} or use --workspace {record.slug}",
        )
    if scan.scope_digest != record.scope_digest:
        raise ScanStateError(
            f"workspace scope changed since scan {scan_id} was created",
            detail="start a new scan instead of resuming under a different scope",
        )
    return await service.open(record.slug)


@asynccontextmanager
async def _execution_context(
    loaded: LoadedConfig,
    workspace: Workspace,
    storage: Storage,
) -> AsyncIterator[ExecutionContext]:
    """Build and always close the clients one scan needs."""

    config = loaded.config
    resolver = DnsAddressResolver(timeout_s=config.http.timeout_s)
    guard = ScopeGuard(workspace.scope, resolver)
    limiter = HostRateLimiter(
        config.rate_limit.global_rps,
        config.rate_limit.per_host_rps,
        burst=config.rate_limit.burst,
    )
    http = build_scoped_client(
        config.http,
        guard,
        limiter=limiter,
        max_concurrency=config.rate_limit.max_concurrency,
    )
    provider_http = build_provider_client(config.http, limiter=limiter)
    context = ExecutionContext(
        config=config,
        scope=guard,
        http=http,
        resolver=resolver,
        cancel=CancellationToken(),
        logger=_logger,
        dns=DnsRecordClient(timeout_s=config.http.timeout_s),
        limiter=limiter,
        tcp=TcpConnector(),
        tls=TlsInspector(),
        browser=build_browser(
            enabled=config.browser.enabled,
            timeout_s=config.browser.timeout_s,
            width=config.browser.width,
            height=config.browser.height,
        ),
        tools=default_tool_runner(),
        providers=ProviderRuntime(
            http=provider_http,
            cache=StorageProviderCache(storage),
            settings=config.providers,
            secrets=loaded.secret_store(),
        ),
    )
    try:
        yield context
    finally:
        await http.aclose()
        await provider_http.aclose()
        await context.browser.close()


def _print_summary(summary: ScanSummary) -> None:
    console.print(
        f"[bold]scan[/bold] {escape(summary.scan_id)}: {summary.status.value}",
        highlight=False,
    )
    console.print(f"assets: {summary.assets}  findings: {summary.findings}")
    if summary.modules:
        print_table(
            "Modules",
            ("Module", "Status", "Assets", "Findings", "Attempts", "Seconds"),
            [
                (
                    escape(module.module),
                    module.status.value,
                    str(module.assets),
                    str(module.findings),
                    str(module.attempts),
                    f"{module.duration_s:.2f}",
                )
                for module in summary.modules
            ],
        )
    if summary.error:
        message = summary.error.get("message", "scan did not complete")
        console.print(f"[yellow]{escape(str(message))}[/yellow]")


def scan(
    ctx: typer.Context,
    target: str | None = typer.Argument(
        None,
        help="Target domain or host. Omit when resuming a scan.",
    ),
    profile: str | None = typer.Option(
        None,
        "--profile",
        "-p",
        help="Built-in profile name or a YAML profile path.",
    ),
    modules: list[str] = typer.Option(
        [],
        "--module",
        "-m",
        help="Run only this module slug. Repeat for several modules.",
    ),
    authorized: bool = typer.Option(
        False,
        "--authorized",
        help="Confirm written authorization for modules that require it.",
    ),
    resume: str | None = typer.Option(
        None,
        "--resume",
        help="Resume an interrupted scan by its scan id.",
    ),
    allow_plugins: list[str] = typer.Option(
        [],
        "--allow-plugin",
        help=(
            "Trust an installed plugin entry point or package for this run. "
            "Repeat for several plugins."
        ),
    ),
) -> None:
    """Run a profile inside the selected workspace and persist the results."""

    options: CliOptions = options_from(ctx)
    if target is None and resume is None:
        error = ValidationError(
            "scan requires a target",
            detail="pass a target, or use --resume <scan-id>",
        )
        raise _fail(error, json_output=options.json_output)
    if target is not None and resume is not None:
        error = ValidationError("pass either a target or --resume, not both")
        raise _fail(error, json_output=options.json_output)

    try:
        loaded = options.load()
        registry = default_registry()
        plugin_result = load_plugins(
            loaded.config.plugins,
            allow=allow_plugins,
            existing_slugs=tuple(module.slug for module in registry.all()),
        )
        for plugin in plugin_result.loaded:
            registry.register(plugin.module_class)

        with workspace_service(options) as service:
            workspace = (
                run_async(_resume_workspace(service, resume, explicit_slug=options.workspace_slug))
                if resume is not None
                else run_async(service.open(options.workspace_slug))
            )
            run_async(_record_plugin_audit(service.storage, workspace, plugin_result))
            plugin_result.raise_for_requested()
            profile_name = profile or loaded.config.profile
            selected = _selected_profile(
                profile_name,
                base_dir=loaded.paths.config_dir,
                modules=modules,
                registry=registry,
            )
            normalized_target = normalize_host(target) if target is not None else None

            async def execute() -> ScanSummary:
                async with _execution_context(loaded, workspace, service.storage) as context:
                    engine = ScanEngine(service.storage, registry)
                    if resume is not None:
                        return await engine.resume(resume, context, authorized=authorized)
                    if normalized_target is None:  # pragma: no cover - guarded above
                        raise ValidationError("scan requires a target")
                    return await engine.run(
                        ScanRequest(
                            workspace_id=workspace.id,
                            workspace_slug=workspace.slug,
                            target=normalized_target,
                            profile=selected,
                            scope=workspace.scope,
                            authorized=authorized,
                        ),
                        context,
                    )

            summary = run_async(execute())
    except KeyboardInterrupt as exc:
        interrupted = ReconForgeError(
            "scan interrupted",
            detail="re-run with --resume once the scan id is known",
        )
        print_error(interrupted, json_output=options.json_output)
        raise typer.Exit(EXIT_INTERRUPTED) from exc
    except ReconForgeError as exc:
        raise _fail(exc, json_output=options.json_output) from exc

    if options.json_output:
        print_json({"ok": summary.status is not ScanStatus.FAILED, "scan": summary.to_dict()})
    else:
        _print_summary(summary)
    raise typer.Exit(_STATUS_EXIT.get(summary.status, 1))


def register(app: typer.Typer) -> None:
    app.command("scan", help="Run a reconnaissance profile against a target.")(scan)


__all__ = ["register", "scan"]
