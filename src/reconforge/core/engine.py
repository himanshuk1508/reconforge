"""Scan planning, execution, checkpointing, and resumption.

The engine is deliberately thin around the module contract: it authorizes, plans,
runs modules through the scheduler, persists their results, and writes an audit
trail. It does not know how any individual module talks to the network.
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from reconforge.config.secrets import redact_text
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import (
    AuthorizationRequired,
    ReconForgeError,
    ScanStateError,
    WorkspaceNotFound,
)
from reconforge.core.ids import new_id
from reconforge.core.profiles import PlannedModule, Profile, ScanPlan, build_plan
from reconforge.core.registry import ModuleRegistry
from reconforge.core.scheduler import ScheduledTask, Scheduler, TaskOutcome
from reconforge.core.time import to_iso, utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import ModuleCategory, ModuleStatus, ScanStatus
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.scope.models import ScopeSpec
from reconforge.scope.resolver import denial_to_violation
from reconforge.storage.records import ScanCheckpoint, ScanRecord
from reconforge.storage.storage import Storage

_logger = logging.getLogger("reconforge.engine")


class CollectingSink:
    """Collect streaming emissions until the module result is persisted."""

    def __init__(self) -> None:
        self._assets: dict[str, Asset] = {}
        self._findings: dict[str, Finding] = {}

    def emit_asset(self, asset: Asset) -> None:
        self._assets[asset.dedupe_key] = asset

    def emit_finding(self, finding: Finding) -> None:
        self._findings[finding.dedupe_key] = finding

    @property
    def assets(self) -> tuple[Asset, ...]:
        return tuple(self._assets.values())

    @property
    def findings(self) -> tuple[Finding, ...]:
        return tuple(self._findings.values())


@dataclass(frozen=True, slots=True)
class ScanRequest:
    workspace_id: str
    workspace_slug: str
    target: str
    profile: Profile
    scope: ScopeSpec
    command: str = "scan"
    authorized: bool = False
    module_options: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    config_digest: str | None = None
    tool_version: str | None = None


@dataclass(frozen=True, slots=True)
class ModuleSummary:
    module: str
    category: ModuleCategory
    status: ModuleStatus
    assets: int
    findings: int
    attempts: int
    duration_s: float
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "category": self.category.value,
            "status": self.status.value,
            "assets": self.assets,
            "findings": self.findings,
            "attempts": self.attempts,
            "duration_s": round(self.duration_s, 3),
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class ScanSummary:
    scan_id: str
    status: ScanStatus
    modules: tuple[ModuleSummary, ...]
    assets: int
    findings: int
    started_at: datetime
    finished_at: datetime
    error: Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "status": self.status.value,
            "modules": [module.to_dict() for module in self.modules],
            "assets": self.assets,
            "findings": self.findings,
            "started_at": to_iso(self.started_at),
            "finished_at": to_iso(self.finished_at),
            "error": dict(self.error) if self.error else None,
        }


@dataclass(frozen=True, slots=True)
class _ModuleExecution:
    result: ModuleResult
    assets: tuple[Asset, ...]
    findings: tuple[Finding, ...]


class ScanEngine:
    """Create and resume scans against a storage instance."""

    def __init__(self, storage: Storage, registry: ModuleRegistry) -> None:
        self._storage = storage
        self._registry = registry

    async def run(self, request: ScanRequest, context: ExecutionContext) -> ScanSummary:
        plan = build_plan(
            self._registry,
            request.profile,
            options=request.module_options,
            offline=context.offline,
        )
        await self._enforce_target_scope(request, context)
        await self._authorize(request, plan)

        started_at = utc_now()
        scan = ScanRecord(
            id=new_id("scan"),
            workspace_id=request.workspace_id,
            command=request.command,
            profile=request.profile.name,
            target=request.target,
            status=ScanStatus.RUNNING,
            started_at=started_at,
            profile_json=request.profile.to_dict(),
            scope_json=request.scope.to_dict(),
            module_options={slug: dict(value) for slug, value in request.module_options.items()},
            scope_digest=request.scope.digest,
            authorization_ref=request.scope.authorization_reference,
            config_digest=request.config_digest,
            tool_version=request.tool_version,
        )
        await self._storage.create_scan(scan)
        await self._audit(
            "scan.started",
            scan=scan,
            target=request.target,
            detail={
                "profile": request.profile.name,
                "scope_digest": request.scope.digest,
                "modules": [module.slug for module in plan.modules],
                "offline": context.offline,
            },
        )
        return await self._execute(scan, plan, request, context, skip=frozenset())

    async def resume(
        self,
        scan_id: str,
        context: ExecutionContext,
        *,
        authorized: bool = False,
    ) -> ScanSummary:
        scan = await self._storage.require_scan(scan_id)
        if not scan.status.resumable:
            raise ScanStateError(
                f"scan {scan_id} cannot be resumed from status {scan.status.value}"
            )

        workspace = await self._storage.get_workspace(scan.workspace_id)
        if workspace is None:
            raise WorkspaceNotFound(f"workspace not found for scan {scan_id}")
        if not scan.scope_json:
            raise ScanStateError(
                f"scan {scan_id} has no recorded scope",
                detail="create a new scan instead of resuming this legacy record",
            )

        request = ScanRequest(
            workspace_id=workspace.id,
            workspace_slug=workspace.slug,
            target=scan.target,
            profile=Profile.from_dict(scan.profile_json),
            scope=ScopeSpec.from_mapping(scan.scope_json, path="scope"),
            command=scan.command,
            authorized=authorized,
            module_options={
                slug: dict(value)
                for slug, value in scan.module_options.items()
                if isinstance(value, Mapping)
            },
            config_digest=scan.config_digest,
            tool_version=scan.tool_version,
        )
        plan = build_plan(
            self._registry,
            request.profile,
            options=request.module_options,
            offline=context.offline,
        )
        await self._enforce_target_scope(request, context)
        await self._authorize(request, plan)

        await self._storage.reopen_scan(scan.id)
        refreshed = await self._storage.require_scan(scan.id)
        await self._audit(
            "scan.resumed",
            scan=refreshed,
            target=request.target,
            detail={
                "completed": list(refreshed.checkpoint.completed),
                "remaining": [
                    module.slug
                    for module in plan.modules
                    if module.slug not in refreshed.checkpoint.completed
                ],
            },
        )
        return await self._execute(
            refreshed,
            plan,
            request,
            context,
            skip=frozenset(refreshed.checkpoint.completed),
        )

    async def _enforce_target_scope(
        self,
        request: ScanRequest,
        context: ExecutionContext,
    ) -> None:
        decision = context.scope.matcher.check_host(request.target)
        if decision.allowed:
            return
        reason = decision.reason.value if decision.reason else "scope_denied"
        await self._storage.record_audit(
            "scan.denied",
            workspace_id=request.workspace_id,
            target=request.target,
            decision="deny",
            reason=reason,
            detail={"scope_digest": request.scope.digest, "detail": decision.detail},
        )
        raise denial_to_violation(decision, request.target)

    async def _authorize(self, request: ScanRequest, plan: ScanPlan) -> None:
        if not plan.requires_authorization:
            return
        try:
            request.scope.require_authorization(request.authorized)
        except AuthorizationRequired as exc:
            await self._storage.record_audit(
                "authorization.denied",
                workspace_id=request.workspace_id,
                target=request.target,
                decision="deny",
                reason=str(exc),
                detail={"scope_digest": request.scope.digest},
            )
            raise
        await self._storage.record_audit(
            "authorization.confirmed",
            workspace_id=request.workspace_id,
            target=request.target,
            decision="allow",
            detail={
                "scope_digest": request.scope.digest,
                "reference": request.scope.authorization_reference,
                "profile": request.profile.name,
            },
        )

    async def _execute(
        self,
        scan: ScanRecord,
        plan: ScanPlan,
        request: ScanRequest,
        context: ExecutionContext,
        *,
        skip: frozenset[str],
    ) -> ScanSummary:
        completed = list(scan.checkpoint.completed)
        assets_total = scan.checkpoint.assets
        findings_total = scan.checkpoint.findings
        pending = [module for module in plan.modules if module.slug not in skip]
        summaries: list[ModuleSummary] = []
        known_assets: dict[str, Asset] = {}
        cancelled = False

        for phase in _phase_groups(pending):
            if cancelled:
                break
            scheduler = Scheduler(
                max_concurrency=plan.profile.limits.max_concurrency,
                backoff_s=0.05,
                cancel=context.cancel,
            )
            tasks = [
                ScheduledTask(
                    name=module.slug,
                    run=self._runner(
                        context,
                        scan,
                        request,
                        module,
                        known_assets=tuple(known_assets.values()),
                    ),
                    timeout_s=module.timeout_s,
                    retries=plan.profile.limits.retries,
                )
                for module in phase
            ]
            report = await scheduler.run(tasks)
            cancelled = cancelled or report.cancelled

            for planned, outcome in zip(phase, report.outcomes, strict=True):
                result, execution = self._result_from_outcome(
                    planned.slug, planned.category, request.target, outcome
                )
                counts = await self._storage.persist_module_result(
                    workspace_id=scan.workspace_id,
                    scan_id=scan.id,
                    result=result,
                    assets=execution.assets if execution else (),
                    findings=execution.findings if execution else (),
                )
                if execution is not None:
                    for asset in (*execution.result.assets, *execution.assets):
                        key = asset.dedupe_key
                        known_assets[key] = _merge_known_asset(known_assets.get(key), asset)

                if (
                    not outcome.cancelled
                    and result.status is not ModuleStatus.ERROR
                    and planned.slug not in completed
                ):
                    completed.append(planned.slug)
                assets_total = await self._storage.count_assets(scan.workspace_id)
                findings_total = await self._storage.count_findings(scan.workspace_id)
                await self._storage.save_checkpoint(
                    scan.id,
                    ScanCheckpoint(
                        completed=tuple(completed),
                        assets=assets_total,
                        findings=findings_total,
                    ),
                )

                summary = ModuleSummary(
                    module=planned.slug,
                    category=planned.category,
                    status=result.status,
                    assets=counts.assets,
                    findings=counts.findings,
                    attempts=outcome.attempts,
                    duration_s=outcome.duration_s,
                    error=_first_error(result),
                )
                summaries.append(summary)
                await self._audit(
                    "module.cancelled"
                    if outcome.cancelled
                    else "module.completed"
                    if result.status is not ModuleStatus.ERROR
                    else "module.failed",
                    scan=scan,
                    target=request.target,
                    decision=result.status.value,
                    detail={
                        "module": planned.slug,
                        "assets": counts.assets,
                        "findings": counts.findings,
                        "duration_s": round(outcome.duration_s, 3),
                        "attempts": outcome.attempts,
                    },
                )
                _logger.info(
                    "module finished",
                    extra={
                        "scan_id": scan.id,
                        "module_slug": planned.slug,
                        "status": result.status.value,
                        "assets": counts.assets,
                        "findings": counts.findings,
                    },
                )

        finished_at = utc_now()
        status, error = _final_status(summaries, cancelled, len(skip) > 0)
        await self._storage.finish_scan(scan.id, status, finished_at=finished_at, error=error)
        await self._audit(
            "scan.completed",
            scan=scan,
            target=request.target,
            decision=status.value,
            detail={
                "assets": assets_total,
                "findings": findings_total,
                "modules": len(summaries),
                "cancelled": cancelled,
            },
        )
        return ScanSummary(
            scan_id=scan.id,
            status=status,
            modules=tuple(summaries),
            assets=assets_total,
            findings=findings_total,
            started_at=scan.started_at,
            finished_at=finished_at,
            error=error,
        )

    def _runner(
        self,
        context: ExecutionContext,
        scan: ScanRecord,
        request: ScanRequest,
        planned: PlannedModule,
        *,
        known_assets: tuple[Asset, ...] = (),
    ) -> Callable[[], Awaitable[_ModuleExecution]]:
        async def run_module() -> _ModuleExecution:
            module_class = self._registry.get(planned.slug)
            sink = CollectingSink()
            module_context = dataclasses.replace(
                context,
                target=request.target,
                workspace=request.workspace_slug,
                scan_id=scan.id,
                sink=sink,
                known_assets=known_assets,
            )
            result = await module_class().run(module_context, planned.config)
            return _ModuleExecution(
                result=result,
                assets=sink.assets,
                findings=sink.findings,
            )

        return run_module

    def _result_from_outcome(
        self,
        slug: str,
        category: ModuleCategory,
        target: str,
        outcome: TaskOutcome[_ModuleExecution],
    ) -> tuple[ModuleResult, _ModuleExecution | None]:
        if outcome.cancelled:
            return (
                ModuleResult(
                    module=slug,
                    category=category,
                    target=target,
                    status=ModuleStatus.SKIPPED,
                    started_at=outcome.started_at,
                    finished_at=outcome.finished_at,
                    notes=("cancelled before completion",),
                ),
                None,
            )

        if outcome.error is not None:
            return (
                ModuleResult.failed(
                    module=slug,
                    category=category,
                    target=target,
                    started_at=outcome.started_at,
                    finished_at=outcome.finished_at,
                    errors=(_module_error(outcome.error),),
                ),
                None,
            )

        execution = outcome.value
        if execution is None:  # pragma: no cover - scheduler always returns a value or error
            error = ModuleError("module.empty_result", "module returned no result")
            return (
                ModuleResult.failed(
                    module=slug,
                    category=category,
                    target=target,
                    started_at=outcome.started_at,
                    finished_at=outcome.finished_at,
                    errors=(error,),
                ),
                None,
            )

        if execution.result.module != slug:
            error = ModuleError(
                "module.contract",
                f"module returned a result for {execution.result.module!r}",
            )
            return (
                ModuleResult.failed(
                    module=slug,
                    category=category,
                    target=target,
                    started_at=outcome.started_at,
                    finished_at=outcome.finished_at,
                    errors=(error,),
                ),
                execution,
            )
        return execution.result, execution

    async def _audit(self, action: str, *, scan: ScanRecord, **kwargs: Any) -> None:
        await self._storage.record_audit(
            action,
            workspace_id=scan.workspace_id,
            scan_id=scan.id,
            **kwargs,
        )


def _phase_groups(
    modules: Sequence[PlannedModule],
) -> Iterable[tuple[PlannedModule, ...]]:
    """Yield groups so a module can read assets from its declared dependencies.

    Modules are grouped by category first. A module whose dependency appears
    earlier in the same category starts a new group, so the dependency's assets
    are persisted and injected before it runs. Modules without such a dependency
    keep sharing a concurrent group.
    """

    groups: dict[ModuleCategory, list[PlannedModule]] = {}
    order: list[ModuleCategory] = []
    for module in modules:
        if module.category not in groups:
            groups[module.category] = []
            order.append(module.category)
        groups[module.category].append(module)
    for category in order:
        group = groups[category]
        batch: list[PlannedModule] = []
        seen: set[str] = set()
        for module in group:
            if batch and set(module.dependencies) & seen:
                yield tuple(batch)
                batch = []
            batch.append(module)
            seen.add(module.slug)
        if batch:
            yield tuple(batch)


def _merge_known_asset(existing: Asset | None, incoming: Asset) -> Asset:
    """Merge duplicate assets so later modules see every source and record.

    The engine deduplicates by kind and normalized value. Without attribute
    merging, a name discovered by two modules would reach the next phase with
    only the first module's ``source`` and would lose the overlap that drives
    confidence scoring.
    """

    if existing is None:
        return incoming
    attributes = dict(existing.attributes)
    for key, value in incoming.attributes.items():
        if key != "module_sources":
            attributes[key] = value
    sources = _asset_sources(existing) | _asset_sources(incoming)
    if sources:
        attributes["module_sources"] = sorted(sources)
    for key in ("addresses", "cnames"):
        values = _string_list(existing.attributes.get(key)) + _string_list(
            incoming.attributes.get(key)
        )
        if values:
            attributes[key] = list(dict.fromkeys(values))
    data_sources = _string_list(existing.attributes.get("sources")) + _string_list(
        incoming.attributes.get("sources")
    )
    if data_sources:
        attributes["sources"] = list(dict.fromkeys(data_sources))
    return dataclasses.replace(
        existing,
        in_scope=existing.in_scope and incoming.in_scope,
        attributes=attributes,
    )


def _asset_sources(asset: Asset) -> set[str]:
    sources = set(_string_list(asset.attributes.get("module_sources")))
    single = asset.attributes.get("source")
    if isinstance(single, str) and single:
        sources.add(single)
    return sources


def _string_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list | tuple | set | frozenset):
        return [item for item in value if isinstance(item, str) and item]
    return []


def _module_error(error: BaseException) -> ModuleError:
    if isinstance(error, ReconForgeError):
        return ModuleError(
            code=error.code,
            message=redact_text(str(error)),
            retryable=False,
        )
    return ModuleError(
        code="module.unexpected",
        message=redact_text(f"{type(error).__name__}: {error}"),
        retryable=False,
    )


def _first_error(result: ModuleResult) -> str | None:
    if result.errors:
        return result.errors[0].message
    return None


def _final_status(
    summaries: list[ModuleSummary], cancelled: bool, had_completed: bool
) -> tuple[ScanStatus, dict[str, Any] | None]:
    if cancelled:
        return ScanStatus.CANCELLED, {
            "code": "scan.cancelled",
            "message": "scan cancelled; completed modules were checkpointed",
        }

    if not summaries:
        if had_completed:
            return ScanStatus.COMPLETED, None
        return ScanStatus.FAILED, {
            "code": "scan.no_modules",
            "message": "no modules were executed",
        }

    failures = [summary for summary in summaries if summary.status is ModuleStatus.ERROR]
    if len(failures) == len(summaries) and not had_completed:
        return ScanStatus.FAILED, {
            "code": "scan.modules_failed",
            "message": f"all {len(failures)} module(s) failed",
        }
    if failures or any(
        summary.status in {ModuleStatus.PARTIAL, ModuleStatus.SKIPPED} for summary in summaries
    ):
        return ScanStatus.PARTIAL, {
            "code": "scan.partial",
            "message": f"{len(failures)} module(s) failed; partial results were saved",
        }
    return ScanStatus.COMPLETED, None


__all__ = [
    "CollectingSink",
    "ModuleSummary",
    "ScanEngine",
    "ScanRequest",
    "ScanSummary",
]
