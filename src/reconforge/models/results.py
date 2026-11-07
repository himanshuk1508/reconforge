"""Standardized result envelope returned by every module."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType

from reconforge.models.assets import Asset
from reconforge.models.enums import ModuleCategory, ModuleStatus
from reconforge.models.findings import Finding


@dataclass(frozen=True, slots=True)
class ModuleError:
    """A module-local failure that does not necessarily abort the scan."""

    code: str
    message: str
    retryable: bool = False
    context: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.code:
            raise ValueError("module error code must not be empty")
        if not self.message:
            raise ValueError("module error message must not be empty")
        object.__setattr__(self, "context", MappingProxyType(dict(self.context)))


@dataclass(frozen=True, slots=True)
class ModuleResult:
    """The authoritative record of a single module run."""

    module: str
    category: ModuleCategory
    target: str
    status: ModuleStatus
    started_at: datetime
    finished_at: datetime
    assets: tuple[Asset, ...] = ()
    findings: tuple[Finding, ...] = ()
    errors: tuple[ModuleError, ...] = ()
    metrics: Mapping[str, float] = field(default_factory=dict)
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.module:
            raise ValueError("result.module must not be empty")
        if self.started_at.tzinfo is None or self.finished_at.tzinfo is None:
            raise ValueError("module timestamps must be timezone-aware")
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must not precede started_at")
        object.__setattr__(self, "metrics", MappingProxyType(dict(self.metrics)))

    @property
    def duration_s(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()

    @classmethod
    def ok(
        cls,
        *,
        module: str,
        category: ModuleCategory,
        target: str,
        started_at: datetime,
        finished_at: datetime,
        assets: tuple[Asset, ...] = (),
        findings: tuple[Finding, ...] = (),
        metrics: Mapping[str, float] | None = None,
        notes: tuple[str, ...] = (),
    ) -> ModuleResult:
        return cls(
            module=module,
            category=category,
            target=target,
            status=ModuleStatus.OK,
            started_at=started_at,
            finished_at=finished_at,
            assets=assets,
            findings=findings,
            metrics=metrics or {},
            notes=notes,
        )

    @classmethod
    def partial(
        cls,
        *,
        module: str,
        category: ModuleCategory,
        target: str,
        started_at: datetime,
        finished_at: datetime,
        assets: tuple[Asset, ...] = (),
        findings: tuple[Finding, ...] = (),
        errors: tuple[ModuleError, ...] = (),
        metrics: Mapping[str, float] | None = None,
        notes: tuple[str, ...] = (),
    ) -> ModuleResult:
        """Return usable results when at least one source failed."""

        return cls(
            module=module,
            category=category,
            target=target,
            status=ModuleStatus.PARTIAL,
            started_at=started_at,
            finished_at=finished_at,
            assets=assets,
            findings=findings,
            errors=errors,
            metrics=metrics or {},
            notes=notes,
        )

    @classmethod
    def failed(
        cls,
        *,
        module: str,
        category: ModuleCategory,
        target: str,
        started_at: datetime,
        finished_at: datetime,
        errors: tuple[ModuleError, ...],
        metrics: Mapping[str, float] | None = None,
        notes: tuple[str, ...] = (),
    ) -> ModuleResult:
        if not errors:
            raise ValueError("a failed result requires at least one error")
        return cls(
            module=module,
            category=category,
            target=target,
            status=ModuleStatus.ERROR,
            started_at=started_at,
            finished_at=finished_at,
            errors=errors,
            metrics=metrics or {},
            notes=notes,
        )

    @classmethod
    def skipped(
        cls,
        *,
        module: str,
        category: ModuleCategory,
        target: str,
        started_at: datetime,
        note: str,
    ) -> ModuleResult:
        return cls(
            module=module,
            category=category,
            target=target,
            status=ModuleStatus.SKIPPED,
            started_at=started_at,
            finished_at=started_at,
            notes=(note,),
        )
