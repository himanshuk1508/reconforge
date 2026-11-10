"""Optional HTTP alive check for subdomains discovered earlier in the scan.

The module consumes in-scope subdomain assets injected by the engine, sends only
HEAD requests (with an optional GET fallback) through the shared scope-checked
client, and stores the final URL plus status metadata. It never crawls, never
submits data, and skips cleanly when no assets are available.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_target,
    url_asset,
)
from reconforge.net.client import HttpResult

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_HOST_KINDS = frozenset({AssetKind.DOMAIN, AssetKind.SUBDOMAIN, AssetKind.HOST})


@dataclass(frozen=True, slots=True)
class AliveCheckConfig:
    """Host, protocol, and request bounds for the alive check."""

    max_hosts: int = 50
    concurrency: int = 5
    schemes: tuple[str, ...] = ("https", "http")
    use_head: bool = True
    fallback_get: bool = True
    max_redirects: int = 3

    def __post_init__(self) -> None:
        if not 1 <= self.max_hosts <= 1000:
            raise ValueError("max_hosts must be between 1 and 1000")
        if not 1 <= self.concurrency <= 50:
            raise ValueError("concurrency must be between 1 and 50")
        raw: object = self.schemes
        if isinstance(raw, str):
            raw = (raw,)
        if not isinstance(raw, tuple | list):
            raise ValueError("schemes must be a list")
        normalized: list[str] = []
        for item in raw:
            scheme = str(item).strip().casefold()
            if scheme not in _ALLOWED_SCHEMES:
                raise ValueError(f"unsupported scheme: {item!r}")
            if scheme not in normalized:
                normalized.append(scheme)
        if not normalized:
            raise ValueError("at least one scheme is required")
        object.__setattr__(self, "schemes", tuple(normalized))
        if not isinstance(self.use_head, bool):
            raise ValueError("use_head must be a boolean")
        if not isinstance(self.fallback_get, bool):
            raise ValueError("fallback_get must be a boolean")
        if not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects must be between 0 and 10")


@dataclass(frozen=True, slots=True)
class _ProbeOutcome:
    host: str
    result: HttpResult | None
    errors: tuple[ModuleError, ...]


class AliveCheckModule(BaseModule[AliveCheckConfig]):
    name = "Subdomain HTTP alive check"
    slug = "subdomain.alive"
    description = "Probe in-scope subdomains discovered earlier for an HTTP response."
    category = ModuleCategory.ACTIVE
    config_type = AliveCheckConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: AliveCheckConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        hosts = _candidate_hosts(ctx, target, config.max_hosts)
        if not hosts:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="no in-scope subdomain assets were available to probe",
            )

        ctx.check_cancelled()
        semaphore = asyncio.Semaphore(config.concurrency)

        async def probe(host: str) -> _ProbeOutcome:
            async with semaphore:
                ctx.check_cancelled()
                errors: list[ModuleError] = []
                for scheme in config.schemes:
                    url = f"{scheme}://{host}/"
                    method = "HEAD" if config.use_head else "GET"
                    try:
                        result = await ctx.http.request(
                            method,
                            url,
                            max_redirects=config.max_redirects,
                        )
                    except ReconForgeError as exc:
                        errors.append(module_error(self.slug, exc))
                        continue
                    if (
                        method == "HEAD"
                        and config.fallback_get
                        and result.status_code in {405, 501}
                    ):
                        try:
                            result = await ctx.http.request(
                                "GET",
                                url,
                                max_redirects=config.max_redirects,
                            )
                        except ReconForgeError as exc:
                            errors.append(module_error(self.slug, exc))
                            continue
                    return _ProbeOutcome(host, result, ())
                return _ProbeOutcome(host, None, tuple(errors))

        outcomes = await asyncio.gather(*(probe(host) for host in hosts), return_exceptions=True)

        errors: list[ModuleError] = []
        assets: dict[str, Asset] = {}
        alive: list[tuple[str, HttpResult]] = []
        for host, outcome in zip(hosts, outcomes, strict=True):
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                errors.append(module_error(self.slug, outcome))
                continue
            errors.extend(outcome.errors)
            if outcome.result is None:
                continue
            alive.append((host, outcome.result))
            asset = url_asset(
                ctx,
                outcome.result.url,
                attributes={
                    "source": self.slug,
                    "host": host,
                    "status_code": outcome.result.status_code,
                    "redirects": list(outcome.result.redirects),
                    "elapsed_ms": round(outcome.result.elapsed_ms, 3),
                },
            )
            if asset is not None:
                assets[asset.dedupe_key] = asset

        notes: list[str] = []
        if not alive:
            notes.append("no in-scope subdomain returned an HTTP response")
        elif len(alive) < len(hosts):
            notes.append("one or more subdomains did not answer over HTTP")

        findings: list[Finding] = []
        if alive:
            findings.append(
                Finding(
                    module=self.slug,
                    type="subdomain.alive",
                    title="Subdomains responded over HTTP",
                    description=(
                        f"{len(alive)} of {len(hosts)} in-scope subdomain(s) "
                        "returned an HTTP response."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={
                        "hosts": len(hosts),
                        "alive": len(alive),
                        "sample": [
                            {"host": host, "status": result.status_code}
                            for host, result in alive[:50]
                        ],
                    },
                    tags=("subdomain", "http", "alive"),
                )
            )

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics={
                "hosts": len(hosts),
                "alive": len(alive),
                "errors": len(errors),
            },
            notes=tuple(notes),
        )


def _candidate_hosts(ctx: ExecutionContext, target: str, limit: int) -> tuple[str, ...]:
    """Return in-scope domains, subdomains, and hosts inside the target tree."""

    hosts: list[str] = []
    seen: set[str] = set()
    for asset in ctx.known_assets:
        if not asset.in_scope or asset.kind not in _HOST_KINDS:
            continue
        value = asset.normalized
        if value != target and not value.endswith(f".{target}"):
            continue
        if value in seen:
            continue
        seen.add(value)
        hosts.append(value)
        if len(hosts) >= limit:
            break
    return tuple(hosts)


__all__ = ["AliveCheckConfig", "AliveCheckModule"]
