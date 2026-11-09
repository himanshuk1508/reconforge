"""Bounded DNS brute force with wildcard filtering and permutations.

Candidates come from a small bundled wordlist and an optional operator wordlist,
are resolved through the operator's recursive resolver, and are discarded when
they only repeat a detected catch-all answer. Names that resolve are optionally
permuted once more and validated the same way.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    host_asset,
    ip_asset,
    require_dns,
    require_domain,
)
from reconforge.modules.subdomains._shared import (
    NameResolution,
    WildcardZone,
    detect_wildcard,
    is_wildcard_result,
    load_wordlist,
    permutation_candidates,
    resolve_names,
    subdomain_limiter,
)
from reconforge.net.dns import DnsQuery
from reconforge.net.ratelimit import HostRateLimiter

_MAX_IP_ASSETS = 1000


@dataclass(frozen=True, slots=True)
class BruteForceConfig:
    """Wordlist, sharding, wildcard, and permutation bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    max_candidates: int = 2000
    shard_size: int = 100
    concurrency: int = 20
    wildcard_probes: int = 3
    wildcard_filter: bool = True
    max_addresses_per_name: int = 10
    permute: bool = True
    permutation_depth: int = 1
    max_permutations: int = 500

    def __post_init__(self) -> None:
        if self.wordlist is not None and not isinstance(self.wordlist, str):
            raise ValueError("wordlist must be a path string or null")
        if not (self.include_bundled or self.wordlist):
            raise ValueError("enable the bundled wordlist or provide a wordlist path")
        if not 1 <= self.max_candidates <= 50_000:
            raise ValueError("max_candidates must be between 1 and 50000")
        if not 1 <= self.shard_size <= 1000:
            raise ValueError("shard_size must be between 1 and 1000")
        if not 1 <= self.concurrency <= 100:
            raise ValueError("concurrency must be between 1 and 100")
        if not 2 <= self.wildcard_probes <= 10:
            raise ValueError("wildcard_probes must be between 2 and 10")
        if not isinstance(self.wildcard_filter, bool):
            raise ValueError("wildcard_filter must be a boolean")
        if not 1 <= self.max_addresses_per_name <= 100:
            raise ValueError("max_addresses_per_name must be between 1 and 100")
        if not isinstance(self.permute, bool):
            raise ValueError("permute must be a boolean")
        if not 1 <= self.permutation_depth <= 3:
            raise ValueError("permutation_depth must be between 1 and 3")
        if not 1 <= self.max_permutations <= 10_000:
            raise ValueError("max_permutations must be between 1 and 10000")


class BruteForceModule(BaseModule[BruteForceConfig]):
    name = "Subdomain brute force"
    slug = "subdomain.bruteforce"
    description = "Resolve bundled and operator wordlist labels with wildcard filtering."
    category = ModuleCategory.SUBDOMAIN
    config_type = BruteForceConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: BruteForceConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        dns = require_dns(ctx)
        limiter = ctx.limiter or subdomain_limiter(ctx.config)

        ctx.check_cancelled()
        labels = await load_wordlist(
            include_bundled=config.include_bundled,
            path=config.wordlist,
            limit=config.max_candidates,
        )
        if not labels:
            return build_result(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                assets=[],
                findings=[],
                errors=[],
                metrics={"wordlist": 0, "candidates": 0, "subdomains": 0},
                notes=("the configured wordlists contained no usable labels",),
            )

        candidates = tuple(dict.fromkeys(f"{label}.{target}" for label in labels))
        candidates = candidates[: config.max_candidates]

        errors: list[ModuleError] = []
        notes: list[str] = []
        zone = WildcardZone()
        if config.wildcard_filter:
            ctx.check_cancelled()
            zone = await detect_wildcard(
                dns,
                target,
                module=self.slug,
                probes=config.wildcard_probes,
                concurrency=min(4, config.wildcard_probes),
                limiter=limiter,
            )
            errors.extend(zone.errors)
            if zone.detected:
                notes.append("a wildcard DNS zone was detected; catch-all answers were filtered")

        resolutions: dict[str, NameResolution] = {}
        await self._resolve_into(
            ctx,
            dns,
            candidates,
            resolutions,
            config=config,
            limiter=limiter,
            errors=errors,
        )

        if config.permute:
            seeds = [
                resolution.name
                for resolution in resolutions.values()
                if resolution.resolved and not is_wildcard_result(resolution, zone)
            ]
            generated = permutation_candidates(
                target,
                seeds,
                depth=config.permutation_depth,
                limit=config.max_permutations,
            )
            extra = tuple(
                name for name in generated if name not in resolutions and name not in candidates
            )[: config.max_permutations]
            if extra:
                await self._resolve_into(
                    ctx,
                    dns,
                    extra,
                    resolutions,
                    config=config,
                    limiter=limiter,
                    errors=errors,
                )
                notes.append(f"{len(extra)} permutation candidate(s) were generated")

        if resolutions and all(
            resolution.errors and not resolution.resolved for resolution in resolutions.values()
        ):
            raise NetworkError(
                f"every DNS lookup failed during brute force for {target}",
                detail="; ".join(
                    resolution.errors[0].message
                    for resolution in resolutions.values()
                    if resolution.errors
                )[:500],
            )

        assets: dict[str, Asset] = {}
        accepted: list[str] = []
        filtered = 0
        ip_total = 0
        for name, resolution in resolutions.items():
            if not resolution.resolved:
                continue
            if is_wildcard_result(resolution, zone):
                filtered += 1
                continue
            accepted.append(name)
            attributes: dict[str, object] = {
                "source": self.slug,
                "addresses": list(resolution.addresses),
                "cnames": list(resolution.cnames),
            }
            asset = host_asset(ctx, target, name, attributes=attributes)
            if asset is not None:
                assets[asset.dedupe_key] = asset

            for address in resolution.addresses:
                if ip_total >= _MAX_IP_ASSETS:
                    break
                address_asset = ip_asset(
                    ctx,
                    address,
                    attributes={"source": self.slug, "name": name},
                )
                if address_asset is not None:
                    assets[address_asset.dedupe_key] = address_asset
                    ip_total += 1
            for cname in resolution.cnames:
                cname_asset = host_asset(
                    ctx,
                    target,
                    cname,
                    attributes={"source": self.slug, "cname_for": name},
                )
                if cname_asset is not None:
                    assets[cname_asset.dedupe_key] = cname_asset

        if filtered:
            notes.append(f"{filtered} catch-all answer(s) were discarded")
        if not accepted:
            notes.append("no candidate resolved to a unique address or CNAME")

        findings: list[Finding] = []
        if accepted:
            findings.append(
                Finding(
                    module=self.slug,
                    type="subdomain.bruteforce",
                    title="Subdomains found by DNS brute force",
                    description=(
                        f"{len(accepted)} subdomain(s) resolved uniquely out of "
                        f"{len(resolutions)} candidate(s)."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={
                        "candidates": len(resolutions),
                        "accepted": accepted[:50],
                        "filtered_wildcard": filtered,
                        "wildcard": zone.detected,
                        "wildcard_addresses": sorted(zone.addresses)[:20],
                    },
                    tags=("subdomain", "dns", "bruteforce"),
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
                "wordlist": len(labels),
                "candidates": len(resolutions),
                "subdomains": len(accepted),
                "filtered_wildcard": filtered,
                "permutations": max(0, len(resolutions) - len(candidates)),
            },
            notes=tuple(notes),
        )

    async def _resolve_into(
        self,
        ctx: ExecutionContext,
        dns: DnsQuery,
        names: Sequence[str],
        resolutions: dict[str, NameResolution],
        *,
        config: BruteForceConfig,
        limiter: HostRateLimiter,
        errors: list[ModuleError],
    ) -> None:
        for shard in _shards(names, config.shard_size):
            ctx.check_cancelled()
            results = await resolve_names(
                dns,
                shard,
                module=self.slug,
                concurrency=config.concurrency,
                max_addresses=config.max_addresses_per_name,
                limiter=limiter,
            )
            for resolution in results:
                resolutions[resolution.name] = resolution
                errors.extend(resolution.errors)


def _shards[T](items: Iterable[T], size: int) -> Iterable[tuple[T, ...]]:
    batch: list[T] = []
    for item in items:
        batch.append(item)
        if len(batch) >= size:
            yield tuple(batch)
            batch = []
    if batch:
        yield tuple(batch)


__all__ = ["BruteForceConfig", "BruteForceModule"]
