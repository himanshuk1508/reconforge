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
    MAX_WILDCARD_PARENTS,
    NameResolution,
    WildcardZone,
    detect_wildcard,
    detect_wildcard_zones,
    immediate_parent,
    is_wildcard_result,
    load_wordlist,
    permutation_candidates,
    recursive_candidates,
    resolve_names,
    subdomain_limiter,
    zone_for,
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
    recursive_depth: int = 0
    max_recursive_candidates: int = 200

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
        if not 0 <= self.recursive_depth <= 3:
            raise ValueError("recursive_depth must be between 0 and 3")
        if not 1 <= self.max_recursive_candidates <= 5000:
            raise ValueError("max_recursive_candidates must be between 1 and 5000")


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

        parent_zones: dict[str, WildcardZone] = {}
        filtered = 0
        permutation_total = 0

        if config.permute:
            seeds = [
                resolution.name
                for resolution in resolutions.values()
                if resolution.resolved
                and not is_wildcard_result(
                    resolution, zone_for(target, resolution.name, zone, parent_zones)
                )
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
                await self._ensure_parent_zones(
                    ctx,
                    dns,
                    target,
                    extra,
                    parent_zones,
                    config=config,
                    limiter=limiter,
                    errors=errors,
                )
                permutation_total = len(extra)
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

        recursive_total = 0
        recursive_accepted: list[str] = []
        if config.recursive_depth > 0:
            attempted = set(resolutions)
            frontier = [
                name
                for name, resolution in resolutions.items()
                if resolution.resolved
                and not is_wildcard_result(resolution, zone_for(target, name, zone, parent_zones))
            ]
            for depth in range(config.recursive_depth):
                if not frontier:
                    break
                budget = config.max_recursive_candidates - recursive_total
                if budget <= 0:
                    notes.append("the recursive candidate cap was reached")
                    break
                recursive_batch = recursive_candidates(
                    target,
                    frontier,
                    labels,
                    limit=budget,
                    exclude=attempted,
                )
                if not recursive_batch:
                    break
                names = tuple(name for name, _ in recursive_batch)
                await self._ensure_parent_zones(
                    ctx,
                    dns,
                    target,
                    names,
                    parent_zones,
                    config=config,
                    limiter=limiter,
                    errors=errors,
                )
                round_resolutions: dict[str, NameResolution] = {}
                await self._resolve_into(
                    ctx,
                    dns,
                    names,
                    round_resolutions,
                    config=config,
                    limiter=limiter,
                    errors=errors,
                )
                next_frontier: list[str] = []
                for name, parent in recursive_batch:
                    attempted.add(name)
                    resolution = round_resolutions.get(name)
                    if resolution is None:
                        continue
                    effective = (
                        zone if parent == target else parent_zones.get(parent, WildcardZone())
                    )
                    if is_wildcard_result(resolution, effective):
                        filtered += 1
                        continue
                    resolutions[name] = resolution
                    if resolution.resolved:
                        next_frontier.append(name)
                recursive_total += len(recursive_batch)
                recursive_accepted.extend(next_frontier)
                parents_reached = len({parent for _, parent in recursive_batch})
                notes.append(
                    f"recursive round {depth + 1} generated {len(recursive_batch)} candidate(s) "
                    f"beneath {parents_reached} name(s)"
                )
                frontier = next_frontier

        total_candidates = len(candidates) + permutation_total + recursive_total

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
        ip_total = 0
        for name, resolution in resolutions.items():
            if not resolution.resolved:
                continue
            if is_wildcard_result(resolution, zone_for(target, name, zone, parent_zones)):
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
                        f"{total_candidates} candidate(s)."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    asset_key=target,
                    evidence={
                        "candidates": total_candidates,
                        "accepted": accepted[:50],
                        "filtered_wildcard": filtered,
                        "wildcard": zone.detected,
                        "wildcard_parents": len(parent_zones),
                        "wildcard_addresses": sorted(zone.addresses)[:20],
                        "recursive": len(recursive_accepted),
                        "recursive_candidates": recursive_total,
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
                "candidates": total_candidates,
                "subdomains": len(accepted),
                "filtered_wildcard": filtered,
                "permutations": permutation_total,
                "recursive": len(recursive_accepted),
                "recursive_candidates": recursive_total,
                "wildcard_parents": len(parent_zones),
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

    async def _ensure_parent_zones(
        self,
        ctx: ExecutionContext,
        dns: DnsQuery,
        target: str,
        names: Sequence[str],
        parent_zones: dict[str, WildcardZone],
        *,
        config: BruteForceConfig,
        limiter: HostRateLimiter,
        errors: list[ModuleError],
    ) -> None:
        """Detect wildcard zones for the immediate parents of generated names."""

        if not config.wildcard_filter:
            return
        remaining = MAX_WILDCARD_PARENTS - len(parent_zones)
        if remaining <= 0:
            return
        wanted: list[str] = []
        for name in names:
            parent = immediate_parent(target, name)
            if parent is None or parent == target:
                continue
            if parent in parent_zones or parent in wanted:
                continue
            wanted.append(parent)
            if len(wanted) >= remaining:
                break
        if not wanted:
            return
        ctx.check_cancelled()
        detected = await detect_wildcard_zones(
            dns,
            wanted,
            module=self.slug,
            probes=config.wildcard_probes,
            concurrency=min(4, config.wildcard_probes),
            limiter=limiter,
        )
        for parent, zone in detected.items():
            parent_zones[parent] = zone
            errors.extend(zone.errors)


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
