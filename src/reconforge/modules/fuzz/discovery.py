"""Bounded directory and file discovery with soft-404 calibration.

The module seeds from the in-scope URL assets emitted by earlier active modules,
falls back to the target's root when none exist, and requests a bounded set of
relative paths from the bundled or operator wordlist. Before probing, it sends a
few random baseline requests per seed and profiles the responses. Candidates
that repeat a baseline status, size, and body are counted as soft-404s instead of
being reported as discoveries.
"""

from __future__ import annotations

from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.fuzz._shared import (
    ProbeHit,
    expand_candidates,
    fallback_seed_directories,
    load_path_wordlist,
    normalize_extensions,
    probe_targets,
    seed_directories,
)
from reconforge.modules.passive._shared import build_result, require_target


@dataclass(frozen=True, slots=True)
class DiscoveryConfig:
    """Wordlist, candidate, baseline, and request bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    extensions: tuple[str, ...] = ()
    max_candidates: int = 500
    max_seeds: int = 3
    concurrency: int = 5
    baseline_samples: int = 3
    similarity_threshold: float = 0.95
    max_redirects: int = 0
    max_body_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        if self.wordlist is not None and not isinstance(self.wordlist, str):
            raise ValueError("wordlist must be a path string or null")
        if not isinstance(self.include_bundled, bool):
            raise ValueError("include_bundled must be a boolean")
        if not (self.include_bundled or self.wordlist):
            raise ValueError("either enable the bundled wordlist or provide a wordlist path")
        object.__setattr__(self, "extensions", normalize_extensions(self.extensions))
        if not 1 <= self.max_candidates <= 20_000:
            raise ValueError("max_candidates must be between 1 and 20000")
        if not 1 <= self.max_seeds <= 20:
            raise ValueError("max_seeds must be between 1 and 20")
        if not 1 <= self.concurrency <= 25:
            raise ValueError("concurrency must be between 1 and 25")
        if not 2 <= self.baseline_samples <= 5:
            raise ValueError("baseline_samples must be between 2 and 5")
        if not 0.5 <= self.similarity_threshold <= 1.0:
            raise ValueError("similarity_threshold must be between 0.5 and 1.0")
        if not 0 <= self.max_redirects <= 5:
            raise ValueError("max_redirects must be between 0 and 5")
        if not 4096 <= self.max_body_bytes <= 1024 * 1024:
            raise ValueError("max_body_bytes must be between 4096 and 1048576")


class FuzzDiscoveryModule(BaseModule[DiscoveryConfig]):
    name = "Content discovery"
    slug = "fuzz.discovery"
    description = "Discover in-scope paths with bounded requests and soft-404 filtering."
    category = ModuleCategory.FUZZ
    config_type = DiscoveryConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: DiscoveryConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which content discovery requires",
            )

        words = await load_path_wordlist(
            include_bundled=config.include_bundled,
            path=config.wordlist,
            limit=config.max_candidates,
        )
        candidates, truncated = expand_candidates(words, config.extensions, config.max_candidates)
        if not candidates:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the configured wordlist produced no usable candidate paths",
            )

        seeds, url_assets = seed_directories(ctx, target, config.max_seeds)
        if not seeds:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none describe an in-scope directory to fuzz",
                )
            seeds = fallback_seed_directories(ctx, target, config.max_seeds)
            if not seeds:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web seed was available for content discovery",
                )
            notes = ["no URL assets were available; fuzzing the target root directly"]
        else:
            notes = ["fuzzing directories derived from active.http URL assets"]

        outcome = await probe_targets(
            ctx,
            module=self.slug,
            seeds=seeds,
            targets=tuple((seed, path) for seed in seeds for path in candidates),
            concurrency=config.concurrency,
            baseline_samples=config.baseline_samples,
            similarity_threshold=config.similarity_threshold,
            max_redirects=config.max_redirects,
            max_body_bytes=config.max_body_bytes,
        )

        if not outcome.usable_seeds:
            if outcome.errors:
                return build_result(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    finished_at=utc_now(),
                    assets=[],
                    findings=[],
                    errors=list(outcome.errors),
                    metrics={
                        "seeds": len(seeds),
                        "baseline_requests": outcome.baseline_requests,
                        "baseline_failures": outcome.baseline_failures,
                        "candidates": len(candidates),
                    },
                    notes=("no seed produced a baseline response",),
                )
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "could not establish a baseline response for any seed; "
                    "content discovery needs one to reject soft-404 pages"
                ),
            )

        assets: dict[str, Asset] = {}
        for hit in outcome.hits:
            asset = _hit_asset(hit)
            if asset is not None:
                assets[asset.dedupe_key] = asset

        if outcome.soft_404:
            notes.append(
                f"{outcome.soft_404} candidate(s) matched the calibrated soft-404 baseline"
            )
        if outcome.not_found:
            notes.append(f"{outcome.not_found} candidate(s) returned a non-interesting status")
        if outcome.failed:
            notes.append(f"{outcome.failed} candidate request(s) failed before a response")
        if outcome.baseline_failures:
            notes.append(f"{outcome.baseline_failures} baseline request(s) failed")
        if outcome.skipped_seeds:
            notes.append(
                f"{outcome.skipped_seeds} seed(s) were skipped because no baseline was available"
            )
        if outcome.errors:
            notes.append("one or more requests were blocked by scope")
        if truncated:
            notes.append("candidate generation stopped at the configured limit")

        findings: list[Finding] = []
        if outcome.hits:
            findings.append(_summary_finding(target, outcome.hits, list(outcome.usable_seeds)))

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=list(outcome.errors),
            metrics={
                "seeds": len(outcome.usable_seeds),
                "baseline_requests": outcome.baseline_requests,
                "candidates": len(candidates),
                "requests": outcome.requests,
                "discovered": len(outcome.hits),
                "soft_404": outcome.soft_404,
                "not_found": outcome.not_found,
                "failed": outcome.failed,
                "errors": len(outcome.errors),
                "truncated": float(truncated),
            },
            notes=tuple(notes),
        )


def _hit_asset(hit: ProbeHit) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.URL,
            hit.url,
            attributes={
                "source": "fuzz.discovery",
                "status_code": hit.status_code,
                "content_type": hit.content_type,
                "content_length": hit.length,
                "body_sha256": hit.digest,
                "seed": hit.seed,
                "final_url": hit.final_url,
                "redirects": len(hit.redirects),
                "elapsed_ms": round(hit.elapsed_ms, 2),
                "soft_404": False,
            },
        )
    except ValidationError:
        return None


def _summary_finding(target: str, hits: tuple[ProbeHit, ...], seeds: list[str]) -> Finding:
    ordered = sorted(hits, key=lambda item: item.url)
    return Finding(
        module="fuzz.discovery",
        type="fuzz.discovery",
        title="Content discovery hits",
        description=f"{len(hits)} path(s) responded outside the calibrated baseline.",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "seeds": seeds[:10],
            "hits": [
                {
                    "url": hit.url,
                    "status_code": hit.status_code,
                    "content_type": hit.content_type,
                    "content_length": hit.length,
                    "final_url": hit.final_url,
                    "redirects": len(hit.redirects),
                }
                for hit in ordered[:50]
            ],
        },
        tags=("fuzz", "discovery", "http"),
    )


__all__ = ["DiscoveryConfig", "FuzzDiscoveryModule"]
