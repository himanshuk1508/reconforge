"""Bounded backup-file discovery derived from in-scope URLs.

The module turns each in-scope URL into a small set of sibling backup names
(``index.php`` becomes ``index.php.bak`` and ``index.bak``), then adds a bundled
list of common archive and configuration names under each source directory and
the origin root. Candidate generation stops at a hard cap before any request is
sent. Responses are compared against random per-seed baselines so a catch-all
page cannot masquerade as a backup file.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_url
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.fuzz._shared import (
    ProbeHit,
    classify_backup,
    directory_url,
    fallback_seed_directories,
    load_backup_wordlist,
    normalize_path,
    normalize_suffixes,
    probe_targets,
    target_url_assets,
)
from reconforge.modules.passive._shared import build_result, require_target

DEFAULT_SUFFIXES = (".bak", ".old", ".orig", ".save", ".tmp", ".copy", "~")


@dataclass(frozen=True, slots=True)
class BackupConfig:
    """Wordlist, suffix, candidate, source, and request bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    suffixes: tuple[str, ...] = DEFAULT_SUFFIXES
    max_candidates: int = 300
    max_sources: int = 5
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
        object.__setattr__(self, "suffixes", normalize_suffixes(self.suffixes))
        if not 1 <= self.max_candidates <= 20_000:
            raise ValueError("max_candidates must be between 1 and 20000")
        if not 1 <= self.max_sources <= 25:
            raise ValueError("max_sources must be between 1 and 25")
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


class FuzzBackupsModule(BaseModule[BackupConfig]):
    name = "Backup file discovery"
    slug = "fuzz.backups"
    description = "Probe bounded backup-file names derived from in-scope URLs."
    category = ModuleCategory.FUZZ
    config_type = BackupConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: BackupConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which backup discovery requires",
            )

        words = await load_backup_wordlist(
            include_bundled=config.include_bundled,
            path=config.wordlist,
            limit=config.max_candidates,
        )
        if not words:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the configured wordlist produced no usable backup names",
            )

        sources, url_assets = target_url_assets(ctx, target, config.max_sources)
        if sources:
            targets, truncated = backup_candidates(
                tuple(asset.normalized for asset in sources),
                words,
                config.suffixes,
                config.max_candidates,
            )
            notes = [f"deriving backup candidates from {len(sources)} in-scope URL asset(s)"]
        else:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none describe an in-scope backup source",
                )
            seeds = fallback_seed_directories(ctx, target, config.max_sources)
            if not seeds:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web seed was available for backup discovery",
                )
            targets = tuple((seed, word) for seed in seeds for word in words)
            if len(targets) > config.max_candidates:
                targets = targets[: config.max_candidates]
                truncated = True
            else:
                truncated = False
            notes = [
                "no URL assets were available; probing the target root for common backup names"
            ]

        if not targets:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="no backup candidate could be derived from the configured inputs",
            )

        seeds = tuple(dict.fromkeys(seed for seed, _ in targets))
        outcome = await probe_targets(
            ctx,
            module=self.slug,
            seeds=seeds,
            targets=targets,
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
                        "sources": len(sources),
                        "seeds": len(seeds),
                        "baseline_requests": outcome.baseline_requests,
                        "baseline_failures": outcome.baseline_failures,
                        "candidates": len(targets),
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
                    "backup discovery needs one to reject soft-404 pages"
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
                "sources": len(sources),
                "seeds": len(outcome.usable_seeds),
                "baseline_requests": outcome.baseline_requests,
                "candidates": len(targets),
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


def backup_candidates(
    sources: tuple[str, ...],
    words: tuple[str, ...],
    suffixes: tuple[str, ...],
    limit: int,
) -> tuple[tuple[tuple[str, str], ...], bool]:
    """Build capped ``(seed, relative path)`` pairs from in-scope URLs.

    Sibling names for each source come first, then the bundled words under the
    origin root and each source directory. The boolean reports truncation.
    """

    if limit < 1:
        raise ValueError("limit must be positive")
    generated: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    directories: list[str] = []
    origins: list[str] = []

    def add(seed: str, candidate: str | None) -> bool:
        if candidate is None:
            return True
        key = (seed, candidate)
        if key in seen:
            return True
        if len(generated) >= limit:
            return False
        seen.add(key)
        generated.append(key)
        return True

    for source in sources:
        directory = directory_url(source)
        if directory is None:
            continue
        if directory not in directories:
            directories.append(directory)
        origin = _origin_url(directory)
        if origin is not None and origin not in origins:
            origins.append(origin)
        parsed = urlsplit(source)
        filename = parsed.path.rsplit("/", 1)[-1]
        if not filename:
            continue
        for suffix in suffixes:
            if not add(directory, normalize_path(f"{filename}{suffix}")):
                return tuple(generated), True
            stem, dot, extension = filename.rpartition(".")
            if dot and stem and extension and not add(directory, normalize_path(f"{stem}{suffix}")):
                return tuple(generated), True

    for seed in (*origins, *directories):
        for word in words:
            if not add(seed, word):
                return tuple(generated), True
    return tuple(generated), False


def _origin_url(seed: str) -> str | None:
    parsed = urlsplit(seed)
    try:
        return normalize_url(urlunsplit((parsed.scheme, parsed.netloc, "/", "", "")))
    except ValidationError:
        return None


def _hit_asset(hit: ProbeHit) -> Asset | None:
    content_kind = classify_backup(hit.prefix, hit.content_type)
    try:
        return Asset.create(
            AssetKind.URL,
            hit.url,
            attributes={
                "source": "fuzz.backups",
                "status_code": hit.status_code,
                "content_type": hit.content_type,
                "content_kind": content_kind,
                "content_length": hit.length,
                "body_sha256": hit.digest,
                "seed": hit.seed,
                "candidate": hit.candidate,
                "final_url": hit.final_url,
                "redirects": len(hit.redirects),
                "elapsed_ms": round(hit.elapsed_ms, 2),
                "soft_404": False,
            },
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    hits: tuple[ProbeHit, ...],
    seeds: list[str],
) -> Finding:
    ordered = sorted(hits, key=lambda item: item.url)
    return Finding(
        module="fuzz.backups",
        type="fuzz.backups",
        title="Potential backup files",
        description=(
            f"{len(hits)} candidate(s) responded outside the calibrated baseline; "
            "review content before treating them as exposed backups."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        asset_key=target,
        evidence={
            "seeds": seeds[:10],
            "hits": [
                {
                    "url": hit.url,
                    "status_code": hit.status_code,
                    "content_type": hit.content_type,
                    "content_kind": classify_backup(hit.prefix, hit.content_type),
                    "content_length": hit.length,
                    "final_url": hit.final_url,
                    "redirects": len(hit.redirects),
                }
                for hit in ordered[:50]
            ],
        },
        tags=("fuzz", "backups", "exposure"),
    )


__all__ = ["DEFAULT_SUFFIXES", "BackupConfig", "FuzzBackupsModule", "backup_candidates"]
