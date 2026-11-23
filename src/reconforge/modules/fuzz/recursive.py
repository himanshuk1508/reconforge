"""Bounded recursive directory discovery.

The module extends wordlist probing one directory level at a time. It seeds from
the in-scope URL assets emitted by earlier modules (or the target root), probes a
bundled or operator path list, and treats confirmed directory-like responses as
new seeds for the next level. Depth, directory, and total candidate counts are
hard capped so recursion can never run away. Every request goes through the same
soft-404 calibration and scope checks as the other fuzz modules.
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
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.fuzz._shared import (
    ProbeHit,
    fallback_seed_directories,
    load_path_wordlist,
    probe_targets,
    seed_directories,
)
from reconforge.modules.passive._shared import build_result, require_target

_STATIC_SUFFIXES = (
    ".7z",
    ".avi",
    ".bmp",
    ".css",
    ".csv",
    ".doc",
    ".docx",
    ".eot",
    ".gif",
    ".gz",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js",
    ".json",
    ".m4a",
    ".map",
    ".mjs",
    ".mov",
    ".mp3",
    ".mp4",
    ".pdf",
    ".png",
    ".ppt",
    ".pptx",
    ".rar",
    ".svg",
    ".tar",
    ".tif",
    ".tiff",
    ".ttf",
    ".wav",
    ".webm",
    ".webp",
    ".woff",
    ".woff2",
    ".xls",
    ".xlsx",
    ".xml",
    ".zip",
)


@dataclass(frozen=True, slots=True)
class RecursiveConfig:
    """Wordlist, depth, directory, candidate, and request bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    max_depth: int = 1
    max_directories: int = 10
    max_candidates: int = 500
    concurrency: int = 5
    baseline_samples: int = 2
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
        if not 0 <= self.max_depth <= 3:
            raise ValueError("max_depth must be between 0 and 3")
        if not 1 <= self.max_directories <= 50:
            raise ValueError("max_directories must be between 1 and 50")
        if not 1 <= self.max_candidates <= 5_000:
            raise ValueError("max_candidates must be between 1 and 5000")
        if not 1 <= self.concurrency <= 25:
            raise ValueError("concurrency must be between 1 and 25")
        if not 2 <= self.baseline_samples <= 5:
            raise ValueError("baseline_samples must be between 2 and 5")
        if not 0.5 <= self.similarity_threshold <= 1.0:
            raise ValueError("similarity_threshold must be between 0.5 and 1.0")
        if not 0 <= self.max_redirects <= 3:
            raise ValueError("max_redirects must be between 0 and 3")
        if not 4096 <= self.max_body_bytes <= 1024 * 1024:
            raise ValueError("max_body_bytes must be between 4096 and 1048576")


@dataclass(frozen=True, slots=True)
class _LevelResult:
    """The calibrated probe outcome of one directory level."""

    hits: tuple[ProbeHit, ...]
    skipped_seeds: int
    baseline_requests: int
    baseline_failures: int
    requests: int
    soft_404: int
    not_found: int
    failed: int
    errors: tuple[ModuleError, ...]


class FuzzRecursiveModule(BaseModule[RecursiveConfig]):
    name = "Recursive directory discovery"
    slug = "fuzz.recursive"
    description = "Recurse bounded wordlist discovery into confirmed in-scope directories."
    category = ModuleCategory.FUZZ
    config_type = RecursiveConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: RecursiveConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which recursive discovery requires",
            )

        words = await load_path_wordlist(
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
                note="the configured wordlist produced no usable paths",
            )

        seeds, url_assets = seed_directories(ctx, target, config.max_directories)
        if seeds:
            notes = [f"recursing from {len(seeds)} in-scope seed(s)"]
        else:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none describe an in-scope seed directory",
                )
            seeds = fallback_seed_directories(ctx, target, config.max_directories)
            if not seeds:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web seed was available for recursive discovery",
                )
            notes = ["no URL assets were available; recursing from the target root"]

        current = list(seeds)
        visited = set(current)
        levels: list[_LevelResult] = []
        discovered: dict[str, ProbeHit] = {}
        out_of_scope = 0
        truncated = False
        total_candidates = 0
        depth = 0

        while current and depth <= config.max_depth:
            ctx.check_cancelled()
            remaining = config.max_candidates - total_candidates
            if remaining <= 0:
                truncated = True
                break

            per_seed = max(1, remaining // len(current))
            words_for_level = words[:per_seed]
            if len(words_for_level) < len(words):
                truncated = True

            targets = tuple((seed, word) for seed in current for word in words_for_level)
            if len(targets) > remaining:
                truncated = True
                targets = targets[:remaining]
            total_candidates += len(targets)

            outcome = await probe_targets(
                ctx,
                module=self.slug,
                seeds=tuple(current),
                targets=targets,
                concurrency=config.concurrency,
                baseline_samples=config.baseline_samples,
                similarity_threshold=config.similarity_threshold,
                max_redirects=config.max_redirects,
                max_body_bytes=config.max_body_bytes,
            )
            levels.append(
                _LevelResult(
                    hits=outcome.hits,
                    skipped_seeds=outcome.skipped_seeds,
                    baseline_requests=outcome.baseline_requests,
                    baseline_failures=outcome.baseline_failures,
                    requests=outcome.requests,
                    soft_404=outcome.soft_404,
                    not_found=outcome.not_found,
                    failed=outcome.failed,
                    errors=outcome.errors,
                )
            )

            children: list[str] = []
            if depth < config.max_depth:
                for hit in outcome.hits:
                    if hit.url in discovered:
                        continue
                    child = child_directory(hit)
                    if child is None or child in visited or child == hit.seed:
                        continue
                    if not ctx.scope.matcher.check_url(child, "GET").allowed:
                        out_of_scope += 1
                        continue
                    if len(visited) >= config.max_directories:
                        truncated = True
                        break
                    visited.add(child)
                    children.append(child)
            for hit in outcome.hits:
                discovered.setdefault(hit.url, hit)

            current = children
            depth += 1

        if current and depth > config.max_depth:
            truncated = True

        errors: list[ModuleError] = []
        for level in levels:
            errors.extend(level.errors)

        assets = [
            asset for asset in (_hit_asset(hit) for hit in discovered.values()) if asset is not None
        ]

        soft_404 = sum(level.soft_404 for level in levels)
        not_found = sum(level.not_found for level in levels)
        failed = sum(level.failed for level in levels)
        baseline_failures = sum(level.baseline_failures for level in levels)
        skipped_seeds = sum(level.skipped_seeds for level in levels)
        directory_levels = len(levels)

        if soft_404:
            notes.append(f"{soft_404} candidate(s) matched the calibrated soft-404 baseline")
        if not_found:
            notes.append(f"{not_found} candidate(s) returned a non-interesting status")
        if failed:
            notes.append(f"{failed} candidate request(s) failed before a response")
        if baseline_failures:
            notes.append(f"{baseline_failures} baseline request(s) failed")
        if skipped_seeds:
            notes.append(f"{skipped_seeds} seed(s) were skipped because no baseline was available")
        if out_of_scope:
            notes.append(f"{out_of_scope} discovered directory URL(s) were outside scope")
        if errors:
            notes.append("one or more requests were blocked by scope")
        if truncated:
            notes.append("recursive discovery stopped at the configured depth or candidate limit")

        findings: list[Finding] = []
        if discovered:
            findings.append(_summary_finding(target, discovered, len(visited), directory_levels))

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=assets,
            findings=findings,
            errors=errors,
            metrics={
                "seeds": len(seeds),
                "directories": len(visited),
                "levels": directory_levels,
                "candidates": total_candidates,
                "requests": sum(level.requests for level in levels),
                "baseline_requests": sum(level.baseline_requests for level in levels),
                "baseline_failures": baseline_failures,
                "discovered": len(discovered),
                "soft_404": soft_404,
                "not_found": not_found,
                "failed": failed,
                "skipped_seeds": skipped_seeds,
                "out_of_scope": out_of_scope,
                "errors": len(errors),
                "truncated": float(truncated),
            },
            notes=tuple(notes),
        )


def child_directory(hit: ProbeHit) -> str | None:
    """Return the directory URL implied by a confirmed hit, or ``None``.

    Only responses that look like a directory page or redirect are considered.
    File-like paths (a dotted last segment) are never recursed into.
    """

    parsed = urlsplit(hit.final_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    path = parsed.path or "/"
    if hit.status_code == 200 and not _looks_like_html(hit.content_type):
        return None
    if not path.endswith("/"):
        last = path.rpartition("/")[2]
        if last and "." in last:
            return None
        if last.casefold().endswith(_STATIC_SUFFIXES):
            return None
        path = f"{path}/"
    try:
        return normalize_url(urlunsplit((parsed.scheme, parsed.netloc, path, "", "")))
    except ValidationError:
        return None


def _looks_like_html(content_type: str) -> bool:
    media_type = content_type.split(";", 1)[0].strip().casefold()
    return not media_type or "html" in media_type or media_type.startswith("text/")


def _hit_asset(hit: ProbeHit) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.URL,
            hit.url,
            attributes={
                "source": "fuzz.recursive",
                "seed": hit.seed,
                "candidate": hit.candidate,
                "status_code": hit.status_code,
                "content_type": hit.content_type,
                "content_length": hit.length,
                "body_sha256": hit.digest,
                "final_url": hit.final_url,
                "redirects": len(hit.redirects),
                "elapsed_ms": round(hit.elapsed_ms, 2),
            },
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    discovered: dict[str, ProbeHit],
    directories: int,
    levels: int,
) -> Finding:
    ordered = sorted(discovered.values(), key=lambda item: item.url)
    return Finding(
        module="fuzz.recursive",
        type="fuzz.recursive",
        title="Recursive directory discovery results",
        description=(
            f"{len(ordered)} in-scope path(s) were discovered across {levels} level(s) "
            f"and {directories} directory seed(s) within the configured caps."
        ),
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        asset_key=target,
        evidence={
            "discovered": [
                {
                    "url": hit.url,
                    "status_code": hit.status_code,
                    "seed": hit.seed,
                    "final_url": hit.final_url,
                }
                for hit in ordered[:100]
            ],
            "directories": directories,
            "levels": levels,
        },
        tags=("fuzz", "discovery", "recursive"),
    )


__all__ = [
    "FuzzRecursiveModule",
    "RecursiveConfig",
    "child_directory",
]
