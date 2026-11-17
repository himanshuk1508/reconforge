"""Bounded query-parameter discovery on in-scope web endpoints.

The module starts from the in-scope URL assets emitted by earlier active modules
(or the target root when none exist), records a small baseline, and sends one
random control request. It then probes a bundled or operator list of parameter
names with a fixed sentinel value. A parameter is reported only when the
response differs from both the baseline and the random control, so pages that
change for any query string do not flood the results. Only ``GET`` is sent.
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.fuzz._shared import (
    ResponseProfile,
    fallback_seed_directories,
    is_interesting_status,
    is_soft_response,
    load_parameter_wordlist,
    profile_response,
    target_url_assets,
)
from reconforge.modules.passive._shared import build_result, module_error, require_target
from reconforge.net.client import HttpResult

_MAX_QUERY_CHARS = 2048
_MAX_VALUE_CHARS = 64


@dataclass(frozen=True, slots=True)
class ParameterConfig:
    """Wordlist, sentinel, endpoint, and request bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    value: str = "reconforge"
    max_endpoints: int = 5
    max_params: int = 100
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
        object.__setattr__(self, "value", normalize_parameter_value(self.value))
        if not 1 <= self.max_endpoints <= 25:
            raise ValueError("max_endpoints must be between 1 and 25")
        if not 1 <= self.max_params <= 10_000:
            raise ValueError("max_params must be between 1 and 10000")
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


@dataclass(frozen=True, slots=True)
class _ParamHit:
    endpoint: str
    url: str
    parameter: str
    value: str
    status_code: int
    content_type: str
    length: int
    digest: str
    final_url: str
    redirects: tuple[str, ...]
    elapsed_ms: float


class FuzzParamsModule(BaseModule[ParameterConfig]):
    name = "Parameter discovery"
    slug = "fuzz.params"
    description = "Discover in-scope query parameters with baseline and control comparison."
    category = ModuleCategory.FUZZ
    config_type = ParameterConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: ParameterConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which parameter discovery requires",
            )

        params = await load_parameter_wordlist(
            include_bundled=config.include_bundled,
            path=config.wordlist,
            limit=config.max_params,
        )
        if not params:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the configured wordlist produced no usable parameter names",
            )

        endpoints, url_assets = target_url_assets(ctx, target, config.max_endpoints)
        if endpoints:
            endpoint_urls = tuple(dict.fromkeys(asset.normalized for asset in endpoints))
            notes = [f"probing parameters on {len(endpoint_urls)} in-scope URL asset(s)"]
        else:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none describe an in-scope endpoint",
                )
            endpoint_urls = fallback_seed_directories(ctx, target, config.max_endpoints)
            if not endpoint_urls:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web endpoint was available for parameter discovery",
                )
            notes = ["no URL assets were available; probing the target root for parameters"]

        ctx.check_cancelled()
        errors: list[ModuleError] = []
        hits: list[_ParamHit] = []
        analyzed = 0
        baseline_requests = 0
        baseline_failures = 0
        control_requests = 0
        requests = 0
        unchanged = 0
        failed = 0
        unstable = 0
        skipped = 0
        semaphore = asyncio.Semaphore(config.concurrency)

        async def request(url: str, max_redirects: int) -> HttpResult:
            async with semaphore:
                ctx.check_cancelled()
                return await ctx.http.request("GET", url, max_redirects=max_redirects)

        async def analyze(endpoint: str) -> None:
            nonlocal analyzed, baseline_requests, baseline_failures
            nonlocal control_requests, requests, unchanged, failed, unstable, skipped

            if len(urlsplit(endpoint).query) > _MAX_QUERY_CHARS:
                skipped += 1
                return

            profiles: list[ResponseProfile] = []
            for _ in range(config.baseline_samples):
                baseline_requests += 1
                try:
                    result = await request(endpoint, 0)
                except ScopeViolation as exc:
                    errors.append(module_error(self.slug, exc))
                    return
                except ReconForgeError:
                    baseline_failures += 1
                    continue
                profiles.append(profile_response(result, config.max_body_bytes))

            if len(profiles) < config.baseline_samples:
                skipped += 1
                return
            if not _stable(profiles, config.similarity_threshold):
                unstable += 1
                return

            control_name = f"reconforge-{secrets.token_hex(4)}"
            control_url = parameter_url(endpoint, control_name, config.value)
            if not _query_fits(control_url):
                skipped += 1
                return
            if not ctx.scope.matcher.check_url(control_url, "GET").allowed:
                errors.append(
                    module_error(
                        self.slug,
                        ScopeViolation(
                            f"{control_url} is not in scope for {self.slug}",
                            target=control_url,
                        ),
                    )
                )
                return
            control_requests += 1
            try:
                control_result = await request(control_url, config.max_redirects)
            except ScopeViolation as exc:
                errors.append(module_error(self.slug, exc))
                return
            except ReconForgeError as exc:
                ctx.logger.debug("control request failed for %s: %s", control_url, exc)
                failed += 1
                return
            control = profile_response(control_result, config.max_body_bytes)
            comparisons = (*profiles, control)
            analyzed += 1

            existing = {
                name.casefold()
                for name, _ in parse_qsl(urlsplit(endpoint).query, keep_blank_values=True)
            }

            async def probe(parameter: str) -> _ParamHit | None:
                nonlocal requests, unchanged, failed
                if parameter.casefold() in existing:
                    unchanged += 1
                    return None
                url = parameter_url(endpoint, parameter, config.value)
                if not _query_fits(url):
                    unchanged += 1
                    return None
                if not ctx.scope.matcher.check_url(url, "GET").allowed:
                    errors.append(
                        module_error(
                            self.slug,
                            ScopeViolation(f"{url} is not in scope for {self.slug}", target=url),
                        )
                    )
                    return None
                requests += 1
                try:
                    result = await request(url, config.max_redirects)
                except ScopeViolation as exc:
                    errors.append(module_error(self.slug, exc))
                    return None
                except ReconForgeError as exc:
                    ctx.logger.debug("parameter request failed for %s: %s", url, exc)
                    failed += 1
                    return None
                profile = profile_response(result, config.max_body_bytes)
                if not is_interesting_status(result.status_code):
                    unchanged += 1
                    return None
                if is_soft_response(profile, comparisons, config.similarity_threshold):
                    unchanged += 1
                    return None
                return _ParamHit(
                    endpoint=endpoint,
                    url=url,
                    parameter=parameter,
                    value=config.value,
                    status_code=result.status_code,
                    content_type=profile.content_type,
                    length=profile.length,
                    digest=profile.digest,
                    final_url=result.url,
                    redirects=result.redirects,
                    elapsed_ms=result.elapsed_ms,
                )

            outcomes = await asyncio.gather(*(probe(parameter) for parameter in params))
            hits.extend(outcome for outcome in outcomes if outcome is not None)

        await asyncio.gather(*(analyze(endpoint) for endpoint in endpoint_urls))

        if not analyzed:
            if errors:
                return build_result(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    finished_at=utc_now(),
                    assets=[],
                    findings=[],
                    errors=errors,
                    metrics={
                        "endpoints": len(endpoint_urls),
                        "baseline_requests": baseline_requests,
                        "baseline_failures": baseline_failures,
                        "candidates": len(params),
                    },
                    notes=("no endpoint produced a usable baseline and control",),
                )
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "could not establish a stable baseline and control response for any "
                    "endpoint; parameter discovery needs both to avoid false positives"
                ),
            )

        assets: dict[str, Asset] = {}
        for hit in hits:
            asset = _hit_asset(hit)
            if asset is not None:
                assets[asset.dedupe_key] = asset

        if unchanged:
            notes.append(f"{unchanged} candidate(s) matched the baseline or control response")
        if unstable:
            notes.append(f"{unstable} endpoint(s) were skipped because their baseline was unstable")
        if skipped:
            notes.append(f"{skipped} endpoint(s) were skipped before probing")
        if failed:
            notes.append(f"{failed} request(s) failed before a response")
        if baseline_failures:
            notes.append(f"{baseline_failures} baseline request(s) failed")
        if errors:
            notes.append("one or more requests were blocked by scope")

        findings: list[Finding] = []
        if hits:
            findings.append(_summary_finding(target, hits, endpoint_urls))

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
                "endpoints": len(endpoint_urls),
                "analyzed_endpoints": analyzed,
                "baseline_requests": baseline_requests,
                "baseline_failures": baseline_failures,
                "control_requests": control_requests,
                "candidates": len(params),
                "requests": requests,
                "discovered": len(hits),
                "unchanged": unchanged,
                "failed": failed,
                "unstable": unstable,
                "skipped": skipped,
                "errors": len(errors),
            },
            notes=tuple(notes),
        )


def normalize_parameter_value(value: object) -> str:
    """Validate the sentinel value appended to each candidate parameter."""

    if not isinstance(value, str):
        raise ValueError("value must be a string")
    text = value.strip()
    if not text or len(text) > _MAX_VALUE_CHARS:
        raise ValueError(f"value must be between 1 and {_MAX_VALUE_CHARS} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        raise ValueError("value must not contain control characters")
    return text


def parameter_url(endpoint: str, name: str, value: str) -> str:
    """Append one query parameter to an endpoint, preserving its existing query."""

    parsed = urlsplit(endpoint)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    pairs.append((name, value))
    query = urlencode(pairs, doseq=True)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", query, ""))


def _query_fits(url: str) -> bool:
    return len(urlsplit(url).query) <= _MAX_QUERY_CHARS


def _stable(profiles: list[ResponseProfile], similarity_threshold: float) -> bool:
    first = profiles[0]
    return all(
        is_soft_response(profile, (first,), similarity_threshold) for profile in profiles[1:]
    )


def _hit_asset(hit: _ParamHit) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.ENDPOINT,
            f"GET {hit.url}",
            attributes={
                "source": "fuzz.params",
                "endpoint": hit.endpoint,
                "parameter": hit.parameter,
                "parameter_value": hit.value,
                "status_code": hit.status_code,
                "content_type": hit.content_type,
                "content_length": hit.length,
                "body_sha256": hit.digest,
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
    hits: list[_ParamHit],
    endpoints: tuple[str, ...],
) -> Finding:
    ordered = sorted(hits, key=lambda item: (item.endpoint, item.parameter))
    return Finding(
        module="fuzz.params",
        type="fuzz.params",
        title="Query parameters that changed the response",
        description=(
            f"{len(hits)} parameter(s) produced a response distinct from both the "
            "baseline and the random control."
        ),
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        asset_key=target,
        evidence={
            "endpoints": list(endpoints[:10]),
            "parameters": [
                {
                    "endpoint": hit.endpoint,
                    "parameter": hit.parameter,
                    "url": hit.url,
                    "status_code": hit.status_code,
                    "content_type": hit.content_type,
                    "content_length": hit.length,
                }
                for hit in ordered[:100]
            ],
        },
        tags=("fuzz", "parameters", "http"),
    )


__all__ = [
    "FuzzParamsModule",
    "ParameterConfig",
    "normalize_parameter_value",
    "parameter_url",
]
