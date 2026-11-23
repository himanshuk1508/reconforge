"""Bounded GraphQL endpoint discovery with opt-in safe introspection.

The module probes a small set of well-known GraphQL paths under each in-scope
web seed. Detection sends only a read-only ``{ __typename }`` query, which every
GraphQL schema exposes. Responses are accepted only when they look like GraphQL
JSON, and a calibrated per-seed baseline keeps catch-all pages out of the
results.

Schema introspection is disabled by default. When enabled, the module sends one
additional read-only introspection query per endpoint, records the schema shape,
and never invokes a query field or a mutation.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from collections.abc import Mapping
from dataclasses import dataclass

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
    is_soft_response,
    is_stable_baseline,
    join_candidate,
    load_graphql_wordlist,
    profile_response,
    seed_directories,
)
from reconforge.modules.passive._shared import build_result, module_error, require_target
from reconforge.net.client import HttpResult

_DETECTION_QUERY = "{ __typename }"
_INTROSPECTION_QUERY = (
    "query ReconForgeIntrospection {"
    " __schema {"
    " queryType { name }"
    " mutationType { name }"
    " subscriptionType { name }"
    " types { name kind }"
    " directives { name }"
    " }"
    " }"
)
_REQUEST_HEADERS: Mapping[str, str] = {
    "content-type": "application/json",
    "accept": "application/graphql-response+json, application/json",
}
_GRAPHQL_MEDIA_TYPES = frozenset(
    {
        "application/graphql",
        "application/graphql-response+json",
    }
)
_GRAPHQL_ERROR_MARKERS = (
    "graphql",
    "introspection",
    "cannot query field",
    "must provide query",
)
_DISABLED_MARKERS = ("disabled", "forbidden", "not allowed", "not supported", "blocked")
_MAX_NAME_CHARS = 128
_MAX_REASON_CHARS = 200
_MAX_ERRORS = 50


@dataclass(frozen=True, slots=True)
class GraphqlConfig:
    """Wordlist, seed, introspection, and request bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    max_candidates: int = 50
    max_seeds: int = 3
    max_introspections: int = 10
    concurrency: int = 5
    baseline_samples: int = 2
    similarity_threshold: float = 0.95
    introspect: bool = False
    max_types: int = 200
    max_redirects: int = 0
    max_body_bytes: int = 64 * 1024
    max_document_bytes: int = 512 * 1024

    def __post_init__(self) -> None:
        if self.wordlist is not None and not isinstance(self.wordlist, str):
            raise ValueError("wordlist must be a path string or null")
        if not isinstance(self.include_bundled, bool):
            raise ValueError("include_bundled must be a boolean")
        if not (self.include_bundled or self.wordlist):
            raise ValueError("either enable the bundled wordlist or provide a wordlist path")
        if not isinstance(self.introspect, bool):
            raise ValueError("introspect must be a boolean")
        if not 1 <= self.max_candidates <= 20_000:
            raise ValueError("max_candidates must be between 1 and 20000")
        if not 1 <= self.max_seeds <= 20:
            raise ValueError("max_seeds must be between 1 and 20")
        if not 1 <= self.max_introspections <= 50:
            raise ValueError("max_introspections must be between 1 and 50")
        if not 1 <= self.concurrency <= 25:
            raise ValueError("concurrency must be between 1 and 25")
        if not 2 <= self.baseline_samples <= 5:
            raise ValueError("baseline_samples must be between 2 and 5")
        if not 0.5 <= self.similarity_threshold <= 1.0:
            raise ValueError("similarity_threshold must be between 0.5 and 1.0")
        if not 1 <= self.max_types <= 2_000:
            raise ValueError("max_types must be between 1 and 2000")
        if not 0 <= self.max_redirects <= 3:
            raise ValueError("max_redirects must be between 0 and 3")
        if not 4096 <= self.max_body_bytes <= 1024 * 1024:
            raise ValueError("max_body_bytes must be between 4096 and 1048576")
        if not 4096 <= self.max_document_bytes <= 4 * 1024 * 1024:
            raise ValueError("max_document_bytes must be between 4096 and 4194304")


@dataclass(frozen=True, slots=True)
class GraphqlDetection:
    """One endpoint that answered the read-only detection query."""

    url: str
    seed: str
    candidate: str
    status_code: int
    content_type: str
    length: int
    digest: str
    final_url: str
    redirects: tuple[str, ...]
    elapsed_ms: float
    typename: str
    evidence: str


@dataclass(frozen=True, slots=True)
class IntrospectionResult:
    """A bounded summary of one opt-in schema introspection response."""

    state: str
    query_type: str | None = None
    mutation_type: str | None = None
    subscription_type: str | None = None
    type_count: int = 0
    directive_count: int = 0
    type_names: tuple[str, ...] = ()
    types_truncated: bool = False
    reason: str = ""


class FuzzGraphqlModule(BaseModule[GraphqlConfig]):
    name = "GraphQL endpoint discovery"
    slug = "fuzz.graphql"
    description = "Detect in-scope GraphQL endpoints and optionally introspect them safely."
    category = ModuleCategory.FUZZ
    config_type = GraphqlConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: GraphqlConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "POST" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow POST, which GraphQL probing requires",
            )

        words = await load_graphql_wordlist(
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
                note="the configured wordlist produced no usable GraphQL endpoint paths",
            )

        seeds, url_assets = seed_directories(ctx, target, config.max_seeds)
        if seeds:
            notes = [f"probing GraphQL endpoints under {len(seeds)} in-scope seed(s)"]
        else:
            if url_assets:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="URL assets exist but none describe an in-scope seed directory",
                )
            seeds = fallback_seed_directories(ctx, target, config.max_seeds)
            if not seeds:
                return ModuleResult.skipped(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    note="no in-scope web seed was available for GraphQL discovery",
                )
            notes = ["no URL assets were available; probing the target root for GraphQL endpoints"]

        targets = tuple((seed, word) for seed in seeds for word in words)
        truncated = len(targets) > config.max_candidates
        targets = targets[: config.max_candidates]
        if not targets:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="no GraphQL candidate could be derived from the configured inputs",
            )

        ctx.check_cancelled()
        errors: list[ModuleError] = []
        semaphore = asyncio.Semaphore(config.concurrency)
        detection_body = json.dumps({"query": _DETECTION_QUERY}).encode("utf-8")

        async def post(url: str, body: bytes) -> HttpResult:
            async with semaphore:
                ctx.check_cancelled()
                return await ctx.http.request(
                    "POST",
                    url,
                    headers=_REQUEST_HEADERS,
                    content=body,
                    max_redirects=config.max_redirects,
                )

        baseline_requests = 0
        baseline_failures = 0
        skipped_seeds = 0
        unstable = 0
        baselines: dict[str, tuple[ResponseProfile, ...]] = {}

        async def build_baseline(seed: str) -> None:
            nonlocal baseline_requests, baseline_failures, skipped_seeds, unstable
            token = secrets.token_hex(6)
            profiles: list[ResponseProfile] = []
            for index in range(config.baseline_samples):
                url = join_candidate(seed, f"reconforge-baseline-{token}-{index}")
                if not ctx.scope.matcher.check_url(url, "POST").allowed:
                    errors.append(
                        module_error(
                            self.slug,
                            ScopeViolation(f"{url} is not in scope for {self.slug}", target=url),
                        )
                    )
                    skipped_seeds += 1
                    return
                baseline_requests += 1
                try:
                    result = await post(url, detection_body)
                except ScopeViolation as exc:
                    errors.append(module_error(self.slug, exc))
                    skipped_seeds += 1
                    return
                except ReconForgeError as exc:
                    ctx.logger.debug("GraphQL baseline failed for %s: %s", url, exc)
                    baseline_failures += 1
                    continue
                profiles.append(profile_response(result, config.max_body_bytes))

            if len(profiles) < config.baseline_samples:
                skipped_seeds += 1
                return
            if not is_stable_baseline(profiles, config.similarity_threshold):
                unstable += 1
                skipped_seeds += 1
                return
            baselines[seed] = tuple(profiles)

        await asyncio.gather(*(build_baseline(seed) for seed in seeds))

        if not baselines:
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
                        "seeds": len(seeds),
                        "baseline_requests": baseline_requests,
                        "baseline_failures": baseline_failures,
                        "candidates": len(targets),
                    },
                    notes=("no seed produced a usable baseline response",),
                )
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "could not establish a stable baseline response for any seed; "
                    "GraphQL discovery needs one to reject catch-all pages"
                ),
            )

        requests = 0
        soft_404 = 0
        not_found = 0
        invalid = 0
        oversized = 0
        failed = 0

        async def probe(seed: str, word: str) -> GraphqlDetection | None:
            nonlocal requests, soft_404, not_found, invalid, oversized, failed
            url = join_candidate(seed, word)
            if not ctx.scope.matcher.check_url(url, "POST").allowed:
                errors.append(
                    module_error(
                        self.slug,
                        ScopeViolation(f"{url} is not in scope for {self.slug}", target=url),
                    )
                )
                return None
            requests += 1
            try:
                result = await post(url, detection_body)
            except ScopeViolation as exc:
                errors.append(module_error(self.slug, exc))
                return None
            except ReconForgeError as exc:
                ctx.logger.debug("GraphQL probe failed for %s: %s", url, exc)
                failed += 1
                return None

            if not _candidate_status(result.status_code):
                not_found += 1
                return None
            profile = profile_response(result, config.max_body_bytes)
            if is_soft_response(profile, baselines[seed], config.similarity_threshold):
                soft_404 += 1
                return None
            if len(result.content) > config.max_document_bytes:
                oversized += 1
                return None
            parsed = parse_graphql_response(result.content, profile.content_type)
            if parsed is None:
                invalid += 1
                return None
            typename, evidence = parsed
            return GraphqlDetection(
                url=url,
                seed=seed,
                candidate=word,
                status_code=result.status_code,
                content_type=profile.content_type,
                length=profile.length,
                digest=profile.digest,
                final_url=result.url,
                redirects=result.redirects,
                elapsed_ms=result.elapsed_ms,
                typename=typename,
                evidence=evidence,
            )

        outcomes = await asyncio.gather(*(probe(seed, word) for seed, word in targets))
        detections: dict[str, GraphqlDetection] = {}
        for outcome in outcomes:
            if outcome is not None:
                detections.setdefault(outcome.url, outcome)

        introspections: dict[str, IntrospectionResult] = {}
        introspection_requests = 0
        introspection_failed = 0
        introspections_truncated = False
        if config.introspect and detections:
            ordered = sorted(detections.values(), key=lambda item: item.url)
            selected = ordered[: config.max_introspections]
            introspections_truncated = len(ordered) > len(selected)
            introspection_body = json.dumps({"query": _INTROSPECTION_QUERY}).encode("utf-8")

            async def introspect(item: GraphqlDetection) -> None:
                nonlocal introspection_requests, introspection_failed
                introspection_requests += 1
                try:
                    result = await post(item.url, introspection_body)
                except ScopeViolation as exc:
                    errors.append(module_error(self.slug, exc))
                    return
                except ReconForgeError as exc:
                    ctx.logger.debug("GraphQL introspection failed for %s: %s", item.url, exc)
                    introspection_failed += 1
                    return
                if len(result.content) > config.max_document_bytes:
                    introspections[item.url] = IntrospectionResult(
                        "invalid", reason="response exceeded the document size limit"
                    )
                    return
                introspections[item.url] = parse_introspection_response(
                    result.content,
                    result.header("content-type") or "",
                    max_types=config.max_types,
                )

            await asyncio.gather(*(introspect(item) for item in selected))

        assets: list[Asset] = []
        for url in sorted(detections):
            asset = _graphql_asset(detections[url], introspections.get(url))
            if asset is not None:
                assets.append(asset)

        if soft_404:
            notes.append(f"{soft_404} candidate(s) matched the calibrated baseline")
        if not_found:
            notes.append(f"{not_found} candidate(s) returned a non-candidate status")
        if invalid:
            notes.append(f"{invalid} response(s) did not look like GraphQL JSON")
        if oversized:
            notes.append(f"{oversized} response(s) exceeded the document size limit")
        if failed:
            notes.append(f"{failed} candidate request(s) failed before a response")
        if baseline_failures:
            notes.append(f"{baseline_failures} baseline request(s) failed")
        if unstable:
            notes.append(f"{unstable} seed(s) were skipped because their baseline was unstable")
        if skipped_seeds:
            notes.append(f"{skipped_seeds} seed(s) produced no usable baseline")
        if errors:
            notes.append("one or more requests were blocked by scope")
        if config.introspect and detections:
            enabled = sum(1 for value in introspections.values() if value.state == "enabled")
            disabled = sum(1 for value in introspections.values() if value.state == "disabled")
            invalid_introspection = sum(
                1 for value in introspections.values() if value.state == "invalid"
            )
            notes.append(
                f"schema introspection was enabled for {enabled}, refused for {disabled}, "
                f"and unreadable for {invalid_introspection} endpoint(s)"
            )
        if introspection_failed:
            notes.append(f"{introspection_failed} introspection request(s) failed")
        if introspections_truncated:
            notes.append("introspection stopped at the configured endpoint limit")
        if truncated:
            notes.append("candidate generation stopped at the configured limit")

        findings: list[Finding] = []
        if detections:
            findings.append(_summary_finding(target, detections, introspections))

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
                "seeds": len(baselines),
                "baseline_requests": baseline_requests,
                "baseline_failures": baseline_failures,
                "candidates": len(targets),
                "requests": requests,
                "detected": len(detections),
                "soft_404": soft_404,
                "not_found": not_found,
                "invalid": invalid,
                "oversized": oversized,
                "failed": failed,
                "unstable": unstable,
                "skipped_seeds": skipped_seeds,
                "introspection_requests": introspection_requests,
                "introspection_failed": introspection_failed,
                "introspected": sum(
                    1 for value in introspections.values() if value.state == "enabled"
                ),
                "introspection_disabled": sum(
                    1 for value in introspections.values() if value.state == "disabled"
                ),
                "introspection_invalid": sum(
                    1 for value in introspections.values() if value.state == "invalid"
                ),
                "introspections_truncated": float(introspections_truncated),
                "errors": len(errors),
                "truncated": float(truncated),
            },
            notes=tuple(notes),
        )


def parse_graphql_response(content: bytes, content_type: str) -> tuple[str, str] | None:
    """Return ``(typename, evidence)`` for a GraphQL-shaped response.

    Detection accepts a ``data`` object carrying a non-empty ``__typename``, a
    GraphQL response media type, or an ``errors`` array that is structured like
    a GraphQL error response. Any other JSON document is rejected.
    """

    payload = _decode_json(content)
    if payload is None:
        return None
    media_type = content_type.split(";", 1)[0].strip().casefold()
    data = payload.get("data")
    if isinstance(data, dict):
        typename = data.get("__typename")
        if isinstance(typename, str) and typename.strip():
            return _short(typename, _MAX_NAME_CHARS), "typename"

    errors = payload.get("errors")
    if _graphql_errors(errors):
        return "", "errors"
    if media_type in _GRAPHQL_MEDIA_TYPES and (isinstance(data, dict) or isinstance(errors, list)):
        return "", "media_type"
    return None


def parse_introspection_response(
    content: bytes,
    content_type: str,
    *,
    max_types: int = 200,
) -> IntrospectionResult:
    """Summarize one introspection response without trusting its shape."""

    if max_types < 1:
        raise ValueError("max_types must be positive")
    payload = _decode_json(content)
    if payload is None:
        return IntrospectionResult("invalid", reason="response was not a JSON object")

    errors = payload.get("errors")
    if isinstance(errors, list) and errors:
        reason = _error_reason(errors)
        folded = reason.casefold()
        if "introspection" in folded and any(marker in folded for marker in _DISABLED_MARKERS):
            return IntrospectionResult("disabled", reason=reason)
        return IntrospectionResult("invalid", reason=reason or "GraphQL endpoint returned errors")

    data = payload.get("data")
    schema = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict):
        return IntrospectionResult("invalid", reason="response did not contain a __schema object")

    raw_types = schema.get("types")
    types = raw_types if isinstance(raw_types, list) else []
    type_count = sum(1 for item in types if isinstance(item, dict))
    type_names: list[str] = []
    if type_count <= max_types:
        for item in types:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if isinstance(name, str) and name.strip():
                type_names.append(_short(name, _MAX_NAME_CHARS))

    directives = schema.get("directives")
    directive_count = (
        sum(1 for item in directives if isinstance(item, dict))
        if isinstance(directives, list)
        else 0
    )

    return IntrospectionResult(
        "enabled",
        query_type=_named_type(schema.get("queryType")),
        mutation_type=_named_type(schema.get("mutationType")),
        subscription_type=_named_type(schema.get("subscriptionType")),
        type_count=type_count,
        directive_count=directive_count,
        type_names=tuple(type_names),
        types_truncated=type_count > max_types,
    )


def _candidate_status(status_code: int) -> bool:
    return 200 <= status_code < 300 or status_code == 400


def _decode_json(content: bytes) -> dict[object, object] | None:
    if not content:
        return None
    try:
        text = content.decode("utf-8")
    except UnicodeError:
        return None
    try:
        payload: object = json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    return payload


def _graphql_errors(value: object) -> bool:
    if not isinstance(value, list) or not value or len(value) > _MAX_ERRORS:
        return False
    strong = False
    structured = True
    for entry in value:
        if not isinstance(entry, dict):
            return False
        message = entry.get("message")
        if not isinstance(message, str) or not message.strip():
            return False
        folded = message.casefold()
        if any(marker in folded for marker in _GRAPHQL_ERROR_MARKERS):
            strong = True
        if not (isinstance(entry.get("locations"), list) or isinstance(entry.get("path"), list)):
            structured = False
    return strong or structured


def _error_reason(errors: list[object]) -> str:
    for entry in errors[:_MAX_ERRORS]:
        if not isinstance(entry, dict):
            continue
        message = entry.get("message")
        if isinstance(message, str) and message.strip():
            return _short(message, _MAX_REASON_CHARS)
    return ""


def _named_type(value: object) -> str | None:
    if not isinstance(value, dict):
        return None
    name = value.get("name")
    if isinstance(name, str) and name.strip():
        return _short(name, _MAX_NAME_CHARS)
    return None


def _short(value: str, limit: int) -> str:
    return " ".join(value.split())[:limit]


def _graphql_asset(
    detection: GraphqlDetection,
    introspection: IntrospectionResult | None,
) -> Asset | None:
    attributes: dict[str, object] = {
        "source": "fuzz.graphql",
        "method": "POST",
        "graphql": True,
        "detection": detection.evidence,
        "typename": detection.typename,
        "status_code": detection.status_code,
        "content_type": detection.content_type,
        "content_length": detection.length,
        "body_sha256": detection.digest,
        "seed": detection.seed,
        "final_url": detection.final_url,
        "redirects": len(detection.redirects),
        "elapsed_ms": round(detection.elapsed_ms, 2),
        "introspection": introspection.state if introspection is not None else "not_requested",
    }
    if introspection is not None:
        attributes["introspection_query_type"] = introspection.query_type
        attributes["introspection_mutation_type"] = introspection.mutation_type
        attributes["introspection_subscription_type"] = introspection.subscription_type
        attributes["introspection_types"] = introspection.type_count
        attributes["introspection_directives"] = introspection.directive_count
        attributes["introspection_types_truncated"] = introspection.types_truncated
        if introspection.type_names:
            attributes["introspection_type_names"] = list(introspection.type_names)
        if introspection.reason:
            attributes["introspection_reason"] = introspection.reason
    try:
        return Asset.create(
            AssetKind.ENDPOINT,
            f"POST {detection.url}",
            attributes=attributes,
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    detections: dict[str, GraphqlDetection],
    introspections: dict[str, IntrospectionResult],
) -> Finding:
    ordered = [detections[url] for url in sorted(detections)]
    enabled = sum(1 for value in introspections.values() if value.state == "enabled")
    disabled = sum(1 for value in introspections.values() if value.state == "disabled")
    detail = ""
    if introspections:
        detail = (
            f" Schema introspection succeeded for {enabled} endpoint(s) "
            f"and was refused for {disabled}."
        )
    return Finding(
        module="fuzz.graphql",
        type="fuzz.graphql",
        title="GraphQL endpoints detected",
        description=(
            f"{len(ordered)} in-scope endpoint(s) answered a read-only __typename query. "
            "No query field or mutation was invoked." + detail
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "endpoints": [
                {
                    "url": item.url,
                    "status_code": item.status_code,
                    "content_type": item.content_type,
                    "typename": item.typename,
                    "detection": item.evidence,
                    "introspection": (
                        introspections[item.url].state
                        if item.url in introspections
                        else "not_requested"
                    ),
                    "query_type": (
                        introspections[item.url].query_type if item.url in introspections else None
                    ),
                    "mutation_type": (
                        introspections[item.url].mutation_type
                        if item.url in introspections
                        else None
                    ),
                    "subscription_type": (
                        introspections[item.url].subscription_type
                        if item.url in introspections
                        else None
                    ),
                    "types": (
                        introspections[item.url].type_count if item.url in introspections else 0
                    ),
                }
                for item in ordered[:50]
            ],
            "introspection_enabled": enabled,
            "introspection_disabled": disabled,
        },
        tags=("fuzz", "graphql", "api"),
    )


__all__ = [
    "FuzzGraphqlModule",
    "GraphqlConfig",
    "GraphqlDetection",
    "IntrospectionResult",
    "parse_graphql_response",
    "parse_introspection_response",
]
