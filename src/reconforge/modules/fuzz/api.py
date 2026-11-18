"""Bounded OpenAPI and Swagger document discovery.

The module probes a small set of well-known documentation paths under the
in-scope web seeds discovered earlier, rejects soft-404 responses through the
same baseline calibration used by the other fuzz modules, and parses only
documents that declare an OpenAPI or Swagger version. Declared endpoints are
recorded as ``endpoint`` assets; the module never sends a request to them.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import yaml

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
    fallback_seed_directories,
    load_api_wordlist,
    probe_targets,
    seed_directories,
)
from reconforge.modules.passive._shared import build_result, require_target

_API_METHODS = frozenset({"GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE"})
_MAX_PATH_CHARS = 512
_MAX_BASE_CHARS = 256
_MAX_TITLE_CHARS = 200
_MAX_DOCUMENT_PATHS = 2000


@dataclass(frozen=True, slots=True)
class ApiConfig:
    """Wordlist, candidate, document, endpoint, and request bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    max_candidates: int = 100
    max_seeds: int = 3
    max_endpoints: int = 250
    concurrency: int = 5
    baseline_samples: int = 3
    similarity_threshold: float = 0.95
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
        if not 1 <= self.max_candidates <= 20_000:
            raise ValueError("max_candidates must be between 1 and 20000")
        if not 1 <= self.max_seeds <= 20:
            raise ValueError("max_seeds must be between 1 and 20")
        if not 1 <= self.max_endpoints <= 10_000:
            raise ValueError("max_endpoints must be between 1 and 10000")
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
        if not 4096 <= self.max_document_bytes <= 4 * 1024 * 1024:
            raise ValueError("max_document_bytes must be between 4096 and 4194304")


@dataclass(frozen=True, slots=True)
class ApiDocument:
    """The parts of a parsed OpenAPI or Swagger document this module uses."""

    kind: str
    version: str
    title: str
    base_path: str
    endpoints: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class _DocumentHit:
    hit: ProbeHit
    document: ApiDocument


class FuzzApiModule(BaseModule[ApiConfig]):
    name = "API document discovery"
    slug = "fuzz.api"
    description = "Detect and parse in-scope OpenAPI and Swagger documents."
    category = ModuleCategory.FUZZ
    config_type = ApiConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: ApiConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which API discovery requires",
            )

        words = await load_api_wordlist(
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
                note="the configured wordlist produced no usable API document paths",
            )

        seeds, url_assets = seed_directories(ctx, target, config.max_seeds)
        if seeds:
            notes = [f"probing API documents under {len(seeds)} in-scope seed(s)"]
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
                    note="no in-scope web seed was available for API discovery",
                )
            notes = ["no URL assets were available; probing the target root for API documents"]

        targets = tuple((seed, word) for seed in seeds for word in words)
        truncated = len(targets) > config.max_candidates
        targets = targets[: config.max_candidates]
        if not targets:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="no API document candidate could be derived from the configured inputs",
            )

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
            capture_body=config.max_document_bytes,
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
                    "API discovery needs one to reject soft-404 pages"
                ),
            )

        documents: list[_DocumentHit] = []
        seen_documents: set[str] = set()
        invalid = 0
        oversized = 0
        for hit in outcome.hits:
            if hit.url in seen_documents:
                continue
            if hit.full_length > config.max_document_bytes:
                oversized += 1
                continue
            document = parse_api_document(hit.body, hit.content_type)
            if document is None:
                invalid += 1
                continue
            seen_documents.add(hit.url)
            documents.append(_DocumentHit(hit=hit, document=document))

        assets: dict[str, Asset] = {}
        endpoint_count = 0
        skipped_endpoints = 0
        endpoints_truncated = False
        for item in documents:
            document_asset = _document_asset(item)
            if document_asset is not None:
                assets[document_asset.dedupe_key] = document_asset
            for method, path in item.document.endpoints:
                if endpoint_count >= config.max_endpoints:
                    endpoints_truncated = True
                    break
                url = endpoint_url(item.hit.url, item.document.base_path, path)
                if url is None:
                    continue
                if not ctx.scope.matcher.check_url(url, "GET").allowed:
                    skipped_endpoints += 1
                    continue
                endpoint_asset = _endpoint_asset(
                    url=url,
                    method=method,
                    document_url=item.hit.url,
                    document=item.document,
                    path=path,
                )
                if endpoint_asset is not None:
                    assets[endpoint_asset.dedupe_key] = endpoint_asset
                    endpoint_count += 1
            if endpoints_truncated:
                break

        if outcome.soft_404:
            notes.append(
                f"{outcome.soft_404} candidate(s) matched the calibrated soft-404 baseline"
            )
        if outcome.not_found:
            notes.append(f"{outcome.not_found} candidate(s) returned a non-interesting status")
        if invalid:
            notes.append(f"{invalid} response(s) did not parse as an API document")
        if oversized:
            notes.append(f"{oversized} response(s) exceeded the document size limit")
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
        if skipped_endpoints:
            notes.append(f"{skipped_endpoints} declared endpoint(s) were outside scope")
        if truncated or endpoints_truncated:
            notes.append("candidate or endpoint generation stopped at the configured limit")

        findings: list[Finding] = []
        if documents:
            findings.append(_summary_finding(target, documents, endpoint_count))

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
                "baseline_failures": outcome.baseline_failures,
                "candidates": len(targets),
                "requests": outcome.requests,
                "documents": len(documents),
                "endpoints": endpoint_count,
                "soft_404": outcome.soft_404,
                "not_found": outcome.not_found,
                "invalid": invalid,
                "oversized": oversized,
                "failed": outcome.failed,
                "skipped_seeds": outcome.skipped_seeds,
                "skipped_endpoints": skipped_endpoints,
                "errors": len(outcome.errors),
                "truncated": float(truncated or endpoints_truncated),
            },
            notes=tuple(notes),
        )


def parse_api_document(content: bytes, content_type: str) -> ApiDocument | None:
    """Parse an OpenAPI or Swagger document, or return ``None``.

    Only documents that declare an ``openapi`` or ``swagger`` version and carry
    a ``paths`` mapping are accepted. Parsing is bounded by the caller's
    document size limit.
    """

    if not content:
        return None
    payload = _decode_document(content, content_type)
    if not isinstance(payload, dict):
        return None

    openapi = payload.get("openapi")
    swagger = payload.get("swagger")
    if isinstance(openapi, str) and openapi.strip():
        kind = "openapi"
        version = _short_text(openapi, 32)
    elif isinstance(swagger, str) and swagger.strip():
        kind = "swagger"
        version = _short_text(swagger, 32)
    else:
        return None

    paths = payload.get("paths")
    if not isinstance(paths, dict):
        return None

    title = ""
    info = payload.get("info")
    if isinstance(info, dict):
        raw_title = info.get("title")
        if isinstance(raw_title, str):
            title = _short_text(raw_title, _MAX_TITLE_CHARS)

    base_path = _base_path(payload, kind)

    endpoints: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_path, operations in paths.items():
        if not isinstance(raw_path, str) or not isinstance(operations, dict):
            continue
        path = _normalize_api_path(raw_path)
        if path is None:
            continue
        for raw_method in operations:
            if not isinstance(raw_method, str):
                continue
            method = raw_method.strip().upper()
            if method not in _API_METHODS:
                continue
            key = (method, path)
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(key)
            if len(endpoints) >= _MAX_DOCUMENT_PATHS:
                return ApiDocument(kind, version, title, base_path, tuple(endpoints))

    return ApiDocument(kind, version, title, base_path, tuple(endpoints))


def endpoint_url(document_url: str, base_path: str, path: str) -> str | None:
    """Join a declared path to the document origin, or return ``None``."""

    parsed = urlsplit(document_url)
    if not parsed.scheme or not parsed.netloc:
        return None
    origin = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    joined = f"{base_path}{path}" if base_path else path
    try:
        return normalize_url(f"{origin}{joined}")
    except ValidationError:
        return None


def _decode_document(content: bytes, content_type: str) -> object | None:
    try:
        text = content.decode("utf-8")
    except UnicodeError:
        return None
    media_type = content_type.split(";", 1)[0].strip().casefold()
    if text.lstrip().startswith(("{", "[")):
        return _load_json(text)
    if "yaml" in media_type or "yml" in media_type:
        return _load_yaml(text)
    payload = _load_json(text)
    if payload is not None:
        return payload
    return _load_yaml(text)


def _load_json(text: str) -> object | None:
    try:
        payload: object = json.loads(text)
    except (json.JSONDecodeError, RecursionError, ValueError):
        return None
    return payload


def _load_yaml(text: str) -> object | None:
    try:
        payload: object = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError, TypeError, ValueError):
        return None
    return payload


def _short_text(value: str, limit: int) -> str:
    return " ".join(value.split())[:limit]


def _base_path(payload: dict[object, object], kind: str) -> str:
    if kind == "openapi":
        servers = payload.get("servers")
        if isinstance(servers, list):
            for server in servers:
                if not isinstance(server, dict):
                    continue
                url = server.get("url")
                if isinstance(url, str):
                    candidate = _relative_base(url)
                    if candidate:
                        return candidate
        return ""
    return _relative_base(payload.get("basePath"))


def _relative_base(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text.startswith("/") or text.startswith("//"):
        return ""
    text = text.split("?", 1)[0].split("#", 1)[0]
    if len(text) > _MAX_BASE_CHARS or "\\" in text:
        return ""
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        return ""
    if any(segment in {".", ".."} for segment in text.split("/")):
        return ""
    return re.sub(r"/+", "/", text).rstrip("/")


def _normalize_api_path(value: str) -> str | None:
    text = value.strip()
    if not text.startswith("/") or len(text) > _MAX_PATH_CHARS:
        return None
    if "\\" in text or "?" in text or "#" in text:
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        return None
    if any(segment in {".", ".."} for segment in text.split("/")):
        return None
    return re.sub(r"/+", "/", text)


def _document_asset(item: _DocumentHit) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.URL,
            item.hit.url,
            attributes={
                "source": "fuzz.api",
                "document_kind": item.document.kind,
                "document_version": item.document.version,
                "title": item.document.title,
                "endpoint_count": len(item.document.endpoints),
                "status_code": item.hit.status_code,
                "content_type": item.hit.content_type,
                "content_length": item.hit.full_length,
                "body_sha256": item.hit.digest,
                "seed": item.hit.seed,
                "final_url": item.hit.final_url,
                "redirects": len(item.hit.redirects),
                "elapsed_ms": round(item.hit.elapsed_ms, 2),
            },
        )
    except ValidationError:
        return None


def _endpoint_asset(
    *,
    url: str,
    method: str,
    document_url: str,
    document: ApiDocument,
    path: str,
) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.ENDPOINT,
            f"{method} {url}",
            attributes={
                "source": "fuzz.api",
                "document_url": document_url,
                "document_kind": document.kind,
                "document_version": document.version,
                "method": method,
                "path": path,
                "base_path": document.base_path,
                "declared": True,
            },
        )
    except ValidationError:
        return None


def _summary_finding(
    target: str,
    documents: list[_DocumentHit],
    endpoint_count: int,
) -> Finding:
    ordered = sorted(documents, key=lambda item: item.hit.url)
    total = sum(len(item.document.endpoints) for item in documents)
    return Finding(
        module="fuzz.api",
        type="fuzz.api",
        title="Exposed API documentation",
        description=(
            f"{len(documents)} API document(s) declared {total} endpoint(s); "
            f"{endpoint_count} in-scope endpoint(s) were recorded. No endpoint was requested."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={
            "documents": [
                {
                    "url": item.hit.url,
                    "kind": item.document.kind,
                    "version": item.document.version,
                    "title": item.document.title,
                    "endpoints": len(item.document.endpoints),
                    "final_url": item.hit.final_url,
                    "redirects": len(item.hit.redirects),
                }
                for item in ordered[:20]
            ],
            "endpoint_count": endpoint_count,
        },
        tags=("fuzz", "api", "schema"),
    )


__all__ = [
    "ApiConfig",
    "ApiDocument",
    "FuzzApiModule",
    "endpoint_url",
    "parse_api_document",
]
