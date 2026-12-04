"""Public cloud bucket and container indicators for a target domain.

The module derives a bounded set of candidate bucket and container names from the
target domain and, when the operator explicitly opts in, performs one read-only
metadata request per candidate against the provider's public endpoint. It never
writes, lists object contents, downloads objects, or contacts the target.

Candidate generation is network-free. Verification is opt-in (``verify_public``)
and uses the provider transport's allowlisted, rate-limited, size-capped GET
probe. A public listing is reported as a potential exposure, not as proof that
the bucket belongs to the target: the name is a guess derived from the domain.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_domain
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_domain,
)
from reconforge.providers.http import ProviderProbe

_BUCKET_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{1,61}[a-z0-9])$")
_SUFFIXES: tuple[str, ...] = (
    "assets",
    "static",
    "media",
    "files",
    "data",
    "backup",
    "backups",
    "logs",
    "dev",
    "staging",
    "prod",
    "test",
    "uploads",
    "public",
    "cdn",
    "images",
    "docs",
    "archive",
)
_PROVIDER_HOSTS = {
    "aws": "s3.amazonaws.com",
    "gcs": "storage.googleapis.com",
    "azure": "blob.core.windows.net",
}


@dataclass(frozen=True, slots=True)
class BucketIntelConfig:
    """Bounds and opt-in controls for bucket indicators."""

    providers: tuple[str, ...] = ("aws", "gcs", "azure")
    extra_names: tuple[str, ...] = ()
    max_candidates: int = 40
    max_probes: int = 60
    verify_public: bool = False
    request_timeout_s: float = 5.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "providers", _normalize_providers(self.providers))
        object.__setattr__(self, "extra_names", _normalize_names(self.extra_names))
        if not 1 <= self.max_candidates <= 500:
            raise ValueError("max_candidates must be between 1 and 500")
        if not 1 <= self.max_probes <= 500:
            raise ValueError("max_probes must be between 1 and 500")
        if not isinstance(self.verify_public, bool):
            raise ValueError("verify_public must be a boolean")
        if not 0.5 <= self.request_timeout_s <= 30.0:
            raise ValueError("request_timeout_s must be between 0.5 and 30")


@dataclass(frozen=True, slots=True)
class _Resource:
    provider: str
    name: str
    host: str
    url: str
    allowed_host: str


@dataclass(frozen=True, slots=True)
class _Verified:
    resource: _Resource
    status: str
    status_code: int | None
    content_type: str | None


class BucketIntelModule(BaseModule[BucketIntelConfig]):
    name = "Public cloud bucket indicators"
    slug = "osint.buckets"
    description = "Derive and optionally verify public cloud bucket names for the target."
    category = ModuleCategory.OSINT
    config_type = BucketIntelConfig
    requires_network = False
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: BucketIntelConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        names = candidate_bucket_names(
            target,
            extra_names=config.extra_names,
            max_candidates=config.max_candidates,
        )
        resources = [
            resource for name in names for resource in _resources_for(name, config.providers)
        ]
        resources = resources[: config.max_candidates]

        notes: list[str] = []
        errors: list[ModuleError] = []
        verified: list[_Verified] = []
        if config.verify_public:
            if ctx.offline:
                notes.append("verification skipped because the scan is offline")
            elif ctx.providers is None:
                notes.append("verification skipped because no provider runtime is available")
            else:
                verified, errors = await _verify(
                    ctx,
                    resources,
                    max_probes=config.max_probes,
                    timeout_s=config.request_timeout_s,
                )
        else:
            notes.append(
                "candidate names were generated without verification; "
                "set verify_public to probe public metadata"
            )

        assets: dict[str, Asset] = {}
        findings: list[Finding] = []
        if verified:
            for item in verified:
                if item.status in {"public", "private"}:
                    asset = _asset(item)
                    if asset is not None:
                        assets[asset.dedupe_key] = asset
                findings.extend(_verified_findings(target, item))
        else:
            for resource in resources:
                asset = _candidate_asset(resource)
                if asset is not None:
                    assets[asset.dedupe_key] = asset
                findings.append(_candidate_finding(target, resource))

        metrics: dict[str, float] = {
            "names": len(names),
            "resources": len(resources),
            "probes": sum(1 for item in verified if item.status != "error"),
            "public": sum(1 for item in verified if item.status == "public"),
            "private": sum(1 for item in verified if item.status == "private"),
            "not_found": sum(1 for item in verified if item.status == "not_found"),
            "errors": len(errors),
        }
        if not names:
            notes.append("the target did not yield any valid bucket name candidates")
        if verified and not any(item.status == "public" for item in verified):
            notes.append("no candidate returned a public listing")
        if errors:
            notes.append("one or more metadata probes failed")

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics=metrics,
            notes=tuple(notes),
        )


def candidate_bucket_names(
    target: str,
    *,
    extra_names: tuple[str, ...] = (),
    max_candidates: int = 40,
) -> tuple[str, ...]:
    """Return a deterministic, bounded list of plausible bucket names."""

    domain = normalize_domain(target)
    base = domain.split(".", 1)[0]
    dashed = domain.replace(".", "-")
    names: list[str] = [base, dashed, f"{base}-com"]
    for suffix in _SUFFIXES:
        names.append(f"{base}-{suffix}")
        names.append(f"{dashed}-{suffix}")
    names.extend(extra_names)

    selected: list[str] = []
    seen: set[str] = set()
    for name in names:
        normalized = name.strip().casefold()
        if normalized in seen or not _valid_bucket_name(normalized):
            continue
        seen.add(normalized)
        selected.append(normalized)
        if len(selected) >= max_candidates:
            break
    return tuple(selected)


def _resources_for(name: str, providers: tuple[str, ...]) -> list[_Resource]:
    resources: list[_Resource] = []
    for provider in providers:
        if provider == "aws":
            host = f"{name}.s3.amazonaws.com"
            resources.append(_Resource(provider, name, host, f"https://{host}/", host))
        elif provider == "gcs":
            resources.append(
                _Resource(
                    provider,
                    name,
                    _PROVIDER_HOSTS["gcs"],
                    f"https://{_PROVIDER_HOSTS['gcs']}/{name}",
                    _PROVIDER_HOSTS["gcs"],
                )
            )
        elif provider == "azure":
            host = f"{name}.blob.core.windows.net"
            resources.append(
                _Resource(
                    provider,
                    name,
                    host,
                    f"https://{host}/?restype=container&comp=list",
                    host,
                )
            )
    return resources


async def _verify(
    ctx: ExecutionContext,
    resources: list[_Resource],
    *,
    max_probes: int,
    timeout_s: float,
) -> tuple[list[_Verified], list[ModuleError]]:
    if ctx.providers is None:  # pragma: no cover - guarded by the caller
        return [], []
    verified: list[_Verified] = []
    errors: list[ModuleError] = []
    for resource in resources[:max_probes]:
        ctx.check_cancelled()
        try:
            probe = await ctx.providers.http.probe_url(
                resource.url,
                allowed_hosts=frozenset({resource.allowed_host}),
                timeout_s=timeout_s,
                max_bytes=4096,
            )
        except ProviderError as exc:
            errors.append(module_error("osint.buckets", exc))
            verified.append(_Verified(resource, "error", None, None))
            continue
        verified.append(_classify(resource, probe))
    return verified, errors


def _classify(resource: _Resource, probe: ProviderProbe) -> _Verified:
    content_type = probe.headers.get("content-type")
    content_type_value = content_type if isinstance(content_type, str) else None
    if probe.status_code in {401, 403}:
        status = "private"
    elif probe.status_code == 404:
        status = "not_found"
    elif probe.status_code == 400:
        status = "invalid"
    elif 200 <= probe.status_code < 300:
        status = "public"
    else:
        status = "error"
    return _Verified(resource, status, probe.status_code, content_type_value)


def _candidate_asset(resource: _Resource) -> Asset | None:
    return _cloud_asset(
        resource,
        status="candidate",
        status_code=None,
        content_type=None,
    )


def _asset(item: _Verified) -> Asset | None:
    return _cloud_asset(
        item.resource,
        status=item.status,
        status_code=item.status_code,
        content_type=item.content_type,
    )


def _cloud_asset(
    resource: _Resource,
    *,
    status: str,
    status_code: int | None,
    content_type: str | None,
) -> Asset | None:
    attributes: dict[str, object] = {
        "source": "osint.buckets",
        "provider": resource.provider,
        "name": resource.name,
        "url": resource.url,
        "status": status,
        "verified": status != "candidate",
    }
    if status_code is not None:
        attributes["status_code"] = status_code
    if content_type:
        attributes["content_type"] = content_type
    try:
        return Asset.create(
            AssetKind.CLOUD_RESOURCE,
            resource.host,
            in_scope=False,
            attributes=attributes,
        )
    except ValidationError:
        return None


def _candidate_finding(target: str, resource: _Resource) -> Finding:
    return Finding(
        module="osint.buckets",
        type="osint.bucket_candidate",
        title="Potential public cloud bucket name",
        description=(
            f"{resource.name} is a plausible {resource.provider} bucket or container "
            f"name derived from {target}. It has not been verified."
        ),
        severity=Severity.INFO,
        confidence=Confidence.LOW,
        asset_key=resource.url,
        evidence={
            "provider": resource.provider,
            "name": resource.name,
            "url": resource.url,
            "status": "candidate",
        },
        references=_provider_references(resource.provider),
        tags=("osint", "cloud", "bucket", "candidate"),
    )


def _verified_findings(target: str, item: _Verified) -> list[Finding]:
    if item.status == "public":
        return [
            Finding(
                module="osint.buckets",
                type="osint.bucket_public",
                title="Public cloud bucket listing responded",
                description=(
                    f"{item.resource.provider} returned a public response for "
                    f"{item.resource.name}, a bucket name derived from {target}. "
                    "The name is a guess; confirm ownership before acting."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                asset_key=item.resource.url,
                evidence={
                    "provider": item.resource.provider,
                    "name": item.resource.name,
                    "url": item.resource.url,
                    "status": item.status,
                    "status_code": item.status_code,
                    "content_type": item.content_type,
                },
                references=_provider_references(item.resource.provider),
                tags=("osint", "cloud", "bucket", "public"),
            )
        ]
    if item.status == "private":
        return [
            Finding(
                module="osint.buckets",
                type="osint.bucket_private",
                title="Cloud bucket name exists but is not public",
                description=(
                    f"{item.resource.provider} refused anonymous access to "
                    f"{item.resource.name}, which suggests the name exists but is "
                    "not publicly listable."
                ),
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                asset_key=item.resource.url,
                evidence={
                    "provider": item.resource.provider,
                    "name": item.resource.name,
                    "url": item.resource.url,
                    "status": item.status,
                    "status_code": item.status_code,
                },
                references=_provider_references(item.resource.provider),
                tags=("osint", "cloud", "bucket", "private"),
            )
        ]
    return []


def _provider_references(provider: str) -> tuple[str, ...]:
    references = {
        "aws": (
            "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
        ),
        "gcs": ("https://cloud.google.com/storage/docs/access-control",),
        "azure": (
            "https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-configure",
        ),
    }
    return references.get(provider, ())


def _valid_bucket_name(name: str) -> bool:
    if not _BUCKET_RE.match(name):
        return False
    return not (".." in name or "--" in name)


def _normalize_providers(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError("providers must be a list of provider names")
    selected: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("providers must contain strings")
        provider = item.strip().casefold()
        if provider not in _PROVIDER_HOSTS:
            raise ValueError(f"unsupported cloud provider: {item!r}")
        if provider not in selected:
            selected.append(provider)
    if not selected:
        raise ValueError("providers must contain at least one provider")
    return tuple(selected)


def _normalize_names(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError("extra_names must be a list of strings")
    names: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("extra_names must contain non-empty strings")
        names.append(item.strip().casefold())
    return tuple(names)


__all__ = ["BucketIntelConfig", "BucketIntelModule", "candidate_bucket_names"]
