"""CVE intelligence for detected technologies, backed by the NVD API 2.0.

The module never contacts the scan target and never executes an exploit. It
looks up explicit CVE identifiers or correlates the versioned technologies that
`active.tech` discovered with NVD's public CPE data. A correlation is a lead for
review: the module requires a vulnerable CPE match for the requested vendor and
product, scores the result conservatively, and records the evidence that produced
it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError, ProviderRateLimited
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
from reconforge.providers.nvd import (
    CveRecord,
    NvdProvider,
    match_quality,
    parse_cpe,
    valid_cpe_query,
)

_NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
_NVD_API_DOCS = "https://nvd.nist.gov/developers/vulnerabilities"
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,4}$")
_MAX_EXPLICIT_CVES = 50
_MAX_EXPLICIT_CPES = 20
# Curated snapshot of vendor:product CPE names for the signatures `active.tech`
# emits. NVD CPE names drift (nginx moved to the f5 vendor), so this table is
# intentionally small and reviewed rather than inferred at runtime.
_TECHNOLOGY_CPE: dict[str, tuple[str, str]] = {
    "nginx": ("f5", "nginx"),
    "apache http server": ("apache", "http_server"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "php": ("php", "php"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "jquery": ("jquery", "jquery"),
    "angular": ("google", "angular"),
    "react": ("facebook", "react"),
    "vue.js": ("vuejs", "vue.js"),
    "bootstrap": ("getbootstrap", "bootstrap"),
    "openresty": ("openresty", "openresty"),
    "caddy": ("caddyserver", "caddy"),
    "gunicorn": ("gunicorn", "gunicorn"),
    "uvicorn": ("encode", "uvicorn"),
    "express": ("expressjs", "express"),
    "next.js": ("vercel", "next.js"),
    "nuxt": ("nuxt", "nuxt"),
    "envoy": ("envoyproxy", "envoy"),
    "varnish": ("varnish-cache", "varnish"),
}
_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "none": Severity.INFO,
}
_QUALITY_RANK = {"explicit": 0, "product": 1, "range": 2, "exact": 3}
_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True, slots=True)
class VulnCveConfig:
    """Bound which identifiers, products, and CVEs are requested and reported."""

    cve_ids: tuple[str, ...] = ()
    cpes: tuple[str, ...] = ()
    match_technologies: bool = True
    max_technologies: int = 10
    max_versions_per_technology: int = 2
    max_cpes: int = 20
    max_cves_per_technology: int = 10
    max_cves: int = 50
    include_rejected: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "cve_ids", _validated_cve_ids(self.cve_ids))
        object.__setattr__(self, "cpes", _validated_cpes(self.cpes))
        if not isinstance(self.match_technologies, bool):
            raise ValueError("match_technologies must be a boolean")
        if not isinstance(self.include_rejected, bool):
            raise ValueError("include_rejected must be a boolean")
        if not 1 <= self.max_technologies <= 50:
            raise ValueError("max_technologies must be between 1 and 50")
        if not 1 <= self.max_versions_per_technology <= 5:
            raise ValueError("max_versions_per_technology must be between 1 and 5")
        if not 1 <= self.max_cpes <= 100:
            raise ValueError("max_cpes must be between 1 and 100")
        if not 1 <= self.max_cves_per_technology <= 50:
            raise ValueError("max_cves_per_technology must be between 1 and 50")
        if not 1 <= self.max_cves <= 200:
            raise ValueError("max_cves must be between 1 and 200")


@dataclass(frozen=True, slots=True)
class _CpeQuery:
    cpe: str
    vendor: str
    product: str
    version: str | None
    technology: str | None = None
    explicit: bool = False


@dataclass(slots=True)
class _QueryStats:
    technologies: int = 0
    unmapped: int = 0
    unversioned: int = 0
    truncated: bool = False


@dataclass(slots=True)
class _Correlation:
    record: CveRecord
    quality: str
    technologies: set[str] = field(default_factory=set)
    versions: set[str] = field(default_factory=set)
    cpes: set[str] = field(default_factory=set)
    explicit: bool = False


class VulnCveModule(BaseModule[VulnCveConfig]):
    name = "NVD CVE intelligence"
    slug = "vuln.cve"
    description = "Look up CVEs and correlate versioned technologies through the NVD API."
    category = ModuleCategory.VULN
    config_type = VulnCveConfig
    requires_network = True
    requires_authorization = False
    dependencies = ("active.tech",)

    async def run(self, ctx: ExecutionContext, config: VulnCveConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if ctx.providers is None or not ctx.providers.enabled("nvd"):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="nvd provider is unavailable or disabled",
            )

        queries, stats = _build_queries(ctx, config)
        if not config.cve_ids and not queries:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "no CVE identifiers, CPEs, or versioned technologies were available; "
                    "run active.tech first or set cve_ids/cpes"
                ),
            )

        ctx.check_cancelled()
        provider = NvdProvider(ctx.providers)
        correlations: dict[str, _Correlation] = {}
        errors: list[ModuleError] = []
        notes: list[str] = []
        attempts = 0
        failures = 0
        records = 0
        unmatched = 0
        missing = 0
        truncated_results = 0
        rate_limited = False

        for cve_id in config.cve_ids:
            ctx.check_cancelled()
            attempts += 1
            try:
                record = await provider.lookup_cve(cve_id)
            except ProviderRateLimited as exc:
                errors.append(module_error(self.slug, exc))
                rate_limited = True
                break
            except ProviderError as exc:
                errors.append(module_error(self.slug, exc))
                failures += 1
                continue
            if record is None:
                missing += 1
                continue
            records += 1
            _merge(correlations, record, "explicit", explicit=True)

        for query in queries:
            if rate_limited:
                break
            ctx.check_cancelled()
            attempts += 1
            try:
                result = await provider.search_cpe(
                    query.cpe,
                    max_results=config.max_cves_per_technology,
                )
            except ProviderRateLimited as exc:
                errors.append(module_error(self.slug, exc))
                rate_limited = True
                break
            except ProviderError as exc:
                errors.append(module_error(self.slug, exc))
                failures += 1
                continue
            records += len(result.cves)
            if result.total_results > len(result.cves):
                truncated_results += 1
            matched = False
            for record in result.cves:
                quality = _quality(record, query)
                if quality is None:
                    continue
                matched = True
                _merge(
                    correlations,
                    record,
                    quality,
                    technology=query.technology,
                    version=query.version,
                    cpe=query.cpe,
                    explicit=query.explicit,
                )
            if not matched:
                unmatched += 1

        selected = [
            correlation
            for correlation in correlations.values()
            if config.include_rejected or not correlation.record.rejected
        ]
        rejected = len(correlations) - len(selected)
        selected.sort(
            key=lambda correlation: (
                -_SEVERITY_RANK[_severity(correlation.record)],
                correlation.record.cve_id,
            )
        )
        truncated = len(selected) > config.max_cves
        selected = selected[: config.max_cves]

        assets: dict[str, Asset] = {}
        findings: list[Finding] = []
        kev = 0
        for correlation in selected:
            record = correlation.record
            if record.cisa_kev:
                kev += 1
            detail_url = f"{_NVD_DETAIL_URL}{record.cve_id}"
            asset = url_asset(
                ctx,
                detail_url,
                attributes={
                    "source": self.slug,
                    "provider": "nvd",
                    "cve_id": record.cve_id,
                    "cvss_score": record.cvss_score,
                    "cvss_severity": record.cvss_severity,
                    "cisa_kev": record.cisa_kev,
                    "technologies": sorted(correlation.technologies),
                    "versions": sorted(correlation.versions),
                },
            )
            if asset is not None:
                assets[asset.dedupe_key] = asset
            findings.append(
                _finding(
                    correlation,
                    detail_url=detail_url,
                    asset_key=asset.value if asset is not None else detail_url,
                )
            )

        if rate_limited:
            notes.append(
                "NVD rate limit reached; configure providers.nvd.token_env for a higher quota"
            )
        elif ctx.providers.secret("nvd") is None:
            notes.append(
                "no NVD API key configured; anonymous requests are paced at one every 6 seconds"
            )
        if stats.unmapped:
            notes.append(f"{stats.unmapped} detected technolog(ies) have no curated CPE mapping")
        if stats.unversioned:
            notes.append(f"{stats.unversioned} detected technolog(ies) had no usable version")
        if missing:
            notes.append(f"{missing} requested CVE identifier(s) were not found")
        if unmatched:
            notes.append(
                f"{unmatched} CPE query(ies) returned no vulnerable match for the requested product"
            )
        if rejected:
            notes.append(f"{rejected} rejected CVE record(s) were excluded")
        if truncated or stats.truncated or truncated_results:
            notes.append("results were truncated to the configured caps")
        if kev:
            notes.append(f"{kev} reported CVE(s) are listed in CISA KEV")
        if not selected:
            notes.append("NVD returned no CVE matching the requested identifiers or products")

        metrics = {
            "cve_ids": len(config.cve_ids),
            "cpe_queries": len(queries),
            "technologies": stats.technologies,
            "records": records,
            "reported": len(selected),
            "rejected": rejected,
            "kev": kev,
            "unmatched": unmatched,
            "missing": missing,
            "attempts": attempts,
            "failed": failures,
            "errors": len(errors),
            "rate_limited": float(rate_limited),
            "truncated": float(truncated or stats.truncated),
        }
        if not selected and errors and not rate_limited:
            return ModuleResult.failed(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=tuple(errors),
                metrics=metrics,
                notes=tuple(notes),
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
            metrics=metrics,
            notes=tuple(notes),
        )


def _build_queries(
    ctx: ExecutionContext,
    config: VulnCveConfig,
) -> tuple[list[_CpeQuery], _QueryStats]:
    stats = _QueryStats()
    queries: list[_CpeQuery] = []
    for cpe in config.cpes:
        parsed = parse_cpe(cpe)
        if parsed is None:  # pragma: no cover - config validation rejects these
            continue
        _, vendor, product, version = parsed
        queries.append(
            _CpeQuery(
                cpe=cpe,
                vendor=vendor,
                product=product,
                version=None if version in {"*", "-"} else version,
                explicit=True,
            )
        )
    if len(queries) > config.max_cpes:
        queries = queries[: config.max_cpes]
        stats.truncated = True

    if not config.match_technologies:
        return queries, stats

    technologies = sorted(
        (asset for asset in ctx.known_assets if asset.kind is AssetKind.TECHNOLOGY),
        key=lambda asset: asset.normalized.casefold(),
    )
    stats.technologies = len(technologies)
    for asset in technologies[: config.max_technologies]:
        mapping = _TECHNOLOGY_CPE.get(asset.value.casefold())
        if mapping is None:
            stats.unmapped += 1
            continue
        versions = _asset_versions(asset, config.max_versions_per_technology)
        if not versions:
            stats.unversioned += 1
            continue
        vendor, product = mapping
        for version in versions:
            if len(queries) >= config.max_cpes:
                stats.truncated = True
                break
            queries.append(
                _CpeQuery(
                    cpe=f"cpe:2.3:a:{vendor}:{product}:{version}",
                    vendor=vendor,
                    product=product,
                    version=version,
                    technology=asset.value,
                )
            )
    return queries, stats


def _asset_versions(asset: Asset, limit: int) -> list[str]:
    raw = asset.attributes.get("versions")
    if not isinstance(raw, list):
        return []
    versions: list[str] = []
    for value in raw:
        if not isinstance(value, str):
            continue
        version = value.strip()
        if not _VERSION_RE.match(version) or version in versions:
            continue
        versions.append(version)
        if len(versions) >= limit:
            break
    return sorted(versions)


def _quality(record: CveRecord, query: _CpeQuery) -> str | None:
    best: str | None = None
    for match in record.cpe_matches:
        quality = match_quality(
            match,
            vendor=query.vendor,
            product=query.product,
            version=query.version,
        )
        if quality is None:
            continue
        if best is None or _QUALITY_RANK[quality] > _QUALITY_RANK[best]:
            best = quality
    return best


def _merge(
    correlations: dict[str, _Correlation],
    record: CveRecord,
    quality: str,
    *,
    technology: str | None = None,
    version: str | None = None,
    cpe: str | None = None,
    explicit: bool = False,
) -> None:
    correlation = correlations.get(record.cve_id)
    if correlation is None:
        correlation = _Correlation(record=record, quality=quality)
        correlations[record.cve_id] = correlation
    elif _QUALITY_RANK[quality] > _QUALITY_RANK[correlation.quality]:
        correlation.quality = quality
    if technology is not None:
        correlation.technologies.add(technology)
    if version is not None:
        correlation.versions.add(version)
    if cpe is not None:
        correlation.cpes.add(cpe)
    correlation.explicit = correlation.explicit or explicit


def _finding(correlation: _Correlation, *, detail_url: str, asset_key: str) -> Finding:
    record = correlation.record
    label = _label(correlation)
    if correlation.technologies or correlation.cpes:
        title = f"{record.cve_id} matches {label}"
    else:
        title = f"{record.cve_id} was retrieved from NVD"

    references = [detail_url, _NVD_API_DOCS]
    for reference in record.references[:5]:
        if reference.url not in references:
            references.append(reference.url)

    evidence: dict[str, object] = {
        "provider": "nvd",
        "cve_id": record.cve_id,
        "vuln_status": record.vuln_status,
        "published": record.published,
        "last_modified": record.last_modified,
        "cvss": {
            "version": record.cvss_version,
            "score": record.cvss_score,
            "severity": record.cvss_severity,
            "vector": record.cvss_vector,
        },
        "cwe_ids": list(record.cwe_ids),
        "cisa_kev": record.cisa_kev,
        "match": {
            "type": correlation.quality,
            "technologies": sorted(correlation.technologies),
            "versions": sorted(correlation.versions),
            "cpes": sorted(correlation.cpes),
            "explicit": correlation.explicit,
        },
        "references": [reference.url for reference in record.references[:10]],
    }
    if record.cisa_kev:
        evidence["cisa"] = {
            "exploit_add": record.cisa_exploit_add,
            "action_due": record.cisa_action_due,
            "required_action": record.cisa_required_action,
            "vulnerability_name": record.cisa_vulnerability_name,
        }

    tags = ["vuln", "cve", "nvd", "third-party"]
    if record.cisa_kev:
        tags.append("cisa-kev")
    if correlation.explicit:
        tags.append("explicit")

    return Finding(
        module="vuln.cve",
        type="vuln.cve_match",
        title=title,
        description=record.description
        or f"{record.cve_id} is recorded in the National Vulnerability Database.",
        severity=_severity(record),
        confidence=(
            Confidence.MEDIUM if correlation.quality in {"exact", "range"} else Confidence.LOW
        ),
        asset_key=asset_key,
        evidence=evidence,
        references=tuple(references),
        tags=tuple(tags),
    )


def _label(correlation: _Correlation) -> str:
    if correlation.technologies:
        technology = sorted(correlation.technologies)[0]
        versions = sorted(correlation.versions)
        return f"{technology} {', '.join(versions)}" if versions else technology
    cpes = sorted(correlation.cpes)
    return cpes[0] if cpes else "the requested product"


def _severity(record: CveRecord) -> Severity:
    if record.rejected:
        return Severity.INFO
    severity = _SEVERITY.get((record.cvss_severity or "").casefold())
    if severity is not None:
        return severity
    score = record.cvss_score
    if score is None:
        return Severity.INFO
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


def _validated_cve_ids(value: object) -> tuple[str, ...]:
    if not isinstance(value, list | tuple):
        raise ValueError("cve_ids must be a list of CVE identifiers")
    if len(value) > _MAX_EXPLICIT_CVES:
        raise ValueError(f"cve_ids must contain at most {_MAX_EXPLICIT_CVES} entries")
    identifiers: list[str] = []
    for entry in value:
        if not isinstance(entry, str):
            raise ValueError("cve_ids must contain strings")
        candidate = entry.strip().upper()
        if not _CVE_ID_RE.match(candidate):
            raise ValueError(f"invalid CVE identifier: {entry!r}")
        if candidate not in identifiers:
            identifiers.append(candidate)
    return tuple(identifiers)


def _validated_cpes(value: object) -> tuple[str, ...]:
    if not isinstance(value, list | tuple):
        raise ValueError("cpes must be a list of CPE 2.3 prefixes")
    if len(value) > _MAX_EXPLICIT_CPES:
        raise ValueError(f"cpes must contain at most {_MAX_EXPLICIT_CPES} entries")
    cpes: list[str] = []
    for entry in value:
        if not isinstance(entry, str):
            raise ValueError("cpes must contain strings")
        candidate = entry.strip()
        if not valid_cpe_query(candidate):
            raise ValueError(f"invalid CPE 2.3 prefix: {entry!r}")
        if candidate not in cpes:
            cpes.append(candidate)
    return tuple(cpes)


__all__ = ["VulnCveConfig", "VulnCveModule"]
