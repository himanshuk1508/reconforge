"""Bounded virtual-host discovery through the Host header.

The module connects only to addresses the target actually resolves to and varies
the ``Host`` header. The logical target URL stays authoritative for scope checks,
rate limiting, and TLS SNI, while each connection is pinned to a validated
address. A stable baseline with the real Host plus one random control Host keeps
default pages from masquerading as virtual hosts.
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError, ScopeViolation, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.active._shared import HOST_KINDS, authority
from reconforge.modules.base import BaseModule
from reconforge.modules.fuzz._shared import (
    ResponseProfile,
    is_interesting_status,
    is_soft_response,
    is_stable_baseline,
    load_vhost_wordlist,
    normalize_schemes,
    normalize_vhost,
    profile_response,
)
from reconforge.modules.passive._shared import build_result, module_error, require_target
from reconforge.net.client import HttpResult

_SENSITIVE_LABELS = frozenset(
    {
        "admin",
        "administrator",
        "auth",
        "billing",
        "ci",
        "dashboard",
        "dev",
        "development",
        "git",
        "gitlab",
        "grafana",
        "internal",
        "intranet",
        "jenkins",
        "kibana",
        "lab",
        "legacy",
        "payments",
        "portal",
        "preprod",
        "qa",
        "remote",
        "sso",
        "stage",
        "staging",
        "test",
        "uat",
        "vpn",
    }
)


@dataclass(frozen=True, slots=True)
class VhostConfig:
    """Wordlist, scheme, candidate, and request bounds."""

    wordlist: str | None = None
    include_bundled: bool = True
    schemes: tuple[str, ...] = ("https", "http")
    max_candidates: int = 100
    concurrency: int = 5
    baseline_samples: int = 2
    similarity_threshold: float = 0.95
    max_body_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        if self.wordlist is not None and not isinstance(self.wordlist, str):
            raise ValueError("wordlist must be a path string or null")
        if not isinstance(self.include_bundled, bool):
            raise ValueError("include_bundled must be a boolean")
        if not (self.include_bundled or self.wordlist):
            raise ValueError("either enable the bundled wordlist or provide a wordlist path")
        object.__setattr__(self, "schemes", normalize_schemes(self.schemes))
        if not 1 <= self.max_candidates <= 20_000:
            raise ValueError("max_candidates must be between 1 and 20000")
        if not 1 <= self.concurrency <= 25:
            raise ValueError("concurrency must be between 1 and 25")
        if not 2 <= self.baseline_samples <= 5:
            raise ValueError("baseline_samples must be between 2 and 5")
        if not 0.5 <= self.similarity_threshold <= 1.0:
            raise ValueError("similarity_threshold must be between 0.5 and 1.0")
        if not 4096 <= self.max_body_bytes <= 1024 * 1024:
            raise ValueError("max_body_bytes must be between 4096 and 1048576")


@dataclass(frozen=True, slots=True)
class _Base:
    """One validated scheme, logical URL, and pinned address."""

    scheme: str
    url: str
    address: str


@dataclass(frozen=True, slots=True)
class _VhostHit:
    """One candidate Host header that answered outside the calibration."""

    host: str
    scheme: str
    base_url: str
    address: str
    status_code: int
    content_type: str
    length: int
    digest: str
    final_url: str
    redirects: tuple[str, ...]
    elapsed_ms: float


class FuzzVhostsModule(BaseModule[VhostConfig]):
    name = "Virtual-host discovery"
    slug = "fuzz.vhosts"
    description = "Detect in-scope virtual hosts by varying the Host header."
    category = ModuleCategory.FUZZ
    config_type = VhostConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx: ExecutionContext, config: VhostConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        if "GET" not in ctx.scope.spec.allow_methods:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow GET, which virtual-host discovery requires",
            )

        schemes = tuple(
            scheme for scheme in config.schemes if scheme in ctx.scope.spec.allow_schemes
        )
        if not schemes:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="the scope file does not allow any configured HTTP scheme",
            )

        words = await load_vhost_wordlist(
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
                note="the configured wordlist produced no usable virtual-host labels",
            )

        known = _known_hosts(ctx, target, config.max_candidates)
        candidates, truncated = vhost_candidates(
            target,
            known,
            words,
            config.max_candidates,
        )
        if not candidates:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "no usable virtual-host candidate remained; bare labels need a domain "
                    "target and the wordlist contained none"
                ),
            )

        allowed: list[str] = []
        skipped_candidates = 0
        for candidate in candidates:
            if ctx.scope.matcher.check_host(candidate).allowed:
                allowed.append(candidate)
            else:
                skipped_candidates += 1
        if not allowed:
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="every virtual-host candidate was outside the authorized scope",
            )

        ctx.check_cancelled()
        bases: list[_Base] = []
        errors: list[ModuleError] = []
        denied_schemes = 0
        for scheme in schemes:
            base_url = f"{scheme}://{authority(target)}/"
            try:
                addresses = await ctx.scope.require_url(base_url, "GET")
            except ScopeViolation:
                denied_schemes += 1
                continue
            except ReconForgeError as exc:
                errors.append(module_error(self.slug, exc))
                continue
            if not addresses:
                denied_schemes += 1
                continue
            bases.append(_Base(scheme=scheme, url=base_url, address=str(addresses[0])))

        if not bases:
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
                        "schemes": 0,
                        "candidates": len(candidates),
                        "allowed_candidates": len(allowed),
                    },
                    notes=("the target address could not be validated",),
                )
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "no in-scope HTTP scheme could be validated for the target; "
                    "virtual-host discovery needs a pinned target address"
                ),
            )

        semaphore = asyncio.Semaphore(config.concurrency)
        hits: list[_VhostHit] = []
        baseline_requests = 0
        baseline_failures = 0
        control_requests = 0
        control_failures = 0
        requests = 0
        unchanged = 0
        failed = 0
        unstable = 0
        skipped_bases = 0
        analyzed = 0

        async def request(base: _Base, host: str) -> HttpResult:
            async with semaphore:
                ctx.check_cancelled()
                return await ctx.http.request(
                    "GET",
                    base.url,
                    headers={"Host": host},
                    address=base.address,
                )

        async def probe(
            base: _Base,
            comparisons: tuple[ResponseProfile, ...],
            candidate: str,
        ) -> _VhostHit | None:
            nonlocal requests, unchanged, failed
            requests += 1
            try:
                result = await request(base, candidate)
            except ScopeViolation as exc:
                errors.append(module_error(self.slug, exc))
                return None
            except ReconForgeError as exc:
                ctx.logger.debug("virtual-host request failed for %s: %s", candidate, exc)
                failed += 1
                return None
            profile = profile_response(result, config.max_body_bytes)
            if not is_interesting_status(result.status_code):
                unchanged += 1
                return None
            if is_soft_response(profile, comparisons, config.similarity_threshold):
                unchanged += 1
                return None
            return _VhostHit(
                host=candidate,
                scheme=base.scheme,
                base_url=base.url,
                address=base.address,
                status_code=result.status_code,
                content_type=profile.content_type,
                length=profile.length,
                digest=profile.digest,
                final_url=result.url,
                redirects=result.redirects,
                elapsed_ms=result.elapsed_ms,
            )

        for base in bases:
            ctx.check_cancelled()
            profiles: list[ResponseProfile] = []
            baseline_blocked = False
            for _ in range(config.baseline_samples):
                baseline_requests += 1
                try:
                    result = await request(base, target)
                except ScopeViolation as exc:
                    errors.append(module_error(self.slug, exc))
                    baseline_blocked = True
                    break
                except ReconForgeError as exc:
                    ctx.logger.debug("virtual-host baseline failed for %s: %s", base.url, exc)
                    baseline_failures += 1
                    continue
                profiles.append(profile_response(result, config.max_body_bytes))

            if baseline_blocked or len(profiles) < config.baseline_samples:
                skipped_bases += 1
                continue
            if not is_stable_baseline(tuple(profiles), config.similarity_threshold):
                unstable += 1
                skipped_bases += 1
                continue

            control_name = _control_host(target)
            control_requests += 1
            try:
                control_result = await request(base, control_name)
            except ScopeViolation as exc:
                errors.append(module_error(self.slug, exc))
                control_failures += 1
                skipped_bases += 1
                continue
            except ReconForgeError as exc:
                ctx.logger.debug("virtual-host control failed for %s: %s", base.url, exc)
                control_failures += 1
                skipped_bases += 1
                continue

            comparisons = (
                *profiles,
                profile_response(control_result, config.max_body_bytes),
            )
            analyzed += 1
            outcomes = await asyncio.gather(*(probe(base, comparisons, name) for name in allowed))
            hits.extend(outcome for outcome in outcomes if outcome is not None)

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
                        "schemes": len(bases),
                        "candidates": len(candidates),
                        "baseline_requests": baseline_requests,
                        "baseline_failures": baseline_failures,
                        "control_requests": control_requests,
                        "control_failures": control_failures,
                        "skipped_bases": skipped_bases,
                    },
                    notes=("no base URL produced a usable baseline and control",),
                )
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note=(
                    "could not establish a stable baseline and control response for any "
                    "HTTP scheme; virtual-host discovery needs both to avoid false positives"
                ),
            )

        grouped: dict[str, list[_VhostHit]] = {}
        for hit in hits:
            grouped.setdefault(hit.host, []).append(hit)

        assets: list[Asset] = []
        for host in sorted(grouped):
            asset = _vhost_asset(host, grouped[host])
            if asset is not None:
                assets.append(asset)

        notes = [
            f"probing {len(allowed)} candidate Host name(s) over {len(bases)} validated base URL(s)"
        ]
        if unchanged:
            notes.append(f"{unchanged} candidate response(s) matched the baseline or control")
        if unstable:
            notes.append(f"{unstable} base URL(s) were skipped because their baseline was unstable")
        if skipped_bases:
            notes.append(f"{skipped_bases} base URL(s) were skipped before probing")
        if control_failures:
            notes.append(f"{control_failures} control request(s) failed")
        if baseline_failures:
            notes.append(f"{baseline_failures} baseline request(s) failed")
        if failed:
            notes.append(f"{failed} candidate request(s) failed before a response")
        if errors:
            notes.append("one or more requests were blocked by scope")
        if skipped_candidates:
            notes.append(f"{skipped_candidates} candidate(s) were outside the authorized scope")
        if truncated:
            notes.append("candidate generation stopped at the configured limit")
        if any(base.scheme == "https" for base in bases):
            notes.append(
                "TLS SNI stays the target hostname, so only Host-header routing can be observed"
            )

        findings: list[Finding] = []
        if grouped:
            findings.append(_summary_finding(target, grouped))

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
                "schemes": len(bases),
                "candidates": len(candidates),
                "allowed_candidates": len(allowed),
                "requests": requests,
                "baseline_requests": baseline_requests,
                "baseline_failures": baseline_failures,
                "control_requests": control_requests,
                "control_failures": control_failures,
                "discovered": len(hits),
                "hosts": len(grouped),
                "unchanged": unchanged,
                "failed": failed,
                "unstable": unstable,
                "skipped_bases": skipped_bases,
                "skipped_candidates": skipped_candidates,
                "denied_schemes": denied_schemes,
                "errors": len(errors),
                "truncated": float(truncated),
            },
            notes=tuple(notes),
        )


def vhost_candidates(
    target: str,
    hosts: tuple[str, ...],
    words: tuple[str, ...],
    limit: int,
) -> tuple[tuple[str, ...], bool]:
    """Build Host-header candidates from known hosts and wordlist entries.

    Fully qualified entries are used as written. Bare labels are expanded under
    a domain target; for an IP target they are skipped because ``label.ip`` is
    not a usable host name. The target itself is never a candidate because it is
    the baseline. The second return value is true when ``limit`` truncated the
    candidate list.
    """

    if limit < 1:
        raise ValueError("limit must be positive")
    target_host = normalize_vhost(target)
    seen: set[str] = {target_host} if target_host is not None else set()
    generated: list[str] = []

    def add(candidate: str) -> bool:
        if candidate in seen:
            return True
        if len(generated) >= limit:
            return False
        seen.add(candidate)
        generated.append(candidate)
        return True

    for value in hosts:
        host = normalize_vhost(value)
        if host is None:
            continue
        if target_host is not None and host != target_host and not host.endswith(f".{target_host}"):
            continue
        if not add(host):
            return tuple(generated), True

    for word in words:
        entry = normalize_vhost(word)
        if entry is None:
            continue
        if "." in entry:
            candidate = entry
        elif target_host is not None:
            candidate = f"{entry}.{target_host}"
        else:
            continue
        if candidate == target_host:
            continue
        if not add(candidate):
            return tuple(generated), True

    return tuple(generated), False


def _control_host(target: str) -> str:
    """Return a random Host name used only to calibrate the default response."""

    token = secrets.token_hex(4)
    target_host = normalize_vhost(target)
    if target_host is not None:
        return f"reconforge-{token}.{target_host}"
    return f"reconforge-{token}.invalid"


def _known_hosts(
    ctx: ExecutionContext,
    target: str,
    limit: int,
) -> tuple[str, ...]:
    """Return in-scope host assets usable as Host-header candidates."""

    if limit < 1:
        raise ValueError("limit must be positive")
    target_host = normalize_vhost(target)
    selected: list[str] = []
    seen: set[str] = set()
    for asset in sorted(ctx.known_assets, key=lambda item: (item.kind.value, item.normalized)):
        if len(selected) >= limit:
            break
        if not asset.in_scope or asset.kind not in HOST_KINDS:
            continue
        host = normalize_vhost(asset.normalized)
        if host is None or host == target_host or host in seen:
            continue
        seen.add(host)
        selected.append(host)
    return tuple(selected)


def _ordered_hits(hits: list[_VhostHit]) -> list[_VhostHit]:
    return sorted(hits, key=lambda hit: (0 if hit.scheme == "https" else 1, hit.scheme))


def _sensitive(host: str) -> bool:
    return any(label in _SENSITIVE_LABELS for label in host.split("."))


def _vhost_asset(host: str, hits: list[_VhostHit]) -> Asset | None:
    ordered = _ordered_hits(hits)
    primary = ordered[0]
    try:
        return Asset.create(
            AssetKind.HOST,
            host,
            attributes={
                "source": "fuzz.vhosts",
                "virtual_host": True,
                "schemes": [hit.scheme for hit in ordered],
                "address": primary.address,
                "base_url": primary.base_url,
                "host_header": host,
                "status_code": primary.status_code,
                "content_type": primary.content_type,
                "content_length": primary.length,
                "body_sha256": primary.digest,
                "final_url": primary.final_url,
                "redirects": len(primary.redirects),
                "elapsed_ms": round(primary.elapsed_ms, 2),
                "responses": [
                    {
                        "scheme": hit.scheme,
                        "status_code": hit.status_code,
                        "content_type": hit.content_type,
                        "content_length": hit.length,
                        "final_url": hit.final_url,
                        "redirects": len(hit.redirects),
                        "elapsed_ms": round(hit.elapsed_ms, 2),
                    }
                    for hit in ordered
                ],
            },
        )
    except ValidationError:
        return None


def _summary_finding(target: str, grouped: dict[str, list[_VhostHit]]) -> Finding:
    hosts = sorted(grouped)
    evidence_hosts: list[dict[str, object]] = []
    for host in hosts[:50]:
        ordered = _ordered_hits(grouped[host])
        primary = ordered[0]
        evidence_hosts.append(
            {
                "host": host,
                "schemes": [hit.scheme for hit in ordered],
                "status_code": primary.status_code,
                "content_type": primary.content_type,
                "content_length": primary.length,
                "sensitive_label": _sensitive(host),
            }
        )

    severity = Severity.MEDIUM if any(_sensitive(host) for host in hosts) else Severity.INFO
    return Finding(
        module="fuzz.vhosts",
        type="fuzz.vhosts",
        title="Virtual hosts that differed from the default response",
        description=(
            f"{len(hosts)} Host-header candidate(s) produced a response distinct from "
            "both the stable baseline and the random control Host."
        ),
        severity=severity,
        confidence=Confidence.HIGH,
        asset_key=target,
        evidence={"hosts": evidence_hosts},
        tags=("fuzz", "vhosts", "http"),
    )


__all__ = [
    "FuzzVhostsModule",
    "VhostConfig",
    "vhost_candidates",
]
