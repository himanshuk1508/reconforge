"""Helpers shared by subdomain enumeration modules.

Discovery sources are untrusted: every candidate is normalised, checked to be
inside the scan target, deduplicated, and classified by scope before storage.
Wildcard DNS is detected with several random labels so a catch-all record cannot
inflate the result set.
"""

from __future__ import annotations

import asyncio
import importlib.resources
import re
import secrets
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from reconforge.config.schema import AppConfig
from reconforge.core.errors import ConfigError, NetworkError, ValidationError
from reconforge.models.assets import normalize_domain
from reconforge.models.results import ModuleError
from reconforge.modules.passive._shared import module_error
from reconforge.net.dns import DnsQuery, DnsRecord
from reconforge.net.ratelimit import HostRateLimiter

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_WORDLIST_BYTES = 2 * 1024 * 1024
_MAX_WORDS = 100_000
_DEFAULT_PROBES = 3
MAX_WILDCARD_PARENTS = 50

_PREFIXES = (
    "dev",
    "staging",
    "stage",
    "test",
    "qa",
    "uat",
    "prod",
    "demo",
    "beta",
    "alpha",
    "old",
    "new",
    "backup",
    "internal",
    "api",
    "app",
    "admin",
)
_SUFFIXES = (
    "dev",
    "staging",
    "stage",
    "test",
    "qa",
    "uat",
    "prod",
    "demo",
    "beta",
    "alpha",
    "old",
    "new",
    "backup",
    "internal",
    "api",
    "app",
    "admin",
    "1",
    "2",
)


@dataclass(frozen=True, slots=True)
class NameResolution:
    """A/AAAA/CNAME facts for one candidate name."""

    name: str
    addresses: tuple[str, ...] = ()
    cnames: tuple[str, ...] = ()
    errors: tuple[ModuleError, ...] = ()

    @property
    def resolved(self) -> bool:
        return bool(self.addresses or self.cnames)

    @property
    def records(self) -> frozenset[str]:
        return frozenset(self.addresses) | frozenset(self.cnames)


@dataclass(frozen=True, slots=True)
class WildcardZone:
    """A detected catch-all DNS zone and the records it returns."""

    detected: bool = False
    addresses: frozenset[str] = frozenset()
    cnames: frozenset[str] = frozenset()
    errors: tuple[ModuleError, ...] = ()

    @property
    def records(self) -> frozenset[str]:
        return self.addresses | self.cnames


def sanitize_candidate(target: str, value: str) -> str | None:
    """Return a normalized hostname strictly below ``target``.

    Wildcard prefixes are removed, the apex and out-of-tree names are rejected,
    and invalid labels never reach DNS or storage.
    """

    candidate = value.strip().casefold().rstrip(".")
    if candidate.startswith("*."):
        candidate = candidate[2:]
    if not candidate or candidate == target:
        return None
    if not candidate.endswith(f".{target}"):
        return None
    try:
        normalized = normalize_domain(candidate)
    except ValidationError:
        return None
    local = normalized.removesuffix(f".{target}")
    if not local or not all(_LABEL_RE.match(label) for label in local.split(".")):
        return None
    return normalized


def normalize_label(value: str) -> str | None:
    """Return a single DNS label, or ``None`` when it is not a host label."""

    label = value.strip().casefold().strip(".")
    if not label or "." in label or "*" in label:
        return None
    if not _LABEL_RE.match(label):
        return None
    return label


def immediate_parent(target: str, name: str) -> str | None:
    """Return the DNS name one label above ``name``, or ``None`` if out of tree."""

    normalized = sanitize_candidate(target, name)
    if normalized is None:
        return None
    parent = normalized.split(".", 1)[1]
    if parent == target or parent.endswith(f".{target}"):
        return parent
    return None


async def load_wordlist(
    *,
    include_bundled: bool,
    path: str | None,
    limit: int = _MAX_WORDS,
) -> tuple[str, ...]:
    """Load bundled and optional operator labels, deduplicated in order."""

    if limit < 1:
        raise ValueError("limit must be positive")
    lines: list[str] = []
    if include_bundled:
        resource = importlib.resources.files("reconforge").joinpath("wordlists", "subdomains.txt")
        try:
            lines.extend(
                (await asyncio.to_thread(resource.read_text, encoding="utf-8")).splitlines()
            )
        except (OSError, UnicodeError) as exc:
            raise ConfigError("bundled subdomain wordlist is unreadable", detail=str(exc)) from exc

    if path is not None:
        candidate = await asyncio.to_thread(lambda: Path(path).expanduser())
        try:
            size = await asyncio.to_thread(lambda: candidate.stat().st_size)
        except OSError as exc:
            raise ConfigError(f"cannot read wordlist: {candidate}", detail=str(exc)) from exc
        if size > _MAX_WORDLIST_BYTES:
            raise ConfigError(f"wordlist is too large: {candidate}")
        try:
            text = await asyncio.to_thread(candidate.read_text, encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ConfigError(f"cannot read wordlist: {candidate}", detail=str(exc)) from exc
        lines.extend(text.splitlines())

    labels: list[str] = []
    seen: set[str] = set()
    for line in lines:
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) != 1:
            continue
        label = normalize_label(parts[0])
        if label is None or label in seen:
            continue
        labels.append(label)
        seen.add(label)
        if len(labels) >= limit:
            break
    return tuple(labels)


async def resolve_names(
    dns: DnsQuery,
    names: Sequence[str],
    *,
    module: str,
    concurrency: int,
    max_addresses: int,
    limiter: HostRateLimiter | None = None,
) -> list[NameResolution]:
    """Resolve A, AAAA, and CNAME for each name with bounded concurrency."""

    if concurrency < 1:
        raise ValueError("concurrency must be positive")
    if max_addresses < 1:
        raise ValueError("max_addresses must be positive")
    semaphore = asyncio.Semaphore(concurrency)

    async def resolve_one(name: str) -> NameResolution:
        async with semaphore:
            if limiter is not None:
                await limiter.acquire(name)
            outcomes = await asyncio.gather(
                dns.query(name, "A"),
                dns.query(name, "AAAA"),
                dns.query(name, "CNAME"),
                return_exceptions=True,
            )
        addresses: list[str] = []
        cnames: list[str] = []
        errors: list[ModuleError] = []
        for outcome in outcomes:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                errors.append(module_error(module, outcome))
                continue
            for record in outcome:
                if record.rdtype in {"A", "AAAA"}:
                    addresses.append(record.value)
                elif record.rdtype == "CNAME":
                    cnames.append(record.value)
        return NameResolution(
            name=name,
            addresses=tuple(dict.fromkeys(addresses))[:max_addresses],
            cnames=tuple(dict.fromkeys(cnames))[:max_addresses],
            errors=tuple(errors),
        )

    return list(await asyncio.gather(*(resolve_one(name) for name in names)))


def probe_labels(target: str, count: int) -> tuple[str, ...]:
    """Build random labels under ``target`` for wildcard detection."""

    return tuple(f"rf-wildcard-{secrets.token_hex(5)}.{target}" for _ in range(count))


async def detect_wildcard(
    dns: DnsQuery,
    target: str,
    *,
    module: str,
    probes: int = _DEFAULT_PROBES,
    labels: Sequence[str] | None = None,
    concurrency: int = 4,
    limiter: HostRateLimiter | None = None,
) -> WildcardZone:
    """Detect a catch-all zone with multiple random labels.

    A zone is considered wildcarded when at least two of the probes resolve.
    One random label resolving is treated as a false positive; several resolving
    with the same records is the signature of a catch-all.
    """

    if probes < 2:
        raise ValueError("probes must be at least 2")
    names = tuple(labels) if labels is not None else probe_labels(target, probes)
    if not names:
        return WildcardZone()
    resolutions = await resolve_names(
        dns,
        names,
        module=module,
        concurrency=min(concurrency, len(names)),
        max_addresses=10,
        limiter=limiter,
    )
    answering = [resolution for resolution in resolutions if resolution.resolved]
    errors = tuple(error for resolution in resolutions for error in resolution.errors)
    if not answering:
        if errors and len(errors) >= len(names):
            raise NetworkError(
                f"wildcard detection failed for {target}",
                detail=errors[0].message,
            )
        return WildcardZone(errors=errors)

    if len(answering) < 2:
        return WildcardZone(errors=errors)

    addresses = frozenset(address for resolution in answering for address in resolution.addresses)
    cnames = frozenset(name for resolution in answering for name in resolution.cnames)
    return WildcardZone(
        detected=True,
        addresses=addresses,
        cnames=cnames,
        errors=errors,
    )


def is_wildcard_result(resolution: NameResolution, zone: WildcardZone) -> bool:
    """True when a candidate only repeats the detected catch-all records."""

    if not zone.detected or not resolution.records:
        return False
    return resolution.records <= zone.records


async def detect_wildcard_zones(
    dns: DnsQuery,
    parents: Sequence[str],
    *,
    module: str,
    probes: int = _DEFAULT_PROBES,
    concurrency: int = 4,
    limiter: HostRateLimiter | None = None,
    max_parents: int = MAX_WILDCARD_PARENTS,
) -> dict[str, WildcardZone]:
    """Detect catch-all zones beneath several parents, bounded and fail-soft.

    Deeper wildcard zones are common (for example ``*.dev.example.com``). A
    per-parent probe keeps those answers from being accepted as new names. A
    parent whose probes all fail contributes an error but does not abort the
    round, and only ``max_parents`` parents are checked.
    """

    if probes < 2:
        raise ValueError("probes must be at least 2")
    selected = tuple(dict.fromkeys(parents))[:max_parents]
    if not selected:
        return {}
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def one(parent: str) -> tuple[str, WildcardZone]:
        async with semaphore:
            try:
                zone = await detect_wildcard(
                    dns,
                    parent,
                    module=module,
                    probes=probes,
                    concurrency=min(2, probes),
                    limiter=limiter,
                )
            except NetworkError as exc:
                zone = WildcardZone(errors=(module_error(module, exc),))
            return parent, zone

    return dict(await asyncio.gather(*(one(parent) for parent in selected)))


def zone_for(
    target: str,
    name: str,
    target_zone: WildcardZone,
    parent_zones: dict[str, WildcardZone],
) -> WildcardZone:
    """Select the wildcard zone that governs ``name``.

    Names directly below the target use the target zone; deeper names use the
    zone detected for their immediate parent. Missing parent zones mean no
    filtering, which is the documented behaviour once the probe budget is spent.
    """

    parent = immediate_parent(target, name)
    if parent is None or parent == target:
        return target_zone
    return parent_zones.get(parent, WildcardZone())


def permutation_candidates(
    target: str,
    seeds: Iterable[str],
    *,
    depth: int = 1,
    limit: int = 1000,
) -> tuple[str, ...]:
    """Generate bounded prefix, suffix, and numeric permutations of seed names."""

    if not 1 <= depth <= 3:
        raise ValueError("depth must be between 1 and 3")
    if limit < 1:
        raise ValueError("limit must be positive")

    base: list[str] = []
    seed_hosts: set[str] = set()
    for raw in seeds:
        normalized = raw.strip().casefold().rstrip(".")
        if normalized.startswith("*."):
            normalized = normalized[2:]
        candidate = sanitize_candidate(target, normalized)
        if candidate is None or candidate in seed_hosts:
            continue
        seed_hosts.add(candidate)
        base.append(candidate.removesuffix(f".{target}"))

    generated: list[str] = []
    generated_hosts: set[str] = set()
    frontier = list(base)
    for _ in range(depth):
        next_frontier: list[str] = []
        for local in frontier:
            first, dot, rest = local.partition(".")
            tail = f"{dot}{rest}"
            variants = [
                *(f"{prefix}-{first}" for prefix in _PREFIXES),
                *(f"{first}-{suffix}" for suffix in _SUFFIXES),
                f"{first}1",
                f"{first}2",
            ]
            for variant in variants:
                candidate = sanitize_candidate(target, f"{variant}{tail}.{target}")
                if candidate is None:
                    continue
                if candidate in seed_hosts or candidate in generated_hosts:
                    continue
                generated.append(candidate)
                generated_hosts.add(candidate)
                next_frontier.append(candidate.removesuffix(f".{target}"))
                if len(generated) >= limit:
                    return tuple(generated)
        frontier = next_frontier
        if not frontier:
            break
    return tuple(generated)


def recursive_candidates(
    target: str,
    parents: Iterable[str],
    labels: Sequence[str],
    *,
    limit: int,
    exclude: Iterable[str] = (),
) -> tuple[tuple[str, str], ...]:
    """Build ``label.parent`` candidates beneath accepted names, bounded.

    The result pairs each generated name with the parent it sits under so the
    caller can apply that parent's wildcard zone. ``exclude`` keeps names that
    were already attempted (or are known) out of the batch.
    """

    if limit < 1:
        raise ValueError("limit must be positive")
    blocked = set(exclude)
    generated: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw_parent in parents:
        parent = sanitize_candidate(target, raw_parent)
        if parent is None:
            continue
        for label in labels:
            candidate = sanitize_candidate(target, f"{label}.{parent}")
            if candidate is None or candidate in blocked or candidate in seen:
                continue
            seen.add(candidate)
            generated.append((candidate, parent))
            if len(generated) >= limit:
                return tuple(generated)
    return tuple(generated)


def subdomain_limiter(config: AppConfig) -> HostRateLimiter:
    """Build the shared per-scan limiter for DNS brute force."""

    return HostRateLimiter(
        config.rate_limit.global_rps,
        config.rate_limit.per_host_rps,
        burst=config.rate_limit.burst,
    )


def dns_records_values(records: Sequence[DnsRecord], rdtype: str) -> tuple[str, ...]:
    """Return unique values of one record type in answer order."""

    return tuple(
        dict.fromkeys(
            record.value for record in records if record.rdtype == rdtype and record.value
        )
    )


__all__ = [
    "MAX_WILDCARD_PARENTS",
    "NameResolution",
    "WildcardZone",
    "detect_wildcard",
    "detect_wildcard_zones",
    "dns_records_values",
    "immediate_parent",
    "is_wildcard_result",
    "load_wordlist",
    "normalize_label",
    "permutation_candidates",
    "probe_labels",
    "recursive_candidates",
    "resolve_names",
    "sanitize_candidate",
    "subdomain_limiter",
    "zone_for",
]
