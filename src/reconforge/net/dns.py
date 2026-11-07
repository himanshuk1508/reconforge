"""Async DNS resolution with a bounded cache.

Resolution is intentionally conservative: every answer is validated by the scope
guard before use, and a failure to resolve is a fail-closed condition.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

from reconforge.core.errors import NetworkError, RequestTimeout, UnresolvableTarget, ValidationError
from reconforge.models.assets import normalize_domain
from reconforge.scope.models import ip_literal
from reconforge.scope.resolver import Address

_DEFAULT_TIMEOUT_S = 5.0
_DEFAULT_CACHE_TTL_S = 300.0
_DEFAULT_MAX_CACHE = 2048
_QUERY_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")

SUPPORTED_RDTYPES = frozenset(
    {
        "A",
        "AAAA",
        "CAA",
        "CNAME",
        "DNSKEY",
        "DS",
        "MX",
        "NS",
        "PTR",
        "SOA",
        "SRV",
        "TXT",
    }
)


@dataclass(frozen=True, slots=True)
class DnsRecord:
    """One parsed DNS answer in a stable, storage-friendly shape."""

    rdtype: str
    value: str
    ttl: int = 0
    priority: int | None = None
    attributes: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "attributes", MappingProxyType(dict(self.attributes)))


class DnsBackend(Protocol):
    async def resolve(self, name: str, rdtype: str, *, lifetime: float) -> Iterable[object]: ...


class DnsQuery(Protocol):
    """Record-level DNS interface used by passive modules."""

    async def query(
        self,
        name: str,
        rdtype: str,
        *,
        lifetime: float | None = None,
    ) -> tuple[DnsRecord, ...]: ...


def _normalise_name(value: object) -> str:
    return str(value).rstrip(".").casefold()


def _strings(value: object) -> tuple[str, ...]:
    raw = getattr(value, "strings", ())
    decoded: list[str] = []
    for item in raw:
        if isinstance(item, bytes):
            decoded.append(item.decode("utf-8", errors="replace"))
        else:
            decoded.append(str(item))
    return tuple(decoded)


def record_from_rdata(rdtype: str, rdata: object, *, ttl: int = 0) -> DnsRecord:
    """Convert a dnspython rdata object without trusting its ``to_text`` blindly."""

    kind = rdtype.upper()
    if kind in {"A", "AAAA"}:
        return DnsRecord(kind, str(getattr(rdata, "address", "")), ttl)

    if kind in {"CNAME", "NS", "PTR"}:
        return DnsRecord(kind, _normalise_name(getattr(rdata, "target", "")), ttl)

    if kind == "MX":
        return DnsRecord(
            kind,
            _normalise_name(getattr(rdata, "exchange", "")),
            ttl,
            priority=int(getattr(rdata, "preference", 0)),
        )

    if kind == "TXT":
        return DnsRecord(kind, "".join(_strings(rdata)), ttl)

    if kind == "SOA":
        return DnsRecord(
            kind,
            _normalise_name(getattr(rdata, "mname", "")),
            ttl,
            attributes={
                "rname": _normalise_name(getattr(rdata, "rname", "")),
                "serial": int(getattr(rdata, "serial", 0)),
                "refresh": int(getattr(rdata, "refresh", 0)),
                "retry": int(getattr(rdata, "retry", 0)),
                "expire": int(getattr(rdata, "expire", 0)),
                "minimum": int(getattr(rdata, "minimum", 0)),
            },
        )

    if kind == "CAA":
        return DnsRecord(
            kind,
            f"{getattr(rdata, 'tag', '')}:{getattr(rdata, 'value', '')}",
            ttl,
            attributes={"flags": int(getattr(rdata, "flags", 0))},
        )

    if kind == "DS":
        return DnsRecord(
            kind,
            str(getattr(rdata, "digest", "")).casefold(),
            ttl,
            attributes={
                "key_tag": int(getattr(rdata, "key_tag", 0)),
                "algorithm": int(getattr(rdata, "algorithm", 0)),
                "digest_type": int(getattr(rdata, "digest_type", 0)),
            },
        )

    if kind == "DNSKEY":
        return DnsRecord(
            kind,
            str(getattr(rdata, "key", "")),
            ttl,
            attributes={
                "flags": int(getattr(rdata, "flags", 0)),
                "protocol": int(getattr(rdata, "protocol", 0)),
                "algorithm": int(getattr(rdata, "algorithm", 0)),
            },
        )

    if kind == "SRV":
        return DnsRecord(
            kind,
            _normalise_name(getattr(rdata, "target", "")),
            ttl,
            priority=int(getattr(rdata, "priority", 0)),
            attributes={
                "weight": int(getattr(rdata, "weight", 0)),
                "port": int(getattr(rdata, "port", 0)),
            },
        )

    text = getattr(rdata, "to_text", None)
    return DnsRecord(kind, str(text()) if callable(text) else str(rdata), ttl)


def normalize_query_name(value: str) -> str:
    """Normalize a DNS owner name used for a query.

    Query names are not assets: labels such as ``_dmarc`` and ``_domainkey`` are
    valid DNS names and must be queried even though they are not valid hostnames
    for storage.
    """

    if not isinstance(value, str):
        raise ValidationError("DNS name must be a string")
    name = value.strip().rstrip(".").casefold()
    if not name:
        raise ValidationError("DNS name must not be empty")
    if len(name) > 253:
        raise ValidationError("DNS name exceeds 253 characters")
    for label in name.split("."):
        if not label:
            raise ValidationError(f"DNS name contains an empty label: {value!r}")
        if len(label) > 63 or not _QUERY_LABEL_RE.match(label):
            raise ValidationError(f"invalid DNS name: {value!r}")
    return name


class DnsRecordClient:
    """Query arbitrary DNS record types with a small TTL-bounded cache.

    These lookups go to the operator's configured recursive resolver, not to the
    target. Answers are data: modules decide whether they are in scope before
    storing or queueing them.
    """

    def __init__(
        self,
        *,
        timeout_s: float = _DEFAULT_TIMEOUT_S,
        cache_ttl_s: float = 60.0,
        max_cache_entries: int = _DEFAULT_MAX_CACHE,
        clock: Callable[[], float] = time.monotonic,
        backend: DnsBackend | None = None,
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        self._timeout = timeout_s
        self._cache_ttl = cache_ttl_s
        self._max_cache = max_cache_entries
        self._clock = clock
        self._backend = backend
        self._cache: dict[tuple[str, str], tuple[float, tuple[DnsRecord, ...]]] = {}

    async def query(
        self,
        name: str,
        rdtype: str,
        *,
        lifetime: float | None = None,
    ) -> tuple[DnsRecord, ...]:
        normalised = normalize_query_name(name)
        kind = rdtype.strip().upper()
        if kind not in SUPPORTED_RDTYPES:
            raise ValidationError(f"unsupported DNS record type: {rdtype!r}")

        now = self._clock()
        cached = self._cache.get((normalised, kind))
        if cached is not None and cached[0] > now:
            return cached[1]
        if cached is not None:
            self._cache.pop((normalised, kind), None)

        backend = self._get_backend()
        try:
            answer = await backend.resolve(normalised, kind, lifetime=lifetime or self._timeout)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return ()
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
            raise RequestTimeout(f"DNS query timed out: {normalised} {kind}") from exc
        except dns.resolver.NoNameservers as exc:
            raise NetworkError(f"no nameservers answered for {normalised}") from exc
        except dns.exception.DNSException as exc:
            raise NetworkError(f"DNS query failed: {normalised} {kind}", detail=str(exc)) from exc

        ttl = int(getattr(getattr(answer, "rrset", None), "ttl", 0) or 0)
        records = tuple(record_from_rdata(kind, rdata, ttl=ttl) for rdata in answer)
        if records and self._cache_ttl > 0:
            ttl_hint = min((record.ttl for record in records if record.ttl > 0), default=0)
            effective = min(self._cache_ttl, ttl_hint) if ttl_hint else self._cache_ttl
            self._store(normalised, kind, records, now + effective)
        return records

    def _get_backend(self) -> DnsBackend:
        if self._backend is None:
            self._backend = dns.asyncresolver.Resolver(configure=True)
        return self._backend

    def _store(
        self,
        name: str,
        rdtype: str,
        records: tuple[DnsRecord, ...],
        expires_at: float,
    ) -> None:
        if len(self._cache) >= self._max_cache:
            oldest = min(self._cache, key=lambda key: self._cache[key][0])
            self._cache.pop(oldest, None)
        self._cache[(name, rdtype)] = (expires_at, records)


class DnsAddressResolver:
    """Resolve A and AAAA records concurrently, caching successful answers."""

    def __init__(
        self,
        *,
        timeout_s: float = _DEFAULT_TIMEOUT_S,
        cache_ttl_s: float = _DEFAULT_CACHE_TTL_S,
        max_cache_entries: int = _DEFAULT_MAX_CACHE,
        clock: Callable[[], float] = time.monotonic,
        backend: DnsBackend | None = None,
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        self._timeout = timeout_s
        self._cache_ttl = cache_ttl_s
        self._max_cache = max_cache_entries
        self._clock = clock
        self._backend = backend
        self._cache: dict[str, tuple[float, tuple[Address, ...]]] = {}

    async def resolve(self, host: str) -> tuple[Address, ...]:
        literal = ip_literal(host)
        if literal is not None:
            return (literal,)

        try:
            name = normalize_domain(host)
        except Exception as exc:  # ValidationError carries the useful message
            raise UnresolvableTarget(f"cannot resolve {host!r}", detail=str(exc)) from exc

        now = self._clock()
        cached = self._cache.get(name)
        if cached is not None and cached[0] > now:
            return cached[1]
        if cached is not None:
            self._cache.pop(name, None)

        results = await asyncio.gather(
            self._query(name, "A"),
            self._query(name, "AAAA"),
            return_exceptions=True,
        )

        addresses: list[Address] = []
        failures: list[BaseException] = []
        for result in results:
            if isinstance(result, BaseException):
                failures.append(result)
            else:
                addresses.extend(result)

        unique = tuple(dict.fromkeys(addresses))
        if not unique:
            detail = (
                "; ".join(f"{type(error).__name__}: {error}" for error in failures[:3])
                or "no addresses returned"
            )
            raise UnresolvableTarget(f"cannot resolve {name}", detail=detail)

        if self._cache_ttl > 0:
            self._store(name, unique, now)
        return unique

    async def _query(self, name: str, rdtype: str) -> tuple[Address, ...]:
        backend = self._get_backend()
        answer = await backend.resolve(name, rdtype, lifetime=self._timeout)
        addresses: list[Address] = []
        for record in answer:
            value = getattr(record, "address", None)
            if not isinstance(value, str):
                continue
            try:
                addresses.append(ipaddress.ip_address(value))
            except ValueError:
                continue
        return tuple(addresses)

    def _get_backend(self) -> DnsBackend:
        if self._backend is None:
            resolver = dns.asyncresolver.Resolver(configure=True)
            self._backend = resolver
        return self._backend

    def _store(self, name: str, addresses: tuple[Address, ...], now: float) -> None:
        if len(self._cache) >= self._max_cache:
            oldest = min(self._cache, key=lambda key: self._cache[key][0])
            self._cache.pop(oldest, None)
        self._cache[name] = (now + self._cache_ttl, addresses)


__all__ = [
    "SUPPORTED_RDTYPES",
    "DnsAddressResolver",
    "DnsBackend",
    "DnsQuery",
    "DnsRecord",
    "DnsRecordClient",
    "normalize_query_name",
    "record_from_rdata",
]
