"""Async DNS resolution with a bounded cache.

Resolution is intentionally conservative: every answer is validated by the scope
guard before use, and a failure to resolve is a fail-closed condition.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Callable, Iterable
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

from reconforge.core.errors import UnresolvableTarget
from reconforge.models.assets import normalize_domain
from reconforge.scope.models import ip_literal
from reconforge.scope.resolver import Address

_DEFAULT_TIMEOUT_S = 5.0
_DEFAULT_CACHE_TTL_S = 300.0
_DEFAULT_MAX_CACHE = 2048


class DnsBackend(Protocol):
    async def resolve(self, name: str, rdtype: str, *, lifetime: float) -> Iterable[object]: ...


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


__all__ = ["DnsAddressResolver"]
