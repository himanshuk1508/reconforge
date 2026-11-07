"""TTL caches for provider responses.

Provider results are cached because free tiers are small. Values are JSON-like
and must never contain credentials; adapters only cache public response bodies.
"""

from __future__ import annotations

import copy
import hashlib
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any, Protocol


class CacheStorage(Protocol):
    """The storage subset the persistent cache needs."""

    async def get_cached_payload(
        self,
        provider: str,
        cache_key: str,
        *,
        now: datetime | None = None,
    ) -> Any | None: ...

    async def put_cached_payload(
        self,
        provider: str,
        cache_key: str,
        payload: Any,
        *,
        ttl_s: float,
        now: datetime | None = None,
    ) -> None: ...


class ProviderCache(Protocol):
    """Minimal async cache contract used by provider adapters."""

    async def get(self, provider: str, key: str) -> Any | None: ...

    async def put(self, provider: str, key: str, value: Any, ttl_s: float) -> None: ...


class NullProviderCache:
    """Disable caching, for tests or explicitly cacheless runs."""

    async def get(self, provider: str, key: str) -> Any | None:
        return None

    async def put(self, provider: str, key: str, value: Any, ttl_s: float) -> None:
        return None


class MemoryProviderCache:
    """Bounded in-process cache with an injectable clock."""

    def __init__(
        self,
        *,
        max_entries: int = 512,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._max_entries = max_entries
        self._clock = clock
        self._entries: dict[tuple[str, str], tuple[float, Any]] = {}

    async def get(self, provider: str, key: str) -> Any | None:
        entry = self._entries.get((provider, key))
        if entry is None:
            return None
        expires_at, value = entry
        if expires_at <= self._clock():
            self._entries.pop((provider, key), None)
            return None
        return copy.deepcopy(value)

    async def put(self, provider: str, key: str, value: Any, ttl_s: float) -> None:
        if ttl_s <= 0:
            return
        if len(self._entries) >= self._max_entries:
            oldest = min(self._entries, key=lambda item: self._entries[item][0])
            self._entries.pop(oldest, None)
        self._entries[(provider, key)] = (
            self._clock() + ttl_s,
            copy.deepcopy(value),
        )


class StorageProviderCache:
    """Persist provider responses in the workspace SQLite cache table."""

    def __init__(self, storage: CacheStorage) -> None:
        self._storage = storage

    async def get(self, provider: str, key: str) -> Any | None:
        return await self._storage.get_cached_payload(provider, key)

    async def put(self, provider: str, key: str, value: Any, ttl_s: float) -> None:
        await self._storage.put_cached_payload(provider, key, value, ttl_s=ttl_s)


def cache_key(*parts: str) -> str:
    """Return a stable, opaque key for a provider request."""

    canonical = "\x00".join(parts)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


__all__ = [
    "CacheStorage",
    "MemoryProviderCache",
    "NullProviderCache",
    "ProviderCache",
    "StorageProviderCache",
    "cache_key",
]
