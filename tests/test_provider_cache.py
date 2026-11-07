"""Persistent provider cache storage."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from reconforge.providers.cache import MemoryProviderCache, StorageProviderCache, cache_key
from reconforge.storage import Storage


def test_cache_key_is_stable_and_opaque() -> None:
    first = cache_key("GET", "https://crt.sh/?q=example.com")
    second = cache_key("GET", "https://crt.sh/?q=example.com")
    third = cache_key("GET", "https://crt.sh/?q=other.example")
    assert first == second
    assert first != third
    assert len(first) == 64


async def test_storage_cache_round_trip_and_expiry(tmp_path) -> None:
    storage = Storage.open(tmp_path / "cache.db")
    now = datetime(2026, 1, 1, tzinfo=UTC)
    try:
        await storage.put_cached_payload(
            "crtsh",
            "key-1",
            {"names": ["www.example.com"]},
            ttl_s=60,
            now=now,
        )
        assert await storage.get_cached_payload("crtsh", "key-1", now=now) == {
            "names": ["www.example.com"]
        }
        assert await storage.get_cached_payload("crtsh", "missing", now=now) is None

        later = now + timedelta(seconds=61)
        assert await storage.get_cached_payload("crtsh", "key-1", now=later) is None
    finally:
        storage.close()


async def test_storage_cache_ignores_non_positive_ttl(tmp_path) -> None:
    storage = Storage.open(tmp_path / "cache.db")
    try:
        await storage.put_cached_payload("crtsh", "key", {"value": 1}, ttl_s=0)
        assert await storage.get_cached_payload("crtsh", "key") is None
    finally:
        storage.close()


async def test_storage_cache_prune_remove_expired_entries(tmp_path) -> None:
    storage = Storage.open(tmp_path / "cache.db")
    now = datetime(2026, 1, 1, tzinfo=UTC)
    try:
        await storage.put_cached_payload("a", "short", {"value": 1}, ttl_s=10, now=now)
        await storage.put_cached_payload("b", "long", {"value": 2}, ttl_s=600, now=now)

        removed = await storage.prune_provider_cache(now=now + timedelta(seconds=60))
        assert removed == 1
        assert await storage.get_cached_payload("b", "long", now=now) == {"value": 2}
    finally:
        storage.close()


async def test_storage_provider_cache_adapter(tmp_path) -> None:
    storage = Storage.open(tmp_path / "cache.db")
    try:
        cache = StorageProviderCache(storage)
        await cache.put("rdap", "key", {"handle": "EXAMPLE.COM"}, 60)
        assert await cache.get("rdap", "key") == {"handle": "EXAMPLE.COM"}
    finally:
        storage.close()


async def test_memory_cache_expires_and_copies_values() -> None:
    now = 0.0

    def clock() -> float:
        return now

    cache = MemoryProviderCache(clock=clock, max_entries=1)
    value = {"names": ["www.example.com"]}
    await cache.put("p", "k", value, 10)

    value["names"].append("mutated")
    cached = await cache.get("p", "k")
    assert cached == {"names": ["www.example.com"]}

    now = 11.0
    assert await cache.get("p", "k") is None
