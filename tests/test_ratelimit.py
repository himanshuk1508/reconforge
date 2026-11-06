"""Deterministic token-bucket and per-domain rate limiting."""

from __future__ import annotations

import pytest

from reconforge.net.ratelimit import HostRateLimiter, TokenBucket


class FakeTime:
    def __init__(self) -> None:
        self.now = 0.0
        self.waits: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.now += seconds


async def test_token_bucket_waits_for_a_refill() -> None:
    fake = FakeTime()
    bucket = TokenBucket(2.0, 1, clock=fake.clock, sleep=fake.sleep)

    await bucket.acquire()
    await bucket.acquire()
    assert fake.waits == [0.5]
    assert fake.now == 0.5


async def test_token_bucket_burst_and_validation() -> None:
    fake = FakeTime()
    bucket = TokenBucket(1.0, 2, clock=fake.clock, sleep=fake.sleep)
    await bucket.acquire()
    await bucket.acquire()
    assert fake.waits == []

    with pytest.raises(ValueError):
        await bucket.acquire(0)
    with pytest.raises(ValueError):
        await bucket.acquire(3)

    with pytest.raises(ValueError):
        TokenBucket(0, 1)
    with pytest.raises(ValueError):
        TokenBucket(1, 0)


async def test_token_bucket_refills_up_to_the_burst_cap() -> None:
    fake = FakeTime()
    bucket = TokenBucket(10.0, 1, clock=fake.clock, sleep=fake.sleep)
    await bucket.acquire()
    fake.now = 100.0
    await bucket.acquire()
    assert fake.waits == []


async def test_host_limiter_shares_one_bucket_per_registrable_domain() -> None:
    fake = FakeTime()
    limiter = HostRateLimiter(1000.0, 1.0, burst=1, clock=fake.clock, sleep=fake.sleep)

    await limiter.acquire("example.com")
    await limiter.acquire("sub.example.com")
    assert sum(fake.waits) == pytest.approx(1.0)


async def test_host_limiter_uses_separate_buckets_for_different_domains() -> None:
    fake = FakeTime()
    limiter = HostRateLimiter(1000.0, 1.0, burst=1, clock=fake.clock, sleep=fake.sleep)

    await limiter.acquire("a.example")
    await limiter.acquire("b.example")
    assert fake.waits == [pytest.approx(0.001)]


async def test_host_limiter_evicts_old_buckets() -> None:
    fake = FakeTime()
    limiter = HostRateLimiter(
        1000.0,
        1000.0,
        burst=1,
        clock=fake.clock,
        sleep=fake.sleep,
        max_hosts=1,
    )
    await limiter.acquire("a.example")
    await limiter.acquire("b.example")
    await limiter.acquire("a.example")
    # Oldest-bucket eviction must not fail or grow without bound.
    assert len(fake.waits) == 2
