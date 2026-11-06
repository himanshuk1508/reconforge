"""Token-bucket rate limiting, global and per registrable domain."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

from reconforge.models.assets import registrable_domain

Clock = Callable[[], float]
Sleeper = Callable[[float], Awaitable[None]]


class TokenBucket:
    """Classic token bucket with an injectable clock for deterministic tests."""

    def __init__(
        self,
        rate: float,
        burst: int,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleeper = asyncio.sleep,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        if burst < 1:
            raise ValueError("burst must be at least 1")
        self._rate = rate
        self._burst = float(burst)
        self._tokens = float(burst)
        self._updated = clock()
        self._clock = clock
        self._sleep = sleep

    async def acquire(self, tokens: float = 1.0) -> None:
        if tokens <= 0 or tokens > self._burst:
            raise ValueError(f"tokens must be between 0 and {self._burst:g}")
        while True:
            now = self._clock()
            elapsed = max(0.0, now - self._updated)
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            self._updated = now
            if self._tokens >= tokens:
                self._tokens -= tokens
                return
            wait = (tokens - self._tokens) / self._rate
            await self._sleep(wait)


class HostRateLimiter:
    """Global limiter plus one bucket per registrable domain."""

    def __init__(
        self,
        global_rps: float,
        per_host_rps: float,
        burst: int = 2,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleeper = asyncio.sleep,
        max_hosts: int = 2048,
    ) -> None:
        self._global = TokenBucket(global_rps, burst, clock=clock, sleep=sleep)
        self._per_host_rps = per_host_rps
        self._burst = burst
        self._clock = clock
        self._sleep = sleep
        self._max_hosts = max_hosts
        self._hosts: dict[str, TokenBucket] = {}

    async def acquire(self, host: str) -> None:
        await self._global.acquire()
        key = registrable_domain(host)
        bucket = self._hosts.get(key)
        if bucket is None:
            if len(self._hosts) >= self._max_hosts:
                self._hosts.pop(next(iter(self._hosts)))
            bucket = TokenBucket(
                self._per_host_rps,
                self._burst,
                clock=self._clock,
                sleep=self._sleep,
            )
            self._hosts[key] = bucket
        await bucket.acquire()
