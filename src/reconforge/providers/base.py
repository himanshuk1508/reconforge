"""Common behavior for JSON provider adapters."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

from reconforge.core.errors import ProviderError
from reconforge.providers.cache import cache_key
from reconforge.providers.runtime import ProviderRuntime


class JsonProvider:
    """Fetch JSON from one allowlisted provider with a TTL cache."""

    name: ClassVar[str]
    ttl_s: ClassVar[float] = 3600.0
    allowed_hosts: ClassVar[frozenset[str]] = frozenset()

    def __init__(self, runtime: ProviderRuntime) -> None:
        self.runtime = runtime

    def require_enabled(self) -> None:
        if not self.runtime.enabled(self.name):
            raise ProviderError(f"provider {self.name} is disabled")

    async def _before_request(self) -> None:
        """Hook called after a cache miss and before the HTTP request.

        Adapters with provider-specific pacing override this. It deliberately
        runs only on a cache miss so cached results never pay the delay.
        """

    async def fetch_json(
        self,
        url: str,
        *,
        allowed_hosts: frozenset[str] | None = None,
        ttl_s: float | None = None,
        timeout_s: float | None = None,
        headers: Mapping[str, str] | None = None,
        cache_discriminator: str | None = None,
    ) -> Any:
        """Fetch a JSON document, caching it under the request identity.

        ``cache_discriminator`` separates otherwise identical requests that use
        different credentials or query modes. It must never contain a secret;
        headers are deliberately excluded from the cache key.
        """

        self.require_enabled()
        parts: tuple[str, ...] = ("GET", url)
        if cache_discriminator is not None:
            parts = (*parts, cache_discriminator)
        key = cache_key(*parts)
        cached = await self.runtime.cache.get(self.name, key)
        if cached is not None:
            return cached

        await self._before_request()
        setting = self.runtime.setting(self.name)
        payload = await self.runtime.http.get_json(
            url,
            allowed_hosts=allowed_hosts or self.allowed_hosts,
            timeout_s=timeout_s or setting.timeout_s,
            headers=headers,
        )
        await self.runtime.cache.put(self.name, key, payload, ttl_s or self.ttl_s)
        return payload


__all__ = ["JsonProvider"]
