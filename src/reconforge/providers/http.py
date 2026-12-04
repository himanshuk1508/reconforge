"""HTTP transport for third-party providers.

The client is intentionally separate from :class:`ScopedHttpClient`: provider
endpoints are infrastructure, not targets. Safety comes from a fixed host
allowlist per adapter, HTTPS-only URLs, no redirect following, a response-size
cap, and the shared rate limiter.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import urlsplit

import httpx

from reconforge.config.schema import HttpConfig
from reconforge.core.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderRateLimited,
    ProviderUnauthorized,
)
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.net.useragent import build_user_agent

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True, slots=True)
class ProviderProbe:
    """A bounded, read-only provider response that keeps the status code.

    Unlike :meth:`ProviderHttpClient.get_bytes`, a probe does not raise for
    ordinary 4xx responses. Cloud storage lookups need to distinguish "not
    found" from "exists but private", and both are legitimate observations.
    """

    status_code: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))


class ProviderHttpClient:
    """Bound HTTPX client that only talks to allowlisted provider hosts."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        max_response_bytes: int = 4 * 1024 * 1024,
        limiter: HostRateLimiter | None = None,
    ) -> None:
        if max_response_bytes < 1:
            raise ValueError("max_response_bytes must be positive")
        self._client = client
        self._max_response_bytes = max_response_bytes
        self._limiter = limiter

    async def __aenter__(self) -> ProviderHttpClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def get_json(
        self,
        url: str,
        *,
        allowed_hosts: Iterable[str],
        timeout_s: float,
        headers: Mapping[str, str] | None = None,
    ) -> object:
        content = await self.get_bytes(
            url,
            allowed_hosts=allowed_hosts,
            timeout_s=timeout_s,
            headers=headers,
        )
        try:
            return json.loads(content)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProviderMalformedResponse(
                f"provider returned invalid JSON: {url}", detail=str(exc)
            ) from exc

    async def get_bytes(
        self,
        url: str,
        *,
        allowed_hosts: Iterable[str],
        timeout_s: float,
        headers: Mapping[str, str] | None = None,
    ) -> bytes:
        parsed = _validate_url(url, frozenset(allowed_hosts))
        host = parsed.host
        if not host:
            raise ProviderError(f"provider URL has no host: {url}")
        if self._limiter is not None:
            await self._limiter.acquire(host)

        try:
            async with self._client.stream(
                "GET",
                url,
                headers=dict(headers or {}),
                timeout=httpx.Timeout(timeout_s),
                follow_redirects=False,
            ) as response:
                _raise_for_status(response, url)
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > self._max_response_bytes:
                        raise ProviderError(
                            f"provider response exceeds {self._max_response_bytes} bytes: {url}"
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        except httpx.TimeoutException as exc:
            raise ProviderError(f"provider request timed out: {url}", detail=str(exc)) from exc
        except httpx.TransportError as exc:
            raise ProviderError(f"provider request failed: {url}", detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"provider request failed: {url}", detail=str(exc)) from exc

    async def probe_url(
        self,
        url: str,
        *,
        allowed_hosts: Iterable[str],
        timeout_s: float,
        headers: Mapping[str, str] | None = None,
        max_bytes: int = 4096,
    ) -> ProviderProbe:
        """Read a bounded prefix of a provider URL without raising for 4xx.

        Redirects, transport failures, and responses larger than the cap still
        raise :class:`ProviderError`; a 403 or 404 is returned to the caller so
        it can classify the resource. The body is truncated to ``max_bytes``.
        """

        if max_bytes < 0:
            raise ValueError("max_bytes must not be negative")
        parsed = _validate_url(url, frozenset(allowed_hosts))
        host = parsed.host
        if not host:
            raise ProviderError(f"provider URL has no host: {url}")
        if self._limiter is not None:
            await self._limiter.acquire(host)

        limit = min(max_bytes, self._max_response_bytes)
        try:
            async with self._client.stream(
                "GET",
                url,
                headers=dict(headers or {}),
                timeout=httpx.Timeout(timeout_s),
                follow_redirects=False,
            ) as response:
                if response.status_code in _REDIRECT_CODES:
                    raise ProviderError(
                        f"provider returned an unexpected redirect: {url}",
                        detail=(
                            f"HTTP {response.status_code} to "
                            f"{response.headers.get('location', '(no location)')}"
                        ),
                    )
                chunks: list[bytes] = []
                total = 0
                if limit:
                    async for chunk in response.aiter_bytes():
                        remaining = limit - total
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        total += len(chunks[-1])
                return ProviderProbe(
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    body=b"".join(chunks),
                )
        except httpx.TimeoutException as exc:
            raise ProviderError(f"provider request timed out: {url}", detail=str(exc)) from exc
        except httpx.TransportError as exc:
            raise ProviderError(f"provider request failed: {url}", detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"provider request failed: {url}", detail=str(exc)) from exc


def _validate_url(url: str, allowed_hosts: frozenset[str]) -> httpx.URL:
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise ProviderError(f"invalid provider URL: {url}", detail=str(exc)) from exc
    if parsed.scheme != "https":
        raise ProviderError(f"provider URL must use HTTPS: {url}")
    if parsed.username is not None or parsed.password is not None:
        raise ProviderError("provider URLs must not contain credentials")
    host = parsed.hostname
    if not host:
        raise ProviderError(f"provider URL has no host: {url}")
    if host.casefold() not in allowed_hosts:
        raise ProviderError(
            f"provider host is not allowlisted: {host}",
            detail=f"allowed hosts: {', '.join(sorted(allowed_hosts))}",
        )
    try:
        return httpx.URL(url)
    except (httpx.InvalidURL, ValueError) as exc:
        raise ProviderError(f"invalid provider URL: {url}", detail=str(exc)) from exc


def _raise_for_status(response: httpx.Response, url: str) -> None:
    status = response.status_code
    if status in _REDIRECT_CODES:
        raise ProviderError(
            f"provider returned an unexpected redirect: {url}",
            detail=f"HTTP {status} to {response.headers.get('location', '(no location)')}",
        )
    if status in {401, 403}:
        raise ProviderUnauthorized(f"provider refused the request: {url}")
    if status == 429:
        retry_after = response.headers.get("retry-after")
        raise ProviderRateLimited(
            f"provider rate limit reached: {url}",
            detail=f"retry-after={retry_after}" if retry_after else None,
        )
    if status >= 400:
        raise ProviderError(f"provider returned HTTP {status}: {url}")


def build_provider_client(
    config: HttpConfig,
    *,
    limiter: HostRateLimiter | None = None,
) -> ProviderHttpClient:
    """Create a provider-only HTTPX client with conservative defaults."""

    client = httpx.AsyncClient(
        timeout=httpx.Timeout(config.timeout_s),
        limits=httpx.Limits(max_connections=8, max_keepalive_connections=4),
        verify=config.verify_tls,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": build_user_agent(config.user_agent)},
    )
    return ProviderHttpClient(
        client,
        max_response_bytes=config.max_response_bytes,
        limiter=limiter,
    )


__all__ = ["ProviderHttpClient", "ProviderProbe", "build_provider_client"]
