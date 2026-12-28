"""Scope-enforcing HTTP client with bounded bodies and manual redirects.

HTTPX is used only through this wrapper. Redirects are followed manually so each
hop can be re-validated, HTTPS downgrades refused, and sensitive headers dropped
on cross-origin hops.
"""

from __future__ import annotations

import asyncio
import random
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from reconforge.config.schema import HttpConfig
from reconforge.core.errors import (
    NetworkError,
    RequestTimeout,
    ResponseTooLarge,
    ScopeViolation,
)
from reconforge.models.assets import normalize_url
from reconforge.models.enums import DenialReason
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.net.useragent import build_user_agent
from reconforge.scope.guard import ScopeGuard
from reconforge.scope.models import ip_literal

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_RETRY_CODES = frozenset({429, 500, 502, 503, 504})
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_CROSS_ORIGIN_DROP = frozenset(
    {"authorization", "cookie", "proxy-authorization", "x-api-key", "host"}
)
_CHARSET_RE = re.compile(r"charset=([A-Za-z0-9._-]+)", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class HttpResult:
    """A bounded snapshot of an HTTP response."""

    url: str
    status_code: int
    headers: Mapping[str, str] = field(default_factory=dict)
    content: bytes = b""
    redirects: tuple[str, ...] = ()
    elapsed_ms: float = 0.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def header(self, name: str) -> str | None:
        return self.headers.get(name.casefold())

    @property
    def text(self) -> str:
        charset = "utf-8"
        match = _CHARSET_RE.search(self.headers.get("content-type", ""))
        if match:
            charset = match.group(1)
        try:
            return self.content.decode(charset, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")


@dataclass(frozen=True, slots=True)
class _RawResponse:
    status_code: int
    headers: Mapping[str, str]
    content: bytes
    location: str | None


class ScopedHttpClient:
    """HTTP client that cannot send an unscoped request."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        guard: ScopeGuard,
        config: HttpConfig,
        *,
        limiter: HostRateLimiter | None = None,
        allow_https_downgrade: bool = False,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: Callable[[], float] = random.random,
    ) -> None:
        self._client = client
        self._guard = guard
        self._config = config
        self._limiter = limiter
        self._allow_https_downgrade = allow_https_downgrade
        self._sleep = sleep
        self._rng = rng

    async def __aenter__(self) -> ScopedHttpClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        max_redirects: int | None = None,
        address: str | None = None,
    ) -> HttpResult:
        """Send a request, validating every hop against scope.

        ``address`` pins the connection to a validated address while the URL
        hostname stays the logical target used for scope, ``Host`` headers, and
        TLS SNI. Pinned requests do not follow redirects.
        """

        if address is not None:
            limit = 0 if max_redirects is None else max_redirects
        else:
            limit = self._config.max_redirects if max_redirects is None else max_redirects
        if limit < 0:
            raise ValueError("max_redirects must not be negative")
        if address is not None and limit > 0:
            raise ValueError("pinned requests do not follow redirects")

        started = time.monotonic()
        current_url = url
        current_method = method.strip().upper()
        current_headers = dict(headers or {})
        caller_set_host = any(key.casefold() == "host" for key in current_headers)
        current_content = content
        redirects: list[str] = []

        for _ in range(limit + 1):
            hop_headers = current_headers
            if address is None:
                # Every hop is resolved and validated, then the TCP connection is
                # pinned to one of the validated address literals while the
                # logical URL stays authoritative for Host and TLS SNI. This
                # prevents a second DNS answer from redirecting the connection
                # (DNS rebinding) after validation succeeded.
                addresses = await self._guard.require_url(current_url, current_method)
                transport_url = current_url
                sni_hostname = None
                logical_host = urlsplit(current_url).hostname
                if addresses and logical_host and ip_literal(logical_host) is None:
                    transport_url = _pinned_url(current_url, str(addresses[0]))
                    sni_hostname = logical_host
                    if not caller_set_host:
                        hop_headers = dict(current_headers)
                        hop_headers["Host"] = _logical_authority(current_url)
            else:
                pinned = await self._guard.require_pinned(current_url, address, current_method)
                transport_url = _pinned_url(current_url, str(pinned))
                sni_hostname = urlsplit(current_url).hostname
            host = urlsplit(current_url).hostname
            if self._limiter is not None and host:
                await self._limiter.acquire(host)

            response = await self._send_with_retries(
                current_method,
                current_url,
                hop_headers,
                current_content,
                transport_url=transport_url,
                sni_hostname=sni_hostname,
            )

            if response.status_code not in _REDIRECT_CODES or response.location is None:
                elapsed = (time.monotonic() - started) * 1000.0
                return HttpResult(
                    url=current_url,
                    status_code=response.status_code,
                    headers=response.headers,
                    content=response.content,
                    redirects=tuple(redirects),
                    elapsed_ms=elapsed,
                )

            if address is not None:
                # Pinned requests never follow redirects. Return the redirect
                # response so callers can classify the status themselves.
                elapsed = (time.monotonic() - started) * 1000.0
                return HttpResult(
                    url=current_url,
                    status_code=response.status_code,
                    headers=response.headers,
                    content=response.content,
                    redirects=tuple(redirects),
                    elapsed_ms=elapsed,
                )

            if len(redirects) >= limit:
                raise ScopeViolation(
                    f"redirect limit of {limit} exceeded for {url}",
                    target=url,
                    reason=DenialReason.REDIRECT_LIMIT.value,
                )

            next_url = urljoin(current_url, response.location)
            if (
                urlsplit(current_url).scheme == "https"
                and urlsplit(next_url).scheme == "http"
                and not self._allow_https_downgrade
            ):
                raise ScopeViolation(
                    "refusing HTTPS to HTTP redirect",
                    target=next_url,
                    reason=DenialReason.UNSAFE_REDIRECT.value,
                )

            if _origin(current_url) != _origin(next_url):
                current_headers = {
                    key: value
                    for key, value in current_headers.items()
                    if key.casefold() not in _CROSS_ORIGIN_DROP
                }
                caller_set_host = any(key.casefold() == "host" for key in current_headers)

            if response.status_code in {301, 302, 303} and current_method not in {
                "GET",
                "HEAD",
            }:
                current_method = "GET"
                current_content = None
                current_headers = {
                    key: value
                    for key, value in current_headers.items()
                    if key.casefold() not in {"content-length", "content-type", "transfer-encoding"}
                }

            redirects.append(next_url)
            current_url = next_url

        raise ScopeViolation(  # pragma: no cover - loop guarantees a return or raise
            f"redirect handling failed for {url}",
            target=url,
            reason=DenialReason.REDIRECT_LIMIT.value,
        )

    async def get(self, url: str, *, headers: Mapping[str, str] | None = None) -> HttpResult:
        return await self.request("GET", url, headers=headers)

    async def head(self, url: str, *, headers: Mapping[str, str] | None = None) -> HttpResult:
        return await self.request("HEAD", url, headers=headers)

    async def _send_with_retries(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        content: bytes | None,
        *,
        transport_url: str | None = None,
        sni_hostname: str | None = None,
    ) -> _RawResponse:
        attempts = self._config.retries + 1 if method in _IDEMPOTENT_METHODS else 1
        last_error: NetworkError | None = None

        for attempt in range(attempts):
            try:
                response = await self._send_once(
                    method,
                    url,
                    headers,
                    content,
                    transport_url=transport_url,
                    sni_hostname=sni_hostname,
                )
            except NetworkError as error:
                last_error = error
            else:
                if response.status_code not in _RETRY_CODES or attempt + 1 >= attempts:
                    return response
                last_error = None

            if attempt + 1 < attempts:
                await self._sleep(self._backoff(attempt))

        if last_error is not None:
            raise last_error
        raise NetworkError(  # pragma: no cover - defensive
            f"request failed after {attempts} attempt(s): {url}"
        )

    def _backoff(self, attempt: int) -> float:
        base = self._config.backoff_base_s
        if base <= 0:
            return 0.0
        return base * (2.0**attempt) + self._rng() * base / 2

    async def _send_once(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        content: bytes | None,
        *,
        transport_url: str | None = None,
        sni_hostname: str | None = None,
    ) -> _RawResponse:
        request_url = transport_url or url
        extensions = {"sni_hostname": sni_hostname} if sni_hostname else None
        try:
            request = self._client.build_request(
                method,
                request_url,
                headers=headers,
                content=content,
                extensions=extensions,
            )
        except (httpx.InvalidURL, ValueError) as exc:
            raise NetworkError(f"invalid request URL: {url}", detail=str(exc)) from exc

        try:
            response = await self._client.send(request, stream=True)
        except httpx.TimeoutException as exc:
            raise RequestTimeout(f"request timed out: {url}", detail=str(exc)) from exc
        except httpx.TransportError as exc:
            raise NetworkError(f"request failed: {url}", detail=str(exc)) from exc

        try:
            total = 0
            chunks: list[bytes] = []
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > self._config.max_response_bytes:
                    raise ResponseTooLarge(
                        f"response exceeds {self._config.max_response_bytes} bytes: {url}"
                    )
                chunks.append(chunk)
            return _RawResponse(
                status_code=response.status_code,
                headers={key.casefold(): value for key, value in response.headers.items()},
                content=b"".join(chunks),
                location=response.headers.get("location"),
            )
        finally:
            await response.aclose()


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.casefold()
    default_port = 443 if scheme == "https" else 80
    return scheme, (parsed.hostname or "").casefold(), parsed.port or default_port


def _logical_authority(url: str) -> str:
    """Return the Host header value for a validated logical URL."""

    return urlsplit(normalize_url(url)).netloc


def _pinned_url(url: str, address: str) -> str:
    """Rewrite a logical URL to connect to a validated address literal."""

    parsed = urlsplit(url)
    scheme = parsed.scheme.casefold()
    default_port = 443 if scheme == "https" else 80
    host = f"[{address}]" if ":" in address else address
    port = parsed.port or default_port
    netloc = host if port == default_port else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))


def build_scoped_client(
    config: HttpConfig,
    guard: ScopeGuard,
    *,
    limiter: HostRateLimiter | None = None,
    max_concurrency: int = 8,
) -> ScopedHttpClient:
    """Create the HTTPX client and wrap it with scope enforcement."""

    client = httpx.AsyncClient(
        timeout=httpx.Timeout(config.timeout_s),
        limits=httpx.Limits(
            max_connections=max(4, max_concurrency * 2),
            max_keepalive_connections=max_concurrency,
        ),
        verify=config.verify_tls,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": build_user_agent(config.user_agent)},
    )
    return ScopedHttpClient(client, guard, config, limiter=limiter)


__all__ = ["HttpResult", "ScopedHttpClient", "build_scoped_client"]
