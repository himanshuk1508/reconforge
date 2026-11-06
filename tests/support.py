"""Shared deterministic fakes and builders for the test suite."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import httpx

from reconforge.config.schema import HttpConfig
from reconforge.core.errors import UnresolvableTarget
from reconforge.net.client import ScopedHttpClient
from reconforge.scope.guard import ScopeGuard
from reconforge.scope.models import ScopeSpec
from reconforge.scope.resolver import Address

Handler = Callable[[httpx.Request], httpx.Response]


class FakeResolver:
    """Address resolver backed by an explicit host-to-address table."""

    def __init__(self, records: Mapping[str, Sequence[str]] | None = None) -> None:
        self.records: dict[str, tuple[Address, ...]] = {
            host: tuple(ipaddress.ip_address(value) for value in addresses)
            for host, addresses in (records or {}).items()
        }
        self.calls: list[str] = []

    async def resolve(self, host: str) -> tuple[Address, ...]:
        self.calls.append(host)
        try:
            return self.records[host]
        except KeyError as exc:
            raise UnresolvableTarget(f"cannot resolve {host}") from exc


def make_scope(
    *,
    domains: Sequence[str] = ("example.com",),
    ips: Sequence[str] = (),
    deny_domains: Sequence[str] = (),
    deny_ips: Sequence[str] = (),
    ports: Sequence[int] | None = None,
    schemes: Sequence[str] = ("http", "https"),
    methods: Sequence[str] = ("GET", "HEAD"),
    allow_private: bool = False,
    limits: Mapping[str, Any] | None = None,
) -> ScopeSpec:
    """Build a valid scope specification with predictable defaults."""

    allow: dict[str, Any] = {
        "domains": list(domains),
        "ips": list(ips),
        "schemes": list(schemes),
        "methods": list(methods),
    }
    if ports is not None:
        allow["ports"] = list(ports)
    limit_data: dict[str, Any] = {"allow_private_addresses": allow_private}
    limit_data.update(limits or {})
    return ScopeSpec.from_mapping(
        {
            "version": 1,
            "authorization": {"confirmed": True, "reference": "TEST-AUTHORIZATION"},
            "allow": allow,
            "deny": {"domains": list(deny_domains), "ips": list(deny_ips)},
            "limits": limit_data,
        }
    )


def make_guard(
    spec: ScopeSpec | None = None,
    records: Mapping[str, Sequence[str]] | None = None,
    *,
    validate_addresses: bool = True,
) -> tuple[ScopeGuard, FakeResolver]:
    resolver = FakeResolver(records)
    guard = ScopeGuard(spec or make_scope(), resolver, validate_addresses=validate_addresses)
    return guard, resolver


def make_http_config(**overrides: Any) -> HttpConfig:
    base: dict[str, Any] = {
        "retries": 0,
        "backoff_base_s": 0.0,
        "max_response_bytes": 1024 * 1024,
        "max_redirects": 5,
        "timeout_s": 2.0,
    }
    base.update(overrides)
    return HttpConfig(**base)


def make_client(
    handler: Handler,
    *,
    config: HttpConfig | None = None,
    spec: ScopeSpec | None = None,
    records: Mapping[str, Sequence[str]] | None = None,
    allow_https_downgrade: bool = False,
    limiter: Any = None,
) -> ScopedHttpClient:
    """Return a scoped client whose transport never touches the network."""

    guard, _ = make_guard(spec, records)
    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport, follow_redirects=False)
    return ScopedHttpClient(
        client,
        guard,
        config or make_http_config(),
        limiter=limiter,
        allow_https_downgrade=allow_https_downgrade,
    )
