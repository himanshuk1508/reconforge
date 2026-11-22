"""Scope-aware resolution and the public guard facade."""

from __future__ import annotations

import ipaddress

import pytest

from reconforge.core.errors import AuthorizationRequired, ScopeViolation, UnresolvableTarget
from reconforge.models.enums import DenialReason
from reconforge.scope.guard import ScopeGuard
from reconforge.scope.matcher import ScopeMatcher
from reconforge.scope.resolver import ScopedResolver, denial_to_violation
from tests.support import FakeResolver, make_guard, make_scope


async def test_scoped_resolver_returns_a_permitted_literal() -> None:
    spec = make_scope(domains=(), ips=("93.184.216.0/24",))
    resolver = FakeResolver()
    scoped = ScopedResolver(ScopeMatcher(spec), resolver)

    assert await scoped.resolve("93.184.216.34") == (ipaddress.ip_address("93.184.216.34"),)
    assert resolver.calls == []


async def test_scoped_resolver_denies_a_reserved_literal() -> None:
    scoped = ScopedResolver(ScopeMatcher(make_scope()), FakeResolver())
    with pytest.raises(ScopeViolation) as caught:
        await scoped.resolve("127.0.0.1")
    assert caught.value.reason == DenialReason.PRIVATE_ADDRESS_DISALLOWED.value


async def test_scoped_resolver_validates_every_answer() -> None:
    spec = make_scope(domains=("example.com",), ips=("93.184.216.0/24",))
    resolver = FakeResolver({"example.com": ["93.184.216.34", "10.0.0.5"]})
    scoped = ScopedResolver(ScopeMatcher(spec), resolver)

    with pytest.raises(ScopeViolation) as caught:
        await scoped.resolve("example.com")
    assert caught.value.reason == DenialReason.PRIVATE_ADDRESS_DISALLOWED.value
    assert "10.0.0.5" in caught.value.detail


async def test_scoped_resolver_can_skip_address_validation() -> None:
    spec = make_scope()
    resolver = FakeResolver({"example.com": ["93.184.216.34"]})
    scoped = ScopedResolver(ScopeMatcher(spec), resolver, validate_addresses=False)
    assert await scoped.resolve("example.com") == ()
    assert resolver.calls == []


async def test_scoped_resolver_propagates_dns_failures() -> None:
    scoped = ScopedResolver(ScopeMatcher(make_scope()), FakeResolver())
    with pytest.raises(UnresolvableTarget):
        await scoped.resolve("missing.example.com")


async def test_guard_validates_urls_and_resolved_addresses() -> None:
    guard, resolver = make_guard(
        make_scope(domains=("example.com",)),
        {"example.com": ["93.184.216.34"]},
    )
    assert await guard.require_url("https://example.com/") == (
        ipaddress.ip_address("93.184.216.34"),
    )
    assert resolver.calls == ["example.com"]


async def test_guard_returns_literal_without_resolving() -> None:
    guard, resolver = make_guard(
        make_scope(domains=(), ips=("93.184.216.0/24",)),
    )
    assert await guard.require_url("http://93.184.216.34/") == (
        ipaddress.ip_address("93.184.216.34"),
    )
    assert resolver.calls == []


async def test_guard_rejects_out_of_scope_hosts_and_addresses() -> None:
    guard, _ = make_guard(make_scope(domains=("example.com",)))
    with pytest.raises(ScopeViolation) as host_error:
        await guard.require_url("https://other.example/")
    assert host_error.value.reason == DenialReason.NOT_IN_ALLOWLIST.value

    guard, _ = make_guard(
        make_scope(domains=("evil.example.com",)),
        {"evil.example.com": ["10.0.0.5"]},
    )
    with pytest.raises(ScopeViolation) as address_error:
        await guard.require_url("https://evil.example.com/")
    assert address_error.value.reason == DenialReason.PRIVATE_ADDRESS_DISALLOWED.value


async def test_guard_can_skip_address_validation() -> None:
    guard, resolver = make_guard(
        make_scope(domains=("example.com",)),
        validate_addresses=False,
    )
    assert await guard.require_url("https://example.com/") == ()
    assert resolver.calls == []


async def test_guard_require_host_and_authorization() -> None:
    guard, _ = make_guard(
        make_scope(),
        {"example.com": ["93.184.216.34"]},
    )
    assert await guard.require_host("example.com") == (ipaddress.ip_address("93.184.216.34"),)
    guard.require_authorization(cli_confirmed=True)

    unconfirmed = ScopeGuard(make_scope(), FakeResolver())
    # make_scope marks the file as confirmed, so only the CLI flag is missing.
    with pytest.raises(AuthorizationRequired, match="--authorized"):
        unconfirmed.require_authorization(cli_confirmed=False)


def test_guard_require_port_uses_the_allowlist() -> None:
    guard, _ = make_guard(make_scope(ports=(443,)))
    guard.require_port(443)

    with pytest.raises(ScopeViolation) as caught:
        guard.require_port(80)
    assert caught.value.reason == DenialReason.PORT_NOT_ALLOWED.value
    assert caught.value.target == "port 80"


def test_denial_to_violation_carries_machine_readable_reason() -> None:
    from reconforge.scope.models import ScopeDecision

    violation = denial_to_violation(
        ScopeDecision.deny(DenialReason.PORT_NOT_ALLOWED, "port 81"),
        "https://example.com:81/",
    )
    assert isinstance(violation, ScopeViolation)
    assert violation.reason == DenialReason.PORT_NOT_ALLOWED.value
    assert violation.target == "https://example.com:81/"
    assert violation.detail == "port 81"
    assert "port_not_allowed" in str(violation)


def test_denial_to_violation_has_a_fallback_reason() -> None:
    from reconforge.scope.models import ScopeDecision

    violation = denial_to_violation(ScopeDecision.allow(), "example.com")
    assert violation.reason == "scope_denied"


async def test_guard_require_pinned_accepts_only_resolved_addresses() -> None:
    guard, resolver = make_guard(
        make_scope(domains=("example.com",)),
        {"example.com": ["93.184.216.34"]},
    )

    assert await guard.require_pinned(
        "https://example.com/", "93.184.216.34"
    ) == ipaddress.ip_address("93.184.216.34")
    assert resolver.calls == ["example.com"]

    with pytest.raises(ScopeViolation) as unresolved:
        await guard.require_pinned("https://example.com/", "93.184.216.99")
    assert unresolved.value.reason == DenialReason.NOT_IN_ALLOWLIST.value

    with pytest.raises(ScopeViolation) as reserved:
        await guard.require_pinned("https://example.com/", "10.0.0.5")
    assert reserved.value.reason == DenialReason.PRIVATE_ADDRESS_DISALLOWED.value

    with pytest.raises(ScopeViolation) as outside:
        await guard.require_pinned("https://other.example/", "93.184.216.34")
    assert outside.value.reason == DenialReason.NOT_IN_ALLOWLIST.value


async def test_guard_require_pinned_rejects_invalid_addresses() -> None:
    guard, _ = make_guard(make_scope(), {"example.com": ["93.184.216.34"]})

    with pytest.raises(ScopeViolation) as caught:
        await guard.require_pinned("https://example.com/", "not-an-address")
    assert caught.value.reason == DenialReason.INVALID_TARGET.value


async def test_guard_require_pinned_handles_literal_hosts() -> None:
    guard, resolver = make_guard(
        make_scope(domains=(), ips=("93.184.216.0/24",)),
    )

    assert await guard.require_pinned(
        "http://93.184.216.34/", "93.184.216.34"
    ) == ipaddress.ip_address("93.184.216.34")
    assert resolver.calls == []

    with pytest.raises(ScopeViolation) as mismatch:
        await guard.require_pinned("http://93.184.216.34/", "93.184.216.35")
    assert mismatch.value.reason == DenialReason.NOT_IN_ALLOWLIST.value


async def test_guard_require_pinned_can_skip_resolution() -> None:
    guard, resolver = make_guard(
        make_scope(domains=("example.com",)),
        validate_addresses=False,
    )

    assert await guard.require_pinned(
        "https://example.com/", "93.184.216.34"
    ) == ipaddress.ip_address("93.184.216.34")
    assert resolver.calls == []
