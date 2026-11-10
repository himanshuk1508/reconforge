"""Scope matching for domains, addresses, URLs, and resolved answers."""

from __future__ import annotations

import pytest

from reconforge.models.enums import DenialReason
from reconforge.scope.matcher import ScopeMatcher, is_reserved_address
from reconforge.scope.models import ScopeSpec
from tests.support import make_scope


def matcher(spec: ScopeSpec) -> ScopeMatcher:
    return ScopeMatcher(spec)


def test_domain_allowlist_and_denylist() -> None:
    scope = matcher(make_scope(domains=("example.com",), deny_domains=("secret.example.com",)))
    assert scope.check_domain("example.com").allowed
    assert scope.check_domain("Sub.Example.COM.").allowed

    denied = scope.check_domain("secret.example.com")
    assert denied.allowed is False
    assert denied.reason is DenialReason.EXCLUDED

    outside = scope.check_domain("other.example")
    assert outside.allowed is False
    assert outside.reason is DenialReason.NOT_IN_ALLOWLIST

    invalid = scope.check_domain("bad host")
    assert invalid.allowed is False
    assert invalid.reason is DenialReason.INVALID_TARGET


def test_exact_domain_rule_does_not_cover_subdomains() -> None:
    spec = ScopeSpec.from_mapping(
        {"allow": {"domains": [{"domain": "example.com", "include_subdomains": False}]}}
    )
    scope = matcher(spec)
    assert scope.check_domain("example.com").allowed
    assert scope.check_domain("sub.example.com").reason is DenialReason.NOT_IN_ALLOWLIST


def test_address_only_scope_defers_to_resolution() -> None:
    scope = matcher(make_scope(domains=(), ips=("192.0.2.0/24",)))
    decision = scope.check_domain("example.com")
    assert decision.allowed
    assert "resolution" in decision.detail


def test_public_addresses_must_be_inside_allowed_networks() -> None:
    scope = matcher(make_scope(domains=(), ips=("93.184.216.0/24",)))
    assert scope.check_ip("93.184.216.34").allowed
    denied = scope.check_ip("8.8.8.8")
    assert denied.allowed is False
    assert denied.reason is DenialReason.NOT_IN_ALLOWLIST


def test_reserved_addresses_are_denied_by_default() -> None:
    scope = matcher(make_scope())
    for address in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "::1", "fe80::1"):
        decision = scope.check_ip(address)
        assert decision.allowed is False, address
        assert decision.reason is DenialReason.PRIVATE_ADDRESS_DISALLOWED


def test_cloud_metadata_is_blocked_even_in_lab_mode() -> None:
    scope = matcher(
        make_scope(
            domains=(),
            ips=("169.254.0.0/16",),
            allow_private=True,
        )
    )
    decision = scope.check_ip("169.254.169.254")
    assert decision.allowed is False
    assert decision.reason is DenialReason.METADATA_ADDRESS

    ipv6 = scope.check_ip("fd00:ec2::254")
    assert ipv6.allowed is False
    assert ipv6.reason is DenialReason.METADATA_ADDRESS


def test_lab_mode_requires_an_explicit_matching_cidr() -> None:
    scope = matcher(make_scope(domains=(), ips=("10.1.0.0/16",), allow_private=True))
    assert scope.check_ip("10.1.2.3").allowed

    outside_lab = scope.check_ip("10.2.0.1")
    assert outside_lab.allowed is False
    assert outside_lab.reason is DenialReason.NOT_IN_ALLOWLIST

    public = scope.check_ip("8.8.8.8")
    assert public.allowed is False
    assert public.reason is DenialReason.NOT_IN_ALLOWLIST


def test_deny_networks_win_over_allow_networks() -> None:
    scope = matcher(
        make_scope(domains=(), ips=("93.184.216.0/24",), deny_ips=("93.184.216.128/25",))
    )
    assert scope.check_ip("93.184.216.1").allowed
    denied = scope.check_ip("93.184.216.200")
    assert denied.allowed is False
    assert denied.reason is DenialReason.EXCLUDED


def test_ipv4_mapped_ipv6_is_treated_as_ipv4() -> None:
    scope = matcher(make_scope())
    decision = scope.check_ip("::ffff:127.0.0.1")
    assert decision.allowed is False
    assert decision.reason is DenialReason.PRIVATE_ADDRESS_DISALLOWED


def test_invalid_address_is_rejected() -> None:
    decision = matcher(make_scope()).check_ip("not-an-ip")
    assert decision.allowed is False
    assert decision.reason is DenialReason.INVALID_TARGET


def test_is_reserved_address() -> None:
    assert is_reserved_address("127.0.0.1") is True
    assert is_reserved_address("2001:db8::1") is True
    assert is_reserved_address("93.184.216.34") is False
    assert is_reserved_address("not-an-ip") is False


def test_method_checks() -> None:
    scope = matcher(make_scope(methods=("GET", "POST")))
    assert scope.check_method("get").allowed
    assert scope.check_method("post").allowed
    denied = scope.check_method("DELETE")
    assert denied.allowed is False
    assert denied.reason is DenialReason.METHOD_NOT_ALLOWED
    assert scope.check_method("  ").reason is DenialReason.INVALID_TARGET


def test_port_checks_use_the_optional_allowlist() -> None:
    restricted = matcher(make_scope(ports=(443, 8443)))
    assert restricted.check_port(443).allowed
    denied = restricted.check_port(80)
    assert denied.allowed is False
    assert denied.reason is DenialReason.PORT_NOT_ALLOWED
    assert restricted.check_port(0).reason is DenialReason.INVALID_TARGET
    assert restricted.check_port(True).reason is DenialReason.INVALID_TARGET

    unrestricted = matcher(make_scope())
    assert unrestricted.check_port(8080).allowed


def test_scheme_port_and_method_url_checks() -> None:
    scope = matcher(make_scope(ports=(443,), schemes=("https",), methods=("GET",)))
    assert scope.check_url("https://example.com/path").allowed

    wrong_scheme = scope.check_url("http://example.com/")
    assert wrong_scheme.allowed is False
    assert wrong_scheme.reason is DenialReason.SCHEME_NOT_ALLOWED

    wrong_port = scope.check_url("https://example.com:8443/")
    assert wrong_port.allowed is False
    assert wrong_port.reason is DenialReason.PORT_NOT_ALLOWED

    wrong_method = scope.check_url("https://example.com/", method="POST")
    assert wrong_method.allowed is False
    assert wrong_method.reason is DenialReason.METHOD_NOT_ALLOWED


def test_url_validation_rejects_malformed_targets() -> None:
    scope = matcher(make_scope())
    decision = scope.check_url("ftp://example.com/")
    assert decision.allowed is False
    assert decision.reason is DenialReason.INVALID_TARGET

    credentials = scope.check_url("https://user:pass@example.com/")
    assert credentials.allowed is False
    assert credentials.reason is DenialReason.INVALID_TARGET


def test_check_host_dispatches_between_literals_and_domains() -> None:
    scope = matcher(make_scope(domains=("example.com",), ips=("93.184.216.0/24",)))
    assert scope.check_host("example.com").allowed
    assert scope.check_host("93.184.216.34").allowed
    assert scope.check_host("8.8.8.8").reason is DenialReason.NOT_IN_ALLOWLIST


def test_check_resolved_requires_every_answer_to_be_allowed() -> None:
    scope = matcher(make_scope(domains=(), ips=("93.184.216.0/24",)))
    assert scope.check_resolved("example.com", ["93.184.216.1", "93.184.216.2"]).allowed

    empty = scope.check_resolved("example.com", [])
    assert empty.allowed is False
    assert empty.reason is DenialReason.DNS_FAILURE

    denied = scope.check_resolved("example.com", ["93.184.216.1", "10.0.0.1"])
    assert denied.allowed is False
    assert denied.reason is DenialReason.PRIVATE_ADDRESS_DISALLOWED


@pytest.mark.parametrize("address", ["169.254.169.254", "fd00:ec2::254"])
def test_metadata_networks_are_explicitly_blocked(address: str) -> None:
    scope = matcher(make_scope(domains=(), ips=("0.0.0.0/0", "::/0"), allow_private=True))
    decision = scope.check_ip(address)
    assert decision.allowed is False
    assert decision.reason is DenialReason.METADATA_ADDRESS
