"""Scope matching for domains, addresses, URLs, and redirect targets.

Deny rules always win. Reserved and cloud-metadata addresses are blocked unless
the operator explicitly enables private-address lab mode *and* lists a matching
CIDR. When address scope is configured, every resolved address must match.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit

from reconforge.core.errors import ValidationError
from reconforge.models.assets import normalize_domain, normalize_url
from reconforge.models.enums import DenialReason
from reconforge.scope.models import (
    Network,
    ScopeDecision,
    ScopeSpec,
    ip_literal,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_METADATA_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

# Explicit rather than ``ipaddress.is_private``: Python classifies the
# documentation ranges (TEST-NET) as private, which would make them unusable in
# examples and tests while adding no real safety benefit.
_RESERVED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def _coerce_ip(value: str | IPAddress) -> IPAddress | None:
    if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address):
        address: IPAddress = value
    else:
        try:
            address = ipaddress.ip_address(value.strip().strip("[]"))
        except ValueError:
            return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_reserved_address(value: str | IPAddress) -> bool:
    address = _coerce_ip(value)
    if address is None:
        return False
    return any(address in network for network in _RESERVED_NETWORKS)


def _in_any(address: IPAddress, networks: Iterable[Network]) -> bool:
    return any(address in network for network in networks)


class ScopeMatcher:
    """Compiled, read-only matcher for one scope specification."""

    def __init__(self, spec: ScopeSpec) -> None:
        self.spec = spec
        self._allow_domains = spec.allow_domains
        self._deny_domains = spec.deny_domains
        self._allow_networks = spec.allow_ips
        self._deny_networks = spec.deny_ips
        self._allow_ports = spec.allow_ports
        self._allow_schemes = spec.allow_schemes
        self._allow_methods = spec.allow_methods
        self._allow_private = spec.limits.allow_private_addresses

    def check_method(self, method: str) -> ScopeDecision:
        normalized = method.strip().upper()
        if not normalized:
            return ScopeDecision.deny(DenialReason.INVALID_TARGET, "method is empty")
        if normalized not in self._allow_methods:
            return ScopeDecision.deny(
                DenialReason.METHOD_NOT_ALLOWED,
                f"{normalized} is not in the allowed method set",
            )
        return ScopeDecision.allow()

    def check_port(self, port: int) -> ScopeDecision:
        """Check a TCP/UDP port against the optional port allowlist."""

        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            return ScopeDecision.deny(DenialReason.INVALID_TARGET, f"invalid port: {port!r}")
        if self._allow_ports is not None and port not in self._allow_ports:
            return ScopeDecision.deny(DenialReason.PORT_NOT_ALLOWED, f"port {port} is not allowed")
        return ScopeDecision.allow()

    def check_domain(self, host: str) -> ScopeDecision:
        try:
            normalized = normalize_domain(host)
        except ValidationError as exc:
            return ScopeDecision.deny(DenialReason.INVALID_TARGET, str(exc))

        for rule in self._deny_domains:
            if rule.matches(normalized):
                return ScopeDecision.deny(
                    DenialReason.EXCLUDED,
                    f"{normalized} matches excluded domain {rule.domain}",
                )

        if not self._allow_domains:
            if self._allow_networks:
                # Address-only scope: the guard must resolve and validate every
                # answer before the request is allowed.
                return ScopeDecision.allow("address-only scope; resolution required")
            return ScopeDecision.deny(
                DenialReason.NO_ALLOWLIST, "scope has no allowed domains or networks"
            )

        for rule in self._allow_domains:
            if rule.matches(normalized):
                return ScopeDecision.allow(f"{normalized} matched {rule.domain}")
        return ScopeDecision.deny(
            DenialReason.NOT_IN_ALLOWLIST, f"{normalized} is not in the allowlist"
        )

    def check_ip(self, value: str | IPAddress) -> ScopeDecision:
        address = _coerce_ip(value)
        if address is None:
            return ScopeDecision.deny(DenialReason.INVALID_TARGET, f"invalid IP address: {value!r}")

        for network in _METADATA_NETWORKS:
            if address in network:
                return ScopeDecision.deny(
                    DenialReason.METADATA_ADDRESS,
                    f"{address} is a cloud metadata endpoint",
                )

        if _in_any(address, self._deny_networks):
            return ScopeDecision.deny(DenialReason.EXCLUDED, f"{address} is in an excluded network")

        if is_reserved_address(address):
            if not self._allow_private:
                return ScopeDecision.deny(
                    DenialReason.PRIVATE_ADDRESS_DISALLOWED,
                    f"{address} is a private or special-use address",
                )
            if not _in_any(address, self._allow_networks):
                return ScopeDecision.deny(
                    DenialReason.NOT_IN_ALLOWLIST,
                    "private-address mode requires an explicit matching CIDR",
                )
            return ScopeDecision.allow(f"{address} is in the allowed lab network")

        if self._allow_networks and not _in_any(address, self._allow_networks):
            return ScopeDecision.deny(
                DenialReason.NOT_IN_ALLOWLIST,
                f"{address} is not inside an allowed network block",
            )
        return ScopeDecision.allow()

    def check_host(self, host: str) -> ScopeDecision:
        literal = ip_literal(host)
        if literal is not None:
            return self.check_ip(literal)
        return self.check_domain(host)

    def check_url(self, url: str, method: str = "GET") -> ScopeDecision:
        try:
            normalized = normalize_url(url)
        except ValidationError as exc:
            return ScopeDecision.deny(DenialReason.INVALID_TARGET, str(exc))

        parsed = urlsplit(normalized)
        if parsed.scheme not in self._allow_schemes:
            return ScopeDecision.deny(
                DenialReason.SCHEME_NOT_ALLOWED,
                f"scheme {parsed.scheme!r} is not allowed",
            )

        method_decision = self.check_method(method)
        if not method_decision.allowed:
            return method_decision

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        port_decision = self.check_port(port)
        if not port_decision.allowed:
            return port_decision

        if not parsed.hostname:
            return ScopeDecision.deny(DenialReason.INVALID_TARGET, "URL has no host")
        return self.check_host(parsed.hostname)

    def check_resolved(self, host: str, addresses: Iterable[str | IPAddress]) -> ScopeDecision:
        collected = tuple(addresses)
        if not collected:
            return ScopeDecision.deny(
                DenialReason.DNS_FAILURE, f"{host} did not resolve to any address"
            )
        for value in collected:
            decision = self.check_ip(value)
            if not decision.allowed:
                reason = decision.reason or DenialReason.NOT_IN_ALLOWLIST
                return ScopeDecision.deny(
                    reason,
                    f"{host} resolves to {value}: {decision.detail}",
                )
        return ScopeDecision.allow(f"{len(collected)} resolved address(es) allowed")
