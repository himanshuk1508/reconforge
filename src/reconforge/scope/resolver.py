"""Scope-aware DNS resolution.

Every address returned for an in-scope hostname is validated before the caller
may connect. A failure here is a scope violation, not a retryable network error.
"""

from __future__ import annotations

import ipaddress
from typing import Protocol

from reconforge.core.errors import ScopeViolation
from reconforge.scope.matcher import ScopeMatcher
from reconforge.scope.models import ScopeDecision, ip_literal

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class AddressResolver(Protocol):
    """Minimal resolver interface used by the scope guard."""

    async def resolve(self, host: str) -> tuple[Address, ...]: ...


def denial_to_violation(decision: ScopeDecision, target: str) -> ScopeViolation:
    reason = decision.reason.value if decision.reason else "scope_denied"
    return ScopeViolation(
        f"scope denied for {target}: {reason}",
        target=target,
        reason=reason,
        detail=decision.detail or None,
    )


class ScopedResolver:
    """Resolve a hostname and fail closed if any answer is out of scope."""

    def __init__(
        self,
        matcher: ScopeMatcher,
        resolver: AddressResolver,
        *,
        validate_addresses: bool = True,
    ) -> None:
        self._matcher = matcher
        self._resolver = resolver
        self._validate_addresses = validate_addresses

    async def resolve(self, host: str) -> tuple[Address, ...]:
        literal = ip_literal(host)
        if literal is not None:
            decision = self._matcher.check_ip(literal)
            if not decision.allowed:
                raise denial_to_violation(decision, host)
            return (literal,)

        decision = self._matcher.check_host(host)
        if not decision.allowed:
            raise denial_to_violation(decision, host)

        if not self._validate_addresses:
            return ()

        addresses = await self._resolver.resolve(host)
        decision = self._matcher.check_resolved(host, addresses)
        if not decision.allowed:
            raise denial_to_violation(decision, host)
        return addresses
