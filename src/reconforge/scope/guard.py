"""Public facade used by network clients and external tool adapters."""

from __future__ import annotations

from urllib.parse import urlsplit

from reconforge.core.errors import ScopeViolation, ValidationError
from reconforge.models.assets import normalize_url
from reconforge.models.enums import DenialReason
from reconforge.scope.matcher import ScopeMatcher
from reconforge.scope.models import ScopeDecision, ScopeSpec, ip_literal
from reconforge.scope.resolver import (
    Address,
    AddressResolver,
    ScopedResolver,
    denial_to_violation,
)


class ScopeGuard:
    """Enforce authorization and scope for every outbound request."""

    def __init__(
        self,
        spec: ScopeSpec,
        resolver: AddressResolver,
        *,
        validate_addresses: bool = True,
    ) -> None:
        self.spec = spec
        self.matcher = ScopeMatcher(spec)
        self._validate_addresses = validate_addresses
        self._resolver = ScopedResolver(
            self.matcher, resolver, validate_addresses=validate_addresses
        )

    def require_authorization(self, cli_confirmed: bool) -> None:
        self.spec.require_authorization(cli_confirmed)

    async def require_url(self, url: str, method: str = "GET") -> tuple[Address, ...]:
        """Validate a URL (including its resolved addresses) or raise."""

        decision = self.matcher.check_url(url, method)
        if not decision.allowed:
            raise denial_to_violation(decision, url)

        try:
            normalized = normalize_url(url)
        except ValidationError as exc:  # pragma: no cover - matcher already validated
            denial = ScopeDecision.deny(DenialReason.INVALID_TARGET, str(exc))
            raise denial_to_violation(denial, url) from exc

        host = urlsplit(normalized).hostname
        if not host:
            denial = ScopeDecision.deny(DenialReason.INVALID_TARGET, "URL has no host")
            raise denial_to_violation(denial, url)

        literal = ip_literal(host)
        if literal is not None:
            return (literal,)
        if not self._validate_addresses:
            return ()
        return await self._resolver.resolve(host)

    async def require_host(self, host: str) -> tuple[Address, ...]:
        return await self._resolver.resolve(host)

    def require_port(self, port: int) -> None:
        """Validate a port before opening a non-HTTP connection."""

        decision = self.matcher.check_port(port)
        if not decision.allowed:
            raise denial_to_violation(decision, f"port {port}")


__all__ = [
    "Address",
    "AddressResolver",
    "ScopeGuard",
    "ScopeViolation",
]
