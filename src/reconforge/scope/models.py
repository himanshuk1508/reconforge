"""Scope specification, parsing, and decisions.

The scope file is the authoritative statement of what the operator is allowed to
touch. It is parsed once, validated strictly, and hashed so the exact policy used
for a scan can be recorded in the audit trail.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from reconforge.core.errors import AuthorizationRequired, ConfigError, ValidationError
from reconforge.models.assets import is_public_suffix, normalize_domain, normalize_ip
from reconforge.models.enums import DenialReason

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_METHOD_RE = re.compile(r"^[A-Z][A-Z0-9-]{0,15}$")
_MAX_SCOPE_BYTES = 1024 * 1024


def _mapping(value: Any, path: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValidationError(f"{path} must be a mapping")
    return value


def _unknown(mapping: Mapping[str, Any], allowed: set[str], path: str) -> None:
    extra = sorted(set(mapping) - allowed)
    if extra:
        joined = ", ".join(extra)
        raise ValidationError(f"unknown scope key(s) at {path}: {joined}")


def _boolean(mapping: Mapping[str, Any], key: str, default: bool, path: str) -> bool:
    value = mapping.get(key, default)
    if not isinstance(value, bool):
        raise ValidationError(f"{path}.{key} must be a boolean")
    return value


def _optional_string(mapping: Mapping[str, Any], key: str, path: str) -> str | None:
    value = mapping.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{path}.{key} must be a non-empty string")
    return value.strip()


def _integer(
    mapping: Mapping[str, Any],
    key: str,
    default: int,
    path: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    value = mapping.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{path}.{key} must be an integer")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{path}.{key} must be between {minimum} and {maximum}")
    return value


def _number(
    mapping: Mapping[str, Any],
    key: str,
    default: float,
    path: str,
    *,
    minimum: float,
    maximum: float,
) -> float:
    value = mapping.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValidationError(f"{path}.{key} must be a number")
    number = float(value)
    if not minimum <= number <= maximum:
        raise ValidationError(f"{path}.{key} must be between {minimum} and {maximum}")
    return number


@dataclass(frozen=True, slots=True)
class DomainRule:
    """An allowed or denied domain, optionally covering its subdomains."""

    domain: str
    include_subdomains: bool = True

    def matches(self, host: str) -> bool:
        if host == self.domain:
            return True
        return self.include_subdomains and host.endswith(f".{self.domain}")

    def to_dict(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "include_subdomains": self.include_subdomains,
        }


def _parse_domain_rule(value: Any, path: str) -> DomainRule:
    if isinstance(value, str):
        raw = value.strip()
        include_subdomains = True
    elif isinstance(value, Mapping):
        _unknown(value, {"domain", "include_subdomains"}, path)
        raw_value = value.get("domain")
        if not isinstance(raw_value, str):
            raise ValidationError(f"{path}.domain must be a string")
        raw = raw_value.strip()
        include_subdomains = _boolean(value, "include_subdomains", True, path)
    else:
        raise ValidationError(f"{path} entries must be strings or mappings")

    if raw.startswith("*."):
        raw = raw[2:]
        include_subdomains = True
    if "*" in raw:
        raise ValidationError(f"invalid wildcard scope entry: {value!r}")
    try:
        normalized = normalize_domain(raw)
    except ValidationError as exc:
        raise ValidationError(f"invalid scope domain {raw!r}: {exc}") from exc
    if is_public_suffix(normalized):
        raise ValidationError(f"scope entry {normalized!r} is a public suffix and is too broad")
    return DomainRule(domain=normalized, include_subdomains=include_subdomains)


def _parse_domains(value: Any, path: str) -> tuple[DomainRule, ...]:
    if value is None:
        return ()
    if not isinstance(value, list | tuple):
        raise ValidationError(f"{path} must be a list")
    rules = [_parse_domain_rule(item, f"{path}[{index}]") for index, item in enumerate(value)]
    unique = {(rule.domain, rule.include_subdomains): rule for rule in rules}
    return tuple(
        sorted(unique.values(), key=lambda rule: (rule.domain, not rule.include_subdomains))
    )


def _parse_networks(value: Any, path: str) -> tuple[Network, ...]:
    if value is None:
        return ()
    if not isinstance(value, list | tuple):
        raise ValidationError(f"{path} must be a list")
    networks: dict[str, Network] = {}
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ValidationError(f"{path}[{index}] must be a CIDR string")
        try:
            network = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError as exc:
            raise ValidationError(f"invalid network block {item!r}") from exc
        networks[str(network)] = network
    return tuple(
        sorted(
            networks.values(),
            key=lambda network: (network.version, int(network.network_address), network.prefixlen),
        )
    )


def _parse_ports(value: Any, path: str) -> frozenset[int] | None:
    if value is None:
        return None
    if not isinstance(value, list | tuple):
        raise ValidationError(f"{path} must be a list")
    if not value:
        raise ValidationError(f"{path} must not be empty when provided")
    ports: set[int] = set()
    for index, item in enumerate(value):
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
            raise ValidationError(f"{path}[{index}] must be a port between 1 and 65535")
        ports.add(item)
    return frozenset(ports)


def _parse_schemes(value: Any, path: str) -> frozenset[str]:
    if value is None:
        return frozenset({"http", "https"})
    if not isinstance(value, list | tuple) or not value:
        raise ValidationError(f"{path} must be a non-empty list")
    schemes: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ValidationError(f"{path}[{index}] must be a string")
        scheme = item.strip().casefold()
        if scheme not in {"http", "https"}:
            raise ValidationError(f"unsupported scheme in scope: {item!r}")
        schemes.add(scheme)
    return frozenset(schemes)


def _parse_methods(value: Any, path: str) -> frozenset[str]:
    if value is None:
        return frozenset({"GET", "HEAD"})
    if not isinstance(value, list | tuple) or not value:
        raise ValidationError(f"{path} must be a non-empty list")
    methods: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ValidationError(f"{path}[{index}] must be a string")
        method = item.strip().upper()
        if not _METHOD_RE.match(method):
            raise ValidationError(f"invalid HTTP method in scope: {item!r}")
        methods.add(method)
    return frozenset(methods)


@dataclass(frozen=True, slots=True)
class ScopeLimits:
    global_rps: float = 2.0
    per_host_rps: float = 1.0
    max_concurrency: int = 8
    request_timeout_s: float = 10.0
    max_redirects: int = 5
    allow_private_addresses: bool = False

    @classmethod
    def from_mapping(cls, value: Any, path: str = "limits") -> ScopeLimits:
        data = _mapping(value, path)
        _unknown(
            data,
            {
                "global_rps",
                "per_host_rps",
                "max_concurrency",
                "request_timeout_s",
                "max_redirects",
                "allow_private_addresses",
            },
            path,
        )
        return cls(
            global_rps=_number(data, "global_rps", 2.0, path, minimum=0.1, maximum=100.0),
            per_host_rps=_number(data, "per_host_rps", 1.0, path, minimum=0.1, maximum=100.0),
            max_concurrency=_integer(data, "max_concurrency", 8, path, minimum=1, maximum=64),
            request_timeout_s=_number(
                data, "request_timeout_s", 10.0, path, minimum=0.1, maximum=300.0
            ),
            max_redirects=_integer(data, "max_redirects", 5, path, minimum=0, maximum=20),
            allow_private_addresses=_boolean(data, "allow_private_addresses", False, path),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "global_rps": self.global_rps,
            "per_host_rps": self.per_host_rps,
            "max_concurrency": self.max_concurrency,
            "request_timeout_s": self.request_timeout_s,
            "max_redirects": self.max_redirects,
            "allow_private_addresses": self.allow_private_addresses,
        }


@dataclass(frozen=True, slots=True)
class ScopeSpec:
    """A validated, immutable scope policy."""

    version: int = 1
    authorization_reference: str | None = None
    authorization_confirmed: bool = False
    allow_domains: tuple[DomainRule, ...] = ()
    allow_ips: tuple[Network, ...] = ()
    allow_ports: frozenset[int] | None = None
    allow_schemes: frozenset[str] = field(default_factory=lambda: frozenset({"http", "https"}))
    allow_methods: frozenset[str] = field(default_factory=lambda: frozenset({"GET", "HEAD"}))
    deny_domains: tuple[DomainRule, ...] = ()
    deny_ips: tuple[Network, ...] = ()
    limits: ScopeLimits = field(default_factory=ScopeLimits)

    @classmethod
    def from_mapping(cls, value: Any, path: str = "scope") -> ScopeSpec:
        data = _mapping(value, path)
        _unknown(
            data,
            {"version", "authorization", "allow", "deny", "limits"},
            path,
        )
        version = _integer(data, "version", 1, path, minimum=1, maximum=1)
        if version != 1:
            raise ValidationError(f"{path}.version {version} is not supported")

        authorization = _mapping(data.get("authorization"), f"{path}.authorization")
        _unknown(authorization, {"reference", "confirmed"}, f"{path}.authorization")
        confirmed = _boolean(authorization, "confirmed", False, f"{path}.authorization")
        reference = _optional_string(authorization, "reference", f"{path}.authorization")

        allow = _mapping(data.get("allow"), f"{path}.allow")
        _unknown(
            allow,
            {"domains", "ips", "ports", "schemes", "methods"},
            f"{path}.allow",
        )
        deny = _mapping(data.get("deny"), f"{path}.deny")
        _unknown(deny, {"domains", "ips"}, f"{path}.deny")

        allow_domains = _parse_domains(allow.get("domains"), f"{path}.allow.domains")
        allow_ips = _parse_networks(allow.get("ips"), f"{path}.allow.ips")
        deny_domains = _parse_domains(deny.get("domains"), f"{path}.deny.domains")
        deny_ips = _parse_networks(deny.get("ips"), f"{path}.deny.ips")

        if not allow_domains and not allow_ips:
            raise ValidationError(f"{path} must allow at least one domain or network block")

        return cls(
            version=version,
            authorization_reference=reference,
            authorization_confirmed=confirmed,
            allow_domains=allow_domains,
            allow_ips=allow_ips,
            allow_ports=_parse_ports(allow.get("ports"), f"{path}.allow.ports"),
            allow_schemes=_parse_schemes(allow.get("schemes"), f"{path}.allow.schemes"),
            allow_methods=_parse_methods(allow.get("methods"), f"{path}.allow.methods"),
            deny_domains=deny_domains,
            deny_ips=deny_ips,
            limits=ScopeLimits.from_mapping(data.get("limits"), f"{path}.limits"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "authorization": {
                "reference": self.authorization_reference,
                "confirmed": self.authorization_confirmed,
            },
            "allow": {
                "domains": [rule.to_dict() for rule in self.allow_domains],
                "ips": [str(network) for network in self.allow_ips],
                "ports": sorted(self.allow_ports) if self.allow_ports is not None else None,
                "schemes": sorted(self.allow_schemes),
                "methods": sorted(self.allow_methods),
            },
            "deny": {
                "domains": [rule.to_dict() for rule in self.deny_domains],
                "ips": [str(network) for network in self.deny_ips],
            },
            "limits": self.limits.to_dict(),
        }

    @property
    def digest(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    def require_authorization(self, cli_confirmed: bool) -> None:
        """Raise unless both the file and the operator confirmed authorization."""

        if not self.authorization_confirmed:
            raise AuthorizationRequired(
                "scope file must set authorization.confirmed: true",
                detail="written authorization is required for active operations",
            )
        if not cli_confirmed:
            raise AuthorizationRequired(
                "active operations require the --authorized flag",
                detail="re-run with --authorized only if you have permission",
            )


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    """Result of a scope check, with a stable denial reason."""

    allowed: bool
    reason: DenialReason | None = None
    detail: str = ""

    def __post_init__(self) -> None:
        if self.allowed and self.reason is not None:
            raise ValueError("allowed decisions must not carry a denial reason")
        if not self.allowed and self.reason is None:
            raise ValueError("denied decisions require a reason")

    def __bool__(self) -> bool:
        return self.allowed

    @classmethod
    def allow(cls, detail: str = "") -> ScopeDecision:
        return cls(allowed=True, detail=detail)

    @classmethod
    def deny(cls, reason: DenialReason, detail: str = "") -> ScopeDecision:
        return cls(allowed=False, reason=reason, detail=detail)


def load_scope_file(path: Path) -> ScopeSpec:
    """Load and validate a YAML scope file."""

    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ConfigError(f"cannot read scope file: {path}", detail=str(exc)) from exc
    if size > _MAX_SCOPE_BYTES:
        raise ConfigError(f"scope file is too large: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigError(f"cannot read scope file: {path}", detail=str(exc)) from exc
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in scope file: {path}", detail=str(exc)) from exc
    return ScopeSpec.from_mapping(loaded, path="scope")


def ip_literal(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return an address when ``value`` is an IP literal, else ``None``."""

    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


__all__ = [
    "DomainRule",
    "Network",
    "ScopeDecision",
    "ScopeLimits",
    "ScopeSpec",
    "ip_literal",
    "load_scope_file",
    "normalize_ip",
]
