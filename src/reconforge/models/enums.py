"""Closed sets of values shared across the framework."""

from __future__ import annotations

from enum import StrEnum


class ModuleCategory(StrEnum):
    """Reconnaissance phase a module belongs to."""

    PASSIVE = "passive"
    SUBDOMAIN = "subdomain"
    ACTIVE = "active"
    FUZZ = "fuzz"
    OSINT = "osint"
    VULN = "vuln"


class ModuleStatus(StrEnum):
    """Outcome of a single module run."""

    OK = "ok"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    ERROR = "error"


class ScanStatus(StrEnum):
    """Lifecycle state of a scan record."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def terminal(self) -> bool:
        return self in {
            ScanStatus.COMPLETED,
            ScanStatus.PARTIAL,
            ScanStatus.FAILED,
            ScanStatus.CANCELLED,
        }

    @property
    def resumable(self) -> bool:
        return self in {
            ScanStatus.RUNNING,
            ScanStatus.PARTIAL,
            ScanStatus.FAILED,
            ScanStatus.CANCELLED,
        }


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AssetKind(StrEnum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    HOST = "host"
    IP = "ip"
    NETBLOCK = "netblock"
    ASN = "asn"
    URL = "url"
    ENDPOINT = "endpoint"
    SERVICE = "service"
    CERTIFICATE = "certificate"
    EMAIL = "email"
    ORGANIZATION = "organization"
    TECHNOLOGY = "technology"
    DOCUMENT = "document"
    CLOUD_RESOURCE = "cloud_resource"


class ScopeAction(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class DenialReason(StrEnum):
    """Stable machine-readable reasons for scope denials."""

    NO_ALLOWLIST = "no_allowlist"
    NOT_IN_ALLOWLIST = "not_in_allowlist"
    EXCLUDED = "excluded"
    RESERVED_ADDRESS = "reserved_address"
    PRIVATE_ADDRESS_DISALLOWED = "private_address_disallowed"
    METADATA_ADDRESS = "metadata_address"
    PORT_NOT_ALLOWED = "port_not_allowed"
    SCHEME_NOT_ALLOWED = "scheme_not_allowed"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    INVALID_TARGET = "invalid_target"
    DNS_FAILURE = "dns_failure"
    REDIRECT_LIMIT = "redirect_limit"
    REDIRECT_OUT_OF_SCOPE = "redirect_out_of_scope"
    UNSAFE_REDIRECT = "unsafe_redirect"
