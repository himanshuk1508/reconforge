"""Asset normalization and stable identity.

Normalization is a security control as much as a deduplication feature: scope
decisions, storage keys, and report rows must all agree on what a host, address,
or URL *is*. Every parser in this module rejects ambiguous input rather than
guessing.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import urlsplit, urlunsplit

import tldextract

from reconforge.core.errors import ValidationError
from reconforge.models.enums import AssetKind

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}$")
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
_HEX_RE = re.compile(r"^[0-9a-f]{40,64}$")
_URL_SCHEMES = frozenset({"http", "https"})
_CONTROL_RE = re.compile(r"[\x00-\x20\x7f]")

# The bundled Public Suffix List snapshot is used deliberately: scope decisions
# must be deterministic and must not depend on a runtime network fetch.
_EXTRACTOR = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())


def normalize_domain(value: str) -> str:
    """Return the canonical ASCII form of a DNS name, or raise."""

    candidate = value.strip().rstrip(".").casefold()
    if not candidate:
        raise ValidationError("domain name is empty")
    if _CONTROL_RE.search(candidate):
        raise ValidationError("domain name contains whitespace or control characters")
    if any(char in candidate for char in "/:@?#[]"):
        raise ValidationError(f"invalid domain name: {value!r}")
    try:
        ascii_name = candidate.encode("idna").decode("ascii").casefold()
    except UnicodeError as exc:
        raise ValidationError(f"domain name is not valid IDNA: {value!r}") from exc
    if len(ascii_name) > 253:
        raise ValidationError("domain name exceeds 253 characters")
    labels = ascii_name.split(".")
    if any(not label for label in labels):
        raise ValidationError(f"domain name has an empty label: {value!r}")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise ValidationError(f"invalid DNS label {label!r} in {value!r}")
    return ascii_name


def _looks_like_ipv4(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(part.isdigit() for part in parts)


def normalize_host(value: str) -> str:
    """Normalize a hostname or IP literal."""

    candidate = value.strip().strip("[]")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError as exc:
        if _looks_like_ipv4(candidate):
            raise ValidationError(f"invalid IPv4 address: {value!r}") from exc
        return normalize_domain(candidate)


def normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError as exc:
        raise ValidationError(f"invalid IP address: {value!r}") from exc


def normalize_netblock(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError as exc:
        raise ValidationError(f"invalid network block: {value!r}") from exc


def normalize_url(value: str) -> str:
    """Normalize an absolute HTTP(S) URL for storage and comparison."""

    raw = value.strip()
    if not raw:
        raise ValidationError("URL is empty")
    if _CONTROL_RE.search(raw):
        raise ValidationError("URL contains whitespace or control characters")
    parsed = urlsplit(raw)
    scheme = parsed.scheme.casefold()
    if scheme not in _URL_SCHEMES:
        raise ValidationError(f"unsupported URL scheme: {scheme or '(none)'}")
    if parsed.username is not None or parsed.password is not None:
        raise ValidationError("URLs with embedded credentials are not allowed")
    if not parsed.hostname:
        raise ValidationError(f"URL has no host: {value!r}")

    host = normalize_host(parsed.hostname)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError(f"URL has an invalid port: {value!r}") from exc

    default_port = 443 if scheme == "https" else 80
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != default_port:
        netloc = f"{netloc}:{port}"

    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def normalize_email(value: str) -> str:
    candidate = value.strip().casefold()
    if not _EMAIL_RE.match(candidate) or candidate.count("@") != 1:
        raise ValidationError(f"invalid email address: {value!r}")
    local, _, domain = candidate.rpartition("@")
    if not local:
        raise ValidationError(f"invalid email address: {value!r}")
    return f"{local}@{normalize_domain(domain)}"


def normalize_asn(value: str) -> str:
    match = _ASN_RE.match(value.strip())
    if not match:
        raise ValidationError(f"invalid ASN: {value!r}")
    return f"AS{int(match.group(1))}"


def normalize_text(value: str) -> str:
    collapsed = " ".join(value.split())
    if not collapsed:
        raise ValidationError("value is empty")
    return collapsed.casefold()


def normalize_fingerprint(value: str) -> str:
    candidate = value.replace(":", "").replace(" ", "").casefold()
    if not _HEX_RE.match(candidate):
        raise ValidationError(f"invalid certificate fingerprint: {value!r}")
    return candidate


def normalize_endpoint(value: str) -> str:
    parts = value.strip().split(maxsplit=1)
    if len(parts) != 2:
        raise ValidationError("endpoint must use 'METHOD URL' form")
    method, url = parts
    if not method.isalpha():
        raise ValidationError(f"invalid HTTP method: {method!r}")
    return f"{method.upper()} {normalize_url(url)}"


def normalize_service(value: str) -> str:
    match = re.match(r"^(?P<host>.+):(?P<port>\d{1,5})/(?P<proto>tcp|udp)$", value.strip())
    if not match:
        raise ValidationError("service must use 'host:port/protocol' form")
    port = int(match.group("port"))
    if not 1 <= port <= 65535:
        raise ValidationError(f"invalid service port: {port}")
    return f"{normalize_host(match.group('host'))}:{port}/{match.group('proto')}"


def normalize_asset_value(kind: AssetKind, value: str) -> str:
    """Normalize ``value`` according to its asset kind."""

    normalizers = {
        AssetKind.DOMAIN: normalize_domain,
        AssetKind.SUBDOMAIN: normalize_domain,
        AssetKind.HOST: normalize_host,
        AssetKind.IP: normalize_ip,
        AssetKind.NETBLOCK: normalize_netblock,
        AssetKind.ASN: normalize_asn,
        AssetKind.URL: normalize_url,
        AssetKind.ENDPOINT: normalize_endpoint,
        AssetKind.SERVICE: normalize_service,
        AssetKind.CERTIFICATE: normalize_fingerprint,
        AssetKind.EMAIL: normalize_email,
        AssetKind.ORGANIZATION: normalize_text,
        AssetKind.TECHNOLOGY: normalize_text,
        AssetKind.DOCUMENT: normalize_url,
        AssetKind.CLOUD_RESOURCE: normalize_host,
    }
    return normalizers[kind](value)


def registrable_domain(host: str) -> str:
    """Return the registrable domain used for per-host rate limiting."""

    try:
        return str(ipaddress.ip_address(host.strip().strip("[]")))
    except ValueError:
        pass
    extracted = _EXTRACTOR(host)
    registered = getattr(extracted, "top_domain_under_public_suffix", None)
    if registered is None:  # tldextract < 5.2 compatibility
        registered = extracted.registered_domain
    return str(registered) or host.casefold().rstrip(".")


def is_public_suffix(value: str) -> bool:
    """True when ``value`` is a public suffix rather than a registrable domain."""

    extracted = _EXTRACTOR(value.strip().rstrip("."))
    return bool(extracted.suffix) and not extracted.domain


@dataclass(frozen=True, slots=True)
class Asset:
    """A normalized entity discovered during reconnaissance."""

    kind: AssetKind
    value: str
    normalized: str
    in_scope: bool = True
    attributes: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.normalized:
            raise ValidationError("asset normalized value must not be empty")
        object.__setattr__(self, "attributes", MappingProxyType(dict(self.attributes)))

    @classmethod
    def create(
        cls,
        kind: AssetKind,
        value: str,
        *,
        in_scope: bool = True,
        attributes: Mapping[str, object] | None = None,
    ) -> Asset:
        return cls(
            kind=kind,
            value=value,
            normalized=normalize_asset_value(kind, value),
            in_scope=in_scope,
            attributes=attributes or {},
        )

    @property
    def dedupe_key(self) -> str:
        digest = hashlib.sha256(f"{self.kind.value}\x00{self.normalized}".encode())
        return digest.hexdigest()
