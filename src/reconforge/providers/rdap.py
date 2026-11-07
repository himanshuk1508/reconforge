"""Registration data through IANA's RDAP bootstrap and registry endpoints."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from urllib.parse import quote, urlsplit

from reconforge.core.errors import ProviderError, ProviderMalformedResponse
from reconforge.providers.base import JsonProvider

_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_BOOTSTRAP_HOSTS = frozenset({"data.iana.org"})
_BOOTSTRAP_TTL_S = 7 * 24 * 60 * 60.0
_MAX_NAMESERVERS = 100
_MAX_STATUSES = 50


@dataclass(frozen=True, slots=True)
class RdapSummary:
    """The registration facts ReconForge keeps from an RDAP response."""

    handle: str
    statuses: tuple[str, ...] = ()
    registrar: str | None = None
    events: Mapping[str, str] = field(default_factory=dict)
    nameservers: tuple[str, ...] = ()
    dnssec_signed: bool | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "events", MappingProxyType(dict(self.events)))


class RdapProvider(JsonProvider):
    """Look up domain registration data without following redirects."""

    name = "rdap"
    ttl_s = 24 * 60 * 60.0
    allowed_hosts = _BOOTSTRAP_HOSTS

    async def lookup(self, domain: str) -> RdapSummary:
        bootstrap = await self.fetch_json(_BOOTSTRAP_URL, ttl_s=_BOOTSTRAP_TTL_S)
        base = _service_base(bootstrap, domain)
        parsed = urlsplit(base)
        host = parsed.hostname
        if not host:
            raise ProviderError("RDAP bootstrap returned a URL without a host")
        url = f"{base.rstrip('/')}/domain/{quote(domain, safe='')}"
        payload = await self.fetch_json(url, allowed_hosts=frozenset({host.casefold()}))
        if not isinstance(payload, Mapping):
            raise ProviderMalformedResponse("RDAP returned a non-object response")
        return _parse_summary(payload, domain)


def _service_base(payload: object, domain: str) -> str:
    if not isinstance(payload, Mapping):
        raise ProviderMalformedResponse("RDAP bootstrap is not an object")
    services = payload.get("services")
    if not isinstance(services, list):
        raise ProviderMalformedResponse("RDAP bootstrap has no service list")

    best_length = -1
    best_urls: list[str] = []
    for entry in services:
        if not isinstance(entry, list) or len(entry) != 2:
            continue
        tlds, urls = entry
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        for tld in tlds:
            if not isinstance(tld, str):
                continue
            normalised = tld.strip().casefold()
            if not normalised:
                continue
            if domain == normalised or domain.endswith(f".{normalised}"):
                if len(normalised) > best_length:
                    best_length = len(normalised)
                    best_urls = [url for url in urls if isinstance(url, str)]
                break

    for url in best_urls:
        parsed = urlsplit(url)
        if parsed.scheme == "https" and parsed.hostname:
            return url
    raise ProviderError(
        f"no HTTPS RDAP service is published for {domain!r}",
        detail="IANA bootstrap did not list a usable endpoint",
    )


def _parse_summary(payload: Mapping[object, object], fallback_handle: str) -> RdapSummary:
    handle = _text(payload.get("ldhName")) or fallback_handle
    statuses = _string_list(payload.get("status"))[:_MAX_STATUSES]
    nameservers = _parse_nameservers(payload.get("nameservers"))
    registrar = _parse_registrar(payload.get("entities"))
    events = _parse_events(payload.get("events"))
    dnssec = payload.get("secureDNS")
    signed: bool | None = None
    if isinstance(dnssec, Mapping):
        raw_signed = dnssec.get("delegationSigned")
        if isinstance(raw_signed, bool):
            signed = raw_signed
    return RdapSummary(
        handle=handle,
        statuses=statuses,
        registrar=registrar,
        events=events,
        nameservers=nameservers,
        dnssec_signed=signed,
    )


def _parse_nameservers(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    names: list[str] = []
    for item in value:
        if isinstance(item, Mapping):
            name = _text(item.get("ldhName"))
            if name:
                names.append(name.casefold())
        if len(names) >= _MAX_NAMESERVERS:
            break
    return tuple(dict.fromkeys(names))


def _parse_events(value: object) -> dict[str, str]:
    if not isinstance(value, list):
        return {}
    events: dict[str, str] = {}
    for item in value:
        if not isinstance(item, Mapping):
            continue
        action = _text(item.get("eventAction")) or _text(item.get("action"))
        date = _text(item.get("eventDate")) or _text(item.get("date"))
        if action and date:
            events.setdefault(action.casefold(), date)
    return events


def _parse_registrar(value: object) -> str | None:
    if not isinstance(value, list):
        return None
    for entity in value:
        if not isinstance(entity, Mapping):
            continue
        roles = entity.get("roles")
        if not isinstance(roles, list):
            continue
        if not any(isinstance(role, str) and role.casefold() == "registrar" for role in roles):
            continue
        name = _vcard_name(entity.get("vcardArray"))
        if name:
            return name
    return None


def _vcard_name(value: object) -> str | None:
    if not isinstance(value, list) or len(value) != 2 or not isinstance(value[1], list):
        return None
    for item in value[1]:
        if (
            isinstance(item, list)
            and len(item) >= 4
            and item[0] == "fn"
            and isinstance(item[3], str)
        ):
            return item[3].strip() or None
    return None


def _string_list(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())


def _text(value: object) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


__all__ = ["RdapProvider", "RdapSummary"]
