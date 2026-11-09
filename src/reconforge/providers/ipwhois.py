"""IP geolocation and network intelligence through ipwho.is.

ipwho.is offers a free, keyless HTTPS endpoint. Only globally routable
addresses are sent; private, link-local, and reserved ranges never leave the
host. The service is attributed in ``docs/PASSIVE.md``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import quote

from reconforge.core.errors import ProviderError, ProviderMalformedResponse
from reconforge.providers.base import JsonProvider


@dataclass(frozen=True, slots=True)
class IpIntelSummary:
    """The IP intelligence facts ReconForge keeps from one lookup."""

    ip: str
    kind: str | None = None
    continent: str | None = None
    country: str | None = None
    country_code: str | None = None
    region: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    asn: str | None = None
    organisation: str | None = None
    isp: str | None = None
    domain: str | None = None


class IpWhoisProvider(JsonProvider):
    """Look up one address at a time with a cached, allowlisted request."""

    name = "ipwhois"
    ttl_s = 24 * 60 * 60.0
    allowed_hosts = frozenset({"ipwho.is"})

    async def lookup(self, address: str) -> IpIntelSummary:
        url = f"https://ipwho.is/{quote(address, safe=':')}"
        payload = await self.fetch_json(url)
        if not isinstance(payload, Mapping):
            raise ProviderMalformedResponse("ipwho.is returned a non-object response")
        if payload.get("success") is False:
            message = _text(payload.get("message")) or "lookup failed"
            raise ProviderError(
                f"IP intelligence lookup failed for {address}",
                detail=message,
            )
        if payload.get("success") is not True:
            raise ProviderMalformedResponse(
                "ipwho.is response has no success flag",
                detail=f"address={address}",
            )
        return _parse_summary(payload, address)


def _parse_summary(payload: Mapping[object, object], fallback: str) -> IpIntelSummary:
    connection = payload.get("connection")
    if not isinstance(connection, Mapping):
        connection = {}
    asn = _text(connection.get("asn"))
    return IpIntelSummary(
        ip=_text(payload.get("ip")) or fallback,
        kind=_text(payload.get("type")),
        continent=_text(payload.get("continent")),
        country=_text(payload.get("country")),
        country_code=_text(payload.get("country_code")),
        region=_text(payload.get("region")),
        city=_text(payload.get("city")),
        latitude=_float(payload.get("latitude")),
        longitude=_float(payload.get("longitude")),
        asn=f"AS{asn}" if asn and asn.isdigit() else None,
        organisation=_text(connection.get("org")),
        isp=_text(connection.get("isp")),
        domain=_text(connection.get("domain")),
    )


def _text(value: object) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    if isinstance(value, int | float):
        return str(value)
    return None


def _float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


__all__ = ["IpIntelSummary", "IpWhoisProvider"]
