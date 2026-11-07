"""Certificate Transparency lookups through crt.sh."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlencode

from reconforge.core.errors import ProviderMalformedResponse
from reconforge.providers.base import JsonProvider

_MAX_NAMES_PER_ENTRY = 100


@dataclass(frozen=True, slots=True)
class CertificateEntry:
    """One certificate returned by a CT source."""

    common_name: str
    names: tuple[str, ...]
    issuer: str
    not_before: str | None
    not_after: str | None
    serial: str | None


class CrtshProvider(JsonProvider):
    """Query crt.sh for certificates that mention a domain."""

    name = "crtsh"
    ttl_s = 24 * 60 * 60.0
    allowed_hosts = frozenset({"crt.sh"})

    async def search(
        self,
        domain: str,
        *,
        max_entries: int = 1000,
    ) -> tuple[CertificateEntry, ...]:
        merged: dict[tuple[str, str, str], CertificateEntry] = {}
        for query in (f"%.{domain}", domain):
            url = "https://crt.sh/?" + urlencode(
                {"q": query, "output": "json", "exclude": "expired"}
            )
            payload = await self.fetch_json(url)
            if not isinstance(payload, list):
                raise ProviderMalformedResponse(
                    "crt.sh returned a non-list response",
                    detail=f"query={query}",
                )
            for item in payload:
                entry = _parse_entry(item)
                if entry is None:
                    continue
                key = (entry.serial or "", entry.common_name, entry.not_before or "")
                merged.setdefault(key, entry)
                if len(merged) >= max_entries:
                    return tuple(merged.values())
        return tuple(merged.values())


def _parse_entry(item: object) -> CertificateEntry | None:
    if not isinstance(item, Mapping):
        return None
    common_name = _text(item.get("common_name")) or ""
    raw_names = _text(item.get("name_value")) or common_name
    names = tuple(
        dict.fromkeys(name.strip().casefold() for name in raw_names.splitlines() if name.strip())
    )[:_MAX_NAMES_PER_ENTRY]
    if not common_name and not names:
        return None
    return CertificateEntry(
        common_name=common_name.casefold(),
        names=names,
        issuer=_text(item.get("issuer_name")) or "",
        not_before=_text(item.get("not_before")),
        not_after=_text(item.get("not_after")),
        serial=_text(item.get("serial_number")),
    )


def _text(value: object) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    if isinstance(value, int | float):
        return str(value)
    return None


__all__ = ["CertificateEntry", "CrtshProvider"]
