"""Historical URL discovery through the Wayback Machine CDX API."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

from reconforge.core.errors import ProviderMalformedResponse
from reconforge.providers.base import JsonProvider

_DEFAULT_HEADER = ["original", "timestamp", "statuscode", "mimetype"]


@dataclass(frozen=True, slots=True)
class ArchivedUrl:
    """One archived URL row from the CDX index."""

    url: str
    timestamp: str
    status_code: str
    mimetype: str


class WaybackProvider(JsonProvider):
    """Page through the CDX index with resume keys."""

    name = "wayback"
    ttl_s = 12 * 60 * 60.0
    allowed_hosts = frozenset({"web.archive.org"})

    async def search(
        self,
        domain: str,
        *,
        page_size: int = 200,
        max_pages: int = 5,
        max_urls: int = 1000,
    ) -> tuple[ArchivedUrl, ...]:
        collected: dict[str, ArchivedUrl] = {}
        resume: str | None = None
        for _ in range(max(1, max_pages)):
            params = {
                "url": domain,
                "matchType": "domain",
                "output": "json",
                "fl": ",".join(_DEFAULT_HEADER),
                "collapse": "urlkey",
                "limit": str(max(1, page_size)),
                "showResumeKey": "true",
            }
            if resume:
                params["resumeKey"] = resume
            payload = await self.fetch_json(
                "https://web.archive.org/cdx/search/cdx?" + urlencode(params)
            )
            rows, next_resume = _parse_rows(payload)
            for row in rows:
                collected.setdefault(row.url, row)
                if len(collected) >= max_urls:
                    return tuple(collected.values())
            if not next_resume or next_resume == resume:
                break
            resume = next_resume
        return tuple(collected.values())


def _parse_rows(payload: object) -> tuple[tuple[ArchivedUrl, ...], str | None]:
    if not isinstance(payload, list):
        raise ProviderMalformedResponse("Wayback CDX returned a non-list response")

    header = list(_DEFAULT_HEADER)
    rows: list[ArchivedUrl] = []
    resume: str | None = None

    for raw in payload:
        if not isinstance(raw, list):
            continue
        if len(raw) == 1 and isinstance(raw[0], str):
            resume = raw[0].strip() or resume
            continue
        if raw and raw[0] == "original":
            header = [str(item) for item in raw]
            continue
        if len(raw) != len(header):
            continue
        record = dict(zip(header, raw, strict=True))
        url = record.get("original")
        if not isinstance(url, str) or not url:
            continue
        rows.append(
            ArchivedUrl(
                url=url,
                timestamp=str(record.get("timestamp", "")),
                status_code=str(record.get("statuscode", "")),
                mimetype=str(record.get("mimetype", "")),
            )
        )
    return tuple(rows), resume


__all__ = ["ArchivedUrl", "WaybackProvider"]
