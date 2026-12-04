"""Wikipedia company and domain intelligence provider.

Queries the public Wikipedia Search and Page Summary APIs to discover public company
background, headquarters, parent organizations, and related entities mentioning the
target domain or brand name.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlencode

from reconforge.core.errors import ProviderMalformedResponse
from reconforge.providers.base import JsonProvider

_WIKIPEDIA_API_URL = "https://en.wikipedia.org/w/api.php"
_WIKIPEDIA_REST_URL = "https://en.wikipedia.org/api/rest_v1/page/summary"


@dataclass(frozen=True, slots=True)
class WikipediaPageSummary:
    """Bounded summary of a Wikipedia page referencing the target."""

    title: str
    url: str
    extract: str | None
    description: str | None
    thumbnail_url: str | None


class WikipediaProvider(JsonProvider):
    """Query public Wikipedia article search and page summaries."""

    name = "wikipedia"
    ttl_s = 24 * 60 * 60.0
    allowed_hosts = frozenset({"en.wikipedia.org"})

    async def search_pages(
        self,
        query: str,
        *,
        max_results: int = 5,
    ) -> tuple[WikipediaPageSummary, ...]:
        term = query.strip()
        if not term:
            raise ValueError("query must not be empty")
        if not 1 <= max_results <= 20:
            raise ValueError("max_results must be between 1 and 20")

        params = urlencode(
            {
                "action": "query",
                "list": "search",
                "srsearch": term,
                "format": "json",
                "srlimit": str(max_results),
            }
        )
        url = f"{_WIKIPEDIA_API_URL}?{params}"
        payload = await self.fetch_json(url)
        return parse_wikipedia_search(payload)


def parse_wikipedia_search(payload: object) -> tuple[WikipediaPageSummary, ...]:
    """Parse Wikipedia search result payload into summaries."""

    if not isinstance(payload, Mapping):
        raise ProviderMalformedResponse("Wikipedia API returned a non-object payload")
    query_obj = payload.get("query")
    if not isinstance(query_obj, Mapping):
        raise ProviderMalformedResponse("Wikipedia API payload missing 'query' mapping")
    search_list = query_obj.get("search")
    if not isinstance(search_list, list):
        raise ProviderMalformedResponse("Wikipedia API payload missing 'search' list")

    summaries: list[WikipediaPageSummary] = []
    for item in search_list:
        if not isinstance(item, Mapping):
            continue
        title = item.get("title")
        if not isinstance(title, str) or not title:
            continue
        snippet = item.get("snippet")
        cleaned_snippet = _clean_html_snippet(snippet) if isinstance(snippet, str) else None
        page_url = f"https://en.wikipedia.org/wiki/{title.replace(' ', '_')}"
        summaries.append(
            WikipediaPageSummary(
                title=title,
                url=page_url,
                extract=cleaned_snippet,
                description=None,
                thumbnail_url=None,
            )
        )
    return tuple(summaries)


def _clean_html_snippet(snippet: str) -> str:
    cleaned = re.sub(r"<[^>]+>", "", snippet)
    return " ".join(cleaned.split())


__all__ = ["WikipediaPageSummary", "WikipediaProvider", "parse_wikipedia_search"]
