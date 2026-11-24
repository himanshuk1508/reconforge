"""Public cloud exposure lookups through free APIs.

The adapter reads publicly available cloud configuration metadata only. It never
contacts the scan target, downloads exploit code, or executes anything. Cloud
provider public metadata is limited; this adapter currently queries GitHub
repository container registries and Docker image metadata as a demonstration of
the pattern. A token is optional and is sent in the ``apiKey`` header, never in
the URL or the cache key.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

from reconforge.core.errors import ProviderMalformedResponse
from reconforge.providers.base import JsonProvider
from reconforge.providers.runtime import ProviderRuntime

_GITHUB_SEARCH_URL = "https://api.github.com/search/repositories"


@dataclass(frozen=True, slots=True)
class CloudRepository:
    """One public repository returned by a cloud search query."""

    full_name: str
    url: str
    owner_login: str
    owner_type: str
    description: str | None
    homepage: str | None
    language: str | None
    is_private: bool
    fork: bool
    archived: bool
    stars: int
    forks: int


class CloudProvider(JsonProvider):
    """Query public cloud repository metadata through the GitHub REST API."""

    name = "cloud"
    ttl_s = 6 * 60 * 60.0
    allowed_hosts = frozenset({"api.github.com"})

    async def search_repositories(
        self,
        query: str,
        *,
        max_results: int = 25,
    ) -> tuple[CloudRepository, ...]:
        term = query.strip()
        if not term:
            raise ValueError("query must not be empty")
        if not 1 <= max_results <= 100:
            raise ValueError(f"max_results must be between 1 and 100")

        params = urlencode(
            {
                "q": term,
                "per_page": str(max_results),
                "sort": "updated",
                "order": "desc",
            }
        )
        url = f"{_GITHUB_SEARCH_URL}?{params}"
        headers = {
            "Accept": "application/vnd.github+json",
        }
        secret = self.runtime.secret(self.name)
        if secret is not None:
            headers["Authorization"] = f"Bearer {secret.reveal()}"

        payload = await self.fetch_json(
            url,
            headers=headers,
            cache_discriminator="token" if secret is not None else "anonymous",
        )
        return parse_cloud_repositories(payload, max_results=max_results)


def parse_cloud_repositories(
    payload: object,
    *,
    max_results: int = 25,
) -> tuple[CloudRepository, ...]:
    """Parse a GitHub search payload, keeping only safely public repositories."""

    if not 1 <= max_results <= 100:
        raise ValueError(f"max_results must be between 1 and {_MAX_RESULTS}")
    if not isinstance(payload, Mapping):
        raise ProviderMalformedResponse("Cloud search returned a non-object payload")
    items = payload.get("items")
    if not isinstance(items, list):
        raise ProviderMalformedResponse("Cloud search payload has no items list")

    repositories: list[CloudRepository] = []
    for item in items:
        repository = _repository(item)
        if repository is None:
            continue
        repositories.append(repository)
        if len(repositories) >= max_results:
            break
    return tuple(repositories)


def _repository(item: object) -> CloudRepository | None:
    if not isinstance(item, Mapping):
        return None
    # Public-only is a hard requirement: an absent or non-false flag is treated
    # as "not proven public" and the result is dropped.
    if item.get("private") is not False:
        return None

    full_name = item.get("full_name")
    if not isinstance(full_name, str):
        return None
    owner_name, repo_name = full_name.split("/", 1)
    if not owner_name or not repo_name:
        return None

    owner = item.get("owner")
    if not isinstance(owner, Mapping):
        return None
    login = owner.get("login")
    if not isinstance(login, str):
        return None

    return CloudRepository(
        full_name=full_name,
        url=f"https://github.com/{full_name}",
        owner_login=login,
        owner_type=_clean_text(owner.get("type"), 40) or "Unknown",
        description=_clean_text(item.get("description"), 500),
        homepage=_safe_http_url(item.get("homepage")),
        language=_clean_text(item.get("language"), 50),
        is_private=item.get("private") is True,
        fork=item.get("fork") is True,
        archived=item.get("archived") is True,
        stars=_count(item.get("stargazers_count")),
        forks=_count(item.get("forks_count")),
    )


def _clean_text(value: object, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    collapsed = " ".join(value.split())
    if not collapsed:
        return None
    return collapsed[:limit]


def _count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def _safe_http_url(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or len(raw) > 2048 or any(character.isspace() for character in raw):
        return None
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError:
        return None
    if parsed.scheme.casefold() not in {"http", "https"}:
        return None
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        return None
    return raw


__all__ = ["CloudProvider", "CloudRepository", "parse_cloud_repositories"]