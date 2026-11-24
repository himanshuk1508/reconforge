"""Public GitHub repository search.

Only metadata from the public search API is read. The adapter never clones,
downloads, or executes repository content, and it deliberately drops any result
that is not explicitly public. A token is optional; without one GitHub applies
its anonymous search quota. Results are attributed to GitHub in the module.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit

from reconforge.core.errors import ProviderMalformedResponse
from reconforge.providers.base import JsonProvider

_SEARCH_URL = "https://api.github.com/search/repositories"
_API_VERSION = "2022-11-28"
_MAX_RESULTS = 100
_MAX_DESCRIPTION = 500
_MAX_TOPICS = 10
_MAX_TOPIC_LENGTH = 50
_MAX_URL_LENGTH = 2048
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_OWNER_RE = re.compile(r"^[A-Za-z0-9-]{1,100}$")


@dataclass(frozen=True, slots=True)
class GitHubRepository:
    """One public repository returned by a GitHub search."""

    full_name: str
    url: str
    owner_login: str
    owner_type: str
    owner_url: str
    description: str | None
    homepage: str | None
    language: str | None
    topics: tuple[str, ...]
    stars: int
    forks: int
    archived: bool
    fork: bool
    updated_at: str | None


class GitHubProvider(JsonProvider):
    """Search public repositories through the GitHub REST API."""

    name = "github"
    ttl_s = 6 * 60 * 60.0
    allowed_hosts = frozenset({"api.github.com"})

    async def search_repositories(
        self,
        query: str,
        *,
        max_results: int = 25,
    ) -> tuple[GitHubRepository, ...]:
        term = query.strip()
        if not term:
            raise ValueError("query must not be empty")
        if not 1 <= max_results <= _MAX_RESULTS:
            raise ValueError(f"max_results must be between 1 and {_MAX_RESULTS}")

        params = urlencode(
            {
                "q": term,
                "per_page": str(max_results),
                "sort": "updated",
                "order": "desc",
            }
        )
        url = f"{_SEARCH_URL}?{params}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": _API_VERSION,
        }
        secret = self.runtime.secret(self.name)
        if secret is not None:
            headers["Authorization"] = f"Bearer {secret.reveal()}"

        payload = await self.fetch_json(
            url,
            headers=headers,
            cache_discriminator="token" if secret is not None else "anonymous",
        )
        return parse_github_repositories(payload, max_results=max_results)


def parse_github_repositories(
    payload: object,
    *,
    max_results: int = 25,
) -> tuple[GitHubRepository, ...]:
    """Parse a search payload, skipping entries that are not safely public."""

    if not 1 <= max_results <= _MAX_RESULTS:
        raise ValueError(f"max_results must be between 1 and {_MAX_RESULTS}")
    if not isinstance(payload, Mapping):
        raise ProviderMalformedResponse("GitHub search returned a non-object payload")
    items = payload.get("items")
    if not isinstance(items, list):
        raise ProviderMalformedResponse("GitHub search payload has no items list")

    repositories: list[GitHubRepository] = []
    for item in items:
        repository = _repository(item)
        if repository is None:
            continue
        repositories.append(repository)
        if len(repositories) >= max_results:
            break
    return tuple(repositories)


def _repository(item: object) -> GitHubRepository | None:
    if not isinstance(item, Mapping):
        return None
    # Public-only is a hard requirement: an absent or non-false flag is treated
    # as "not proven public" and the result is dropped.
    if item.get("private") is not False:
        return None

    full_name = item.get("full_name")
    if not isinstance(full_name, str) or not _REPO_RE.match(full_name):
        return None
    owner_name, repo_name = full_name.split("/", 1)
    if not _OWNER_RE.match(owner_name) or repo_name in {".", ".."}:
        return None

    owner = item.get("owner")
    if not isinstance(owner, Mapping):
        return None
    login = owner.get("login")
    if not isinstance(login, str) or not _OWNER_RE.match(login):
        return None
    owner_type = _clean_text(owner.get("type"), 40) or "Unknown"

    return GitHubRepository(
        full_name=full_name,
        url=f"https://github.com/{full_name}",
        owner_login=login,
        owner_type=owner_type,
        owner_url=f"https://github.com/{login}",
        description=_clean_text(item.get("description"), _MAX_DESCRIPTION),
        homepage=_safe_http_url(item.get("homepage")),
        language=_clean_text(item.get("language"), 50),
        topics=_topics(item.get("topics")),
        stars=_count(item.get("stargazers_count")),
        forks=_count(item.get("forks_count")),
        archived=item.get("archived") is True,
        fork=item.get("fork") is True,
        updated_at=_clean_text(item.get("updated_at"), 40),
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


def _topics(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    topics: list[str] = []
    seen: set[str] = set()
    for entry in value:
        topic = _clean_text(entry, _MAX_TOPIC_LENGTH)
        if topic is None:
            continue
        key = topic.casefold()
        if key in seen:
            continue
        seen.add(key)
        topics.append(topic)
        if len(topics) >= _MAX_TOPICS:
            break
    return tuple(topics)


def _safe_http_url(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw or len(raw) > _MAX_URL_LENGTH or any(character.isspace() for character in raw):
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


__all__ = ["GitHubProvider", "GitHubRepository", "parse_github_repositories"]
