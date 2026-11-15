"""Helpers shared by fuzzing and content-discovery modules.

Fuzzing modules operate on in-scope web seeds discovered earlier in the scan.
They never invent absolute URLs from user input: wordlist entries are
normalised to relative paths, joined to a validated seed directory, and then
checked by the scope guard again. Baseline responses are profiled so a
catch-all 200 page cannot flood results with false positives.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.resources
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ConfigError, ValidationError
from reconforge.models.assets import normalize_url
from reconforge.models.enums import AssetKind
from reconforge.modules.active._shared import authority, candidate_hosts
from reconforge.net.client import HttpResult
from reconforge.scope.models import ip_literal

_MAX_WORDLIST_BYTES = 2 * 1024 * 1024
_MAX_PATH_CHARS = 256
_MAX_TOKENS = 4096
_PATH_RE = re.compile(r"^[a-z0-9._~!$&'()*+,;=:@/-]+$", re.IGNORECASE)
_EXTENSION_RE = re.compile(r"^[a-z0-9]{1,15}$")
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


@dataclass(frozen=True, slots=True)
class ResponseProfile:
    """Bounded, comparable snapshot of one HTTP response."""

    status_code: int
    content_type: str
    length: int
    digest: str
    tokens: frozenset[str]


def normalize_path(value: str) -> str | None:
    """Return a safe relative path, or ``None`` when the entry is unusable."""

    text = value.split("#", 1)[0].strip()
    if not text:
        return None
    text = text.lstrip("/")
    text = re.sub(r"/+", "/", text).rstrip("/")
    if not text or len(text) > _MAX_PATH_CHARS:
        return None
    if not _PATH_RE.match(text):
        return None
    segments = text.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        return None
    return text


def normalize_extensions(value: object) -> tuple[str, ...]:
    """Validate, deduplicate, and freeze configured extension labels."""

    if not isinstance(value, tuple | list):
        raise ValueError("extensions must be a list of strings")
    extensions: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("extensions must contain strings")
        label = item.strip().lstrip(".").casefold()
        if not _EXTENSION_RE.match(label):
            raise ValueError(f"invalid extension: {item!r}")
        if label not in extensions:
            extensions.append(label)
    if len(extensions) > 10:
        raise ValueError("extensions must contain at most 10 entries")
    return tuple(extensions)


def expand_candidates(
    words: tuple[str, ...],
    extensions: tuple[str, ...],
    limit: int,
) -> tuple[tuple[str, ...], bool]:
    """Build relative candidate paths, returning whether ``limit`` truncated."""

    if limit < 1:
        raise ValueError("limit must be positive")
    generated: list[str] = []
    seen: set[str] = set()
    truncated = False
    for word in words:
        variants = [word]
        for extension in extensions:
            variants.append(f"{word}.{extension}")
        for variant in variants:
            candidate = normalize_path(variant)
            if candidate is None or candidate in seen:
                continue
            if len(generated) >= limit:
                return tuple(generated), True
            seen.add(candidate)
            generated.append(candidate)
    return tuple(generated), truncated


async def load_path_wordlist(
    *,
    include_bundled: bool,
    path: str | None,
    limit: int,
) -> tuple[str, ...]:
    """Load bundled and optional operator paths, deduplicated in order."""

    if limit < 1:
        raise ValueError("limit must be positive")
    lines: list[str] = []
    if include_bundled:
        resource = importlib.resources.files("reconforge").joinpath("wordlists", "paths.txt")
        try:
            lines.extend(
                (await asyncio.to_thread(resource.read_text, encoding="utf-8")).splitlines()
            )
        except (OSError, UnicodeError) as exc:
            raise ConfigError("bundled path wordlist is unreadable", detail=str(exc)) from exc

    if path is not None:
        wordlist_path = await asyncio.to_thread(lambda: Path(path).expanduser())
        try:
            size = await asyncio.to_thread(lambda: wordlist_path.stat().st_size)
        except OSError as exc:
            raise ConfigError(f"cannot read wordlist: {wordlist_path}", detail=str(exc)) from exc
        if size > _MAX_WORDLIST_BYTES:
            raise ConfigError(f"wordlist is too large: {wordlist_path}")
        try:
            text = await asyncio.to_thread(wordlist_path.read_text, encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ConfigError(f"cannot read wordlist: {wordlist_path}", detail=str(exc)) from exc
        lines.extend(text.splitlines())

    words: list[str] = []
    seen: set[str] = set()
    for line in lines:
        entry = normalize_path(line)
        if entry is None or entry in seen:
            continue
        words.append(entry)
        seen.add(entry)
        if len(words) >= limit:
            break
    return tuple(words)


def seed_directories(
    ctx: ExecutionContext,
    target: str,
    limit: int,
) -> tuple[tuple[str, ...], int]:
    """Return in-scope seed directories from URL assets plus the asset count."""

    if limit < 1:
        raise ValueError("limit must be positive")
    ip_target = ip_literal(target) is not None
    selected: list[str] = []
    seen: set[str] = set()
    url_assets = 0
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.URL or not asset.in_scope:
            continue
        parsed = urlsplit(asset.normalized)
        host = (parsed.hostname or "").casefold()
        if not host:
            continue
        if host != target and (ip_target or not host.endswith(f".{target}")):
            continue
        url_assets += 1
        directory = _directory_url(asset.normalized)
        if directory is None or directory in seen or len(selected) >= limit:
            continue
        seen.add(directory)
        selected.append(directory)
    return tuple(selected), url_assets


def fallback_seed_directories(
    ctx: ExecutionContext,
    target: str,
    limit: int,
) -> tuple[str, ...]:
    """Return root seeds for the target and earlier in-scope hosts."""

    if limit < 1:
        raise ValueError("limit must be positive")
    schemes = [scheme for scheme in ("https", "http") if scheme in ctx.scope.spec.allow_schemes]
    selected: list[str] = []
    for host in candidate_hosts(ctx, target, limit):
        for scheme in schemes:
            candidate = f"{scheme}://{authority(host)}/"
            if candidate in selected:
                continue
            selected.append(candidate)
            if len(selected) >= limit:
                return tuple(selected)
    return tuple(selected)


def join_candidate(seed: str, path: str) -> str:
    """Join a validated seed directory and a validated relative path."""

    return f"{seed}{path}"


def profile_response(result: HttpResult, max_bytes: int) -> ResponseProfile:
    """Build a bounded response profile for baseline comparison."""

    content = result.content[:max_bytes]
    content_type = (result.header("content-type") or "").split(";", 1)[0].strip().casefold()
    text = result.text[:max_bytes].casefold()
    tokens = frozenset(_TOKEN_RE.findall(text)[:_MAX_TOKENS])
    return ResponseProfile(
        status_code=result.status_code,
        content_type=content_type,
        length=len(content),
        digest=hashlib.sha256(content).hexdigest(),
        tokens=tokens,
    )


def is_interesting_status(status_code: int) -> bool:
    """True for responses worth reporting as content-discovery hits."""

    return 200 <= status_code < 400 or status_code in {401, 403}


def is_soft_response(
    candidate: ResponseProfile,
    baselines: tuple[ResponseProfile, ...],
    similarity_threshold: float,
) -> bool:
    """True when ``candidate`` repeats a calibrated catch-all response."""

    for baseline in baselines:
        if candidate.status_code != baseline.status_code:
            continue
        if (
            candidate.content_type
            and baseline.content_type
            and candidate.content_type != baseline.content_type
        ):
            continue
        largest = max(candidate.length, baseline.length)
        if abs(candidate.length - baseline.length) > max(64, int(largest * 0.10)):
            continue
        if candidate.digest == baseline.digest:
            return True
        if _jaccard(candidate.tokens, baseline.tokens) >= similarity_threshold:
            return True
    return False


def _jaccard(left: frozenset[str], right: frozenset[str]) -> float:
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _directory_url(value: str) -> str | None:
    parsed = urlsplit(value)
    path = parsed.path or "/"
    if not path.endswith("/"):
        head, _, _ = path.rpartition("/")
        path = f"{head}/" if head else "/"
    try:
        return normalize_url(urlunsplit((parsed.scheme, parsed.netloc, path, "", "")))
    except ValidationError:
        return None


__all__ = [
    "ResponseProfile",
    "expand_candidates",
    "fallback_seed_directories",
    "is_interesting_status",
    "is_soft_response",
    "join_candidate",
    "load_path_wordlist",
    "normalize_extensions",
    "normalize_path",
    "profile_response",
    "seed_directories",
]
