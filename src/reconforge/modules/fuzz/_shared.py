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
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ConfigError, ReconForgeError, ScopeViolation, ValidationError
from reconforge.models.assets import Asset, normalize_domain, normalize_url
from reconforge.models.enums import AssetKind
from reconforge.models.results import ModuleError
from reconforge.modules.active._shared import authority, candidate_hosts
from reconforge.modules.passive._shared import module_error
from reconforge.net.client import HttpResult
from reconforge.scope.models import ip_literal

_MAX_WORDLIST_BYTES = 2 * 1024 * 1024
_MAX_PATH_CHARS = 256
_MAX_TOKENS = 4096
_HIT_PREFIX_BYTES = 512
_PATH_RE = re.compile(r"^[a-z0-9._~!$&'()*+,;=:@/-]+$", re.IGNORECASE)
_EXTENSION_RE = re.compile(r"^[a-z0-9]{1,15}$")
_SUFFIX_RE = re.compile(r"^[a-z0-9._~-]{1,16}$")
_PARAMETER_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")
_VHOST_FORBIDDEN = frozenset("/*?@:[]\\")
_SCHEMES = frozenset({"http", "https"})
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_ENV_RE = re.compile(r"(?m)^\s*[A-Z][A-Z0-9_]{2,}\s*=")


@dataclass(frozen=True, slots=True)
class ResponseProfile:
    """Bounded, comparable snapshot of one HTTP response."""

    status_code: int
    content_type: str
    length: int
    digest: str
    tokens: frozenset[str]


@dataclass(frozen=True, slots=True)
class ProbeHit:
    """One candidate that responded outside the calibrated baseline."""

    url: str
    seed: str
    candidate: str
    status_code: int
    content_type: str
    length: int
    digest: str
    final_url: str
    redirects: tuple[str, ...]
    elapsed_ms: float
    prefix: bytes
    body: bytes = b""
    full_length: int = 0


@dataclass(frozen=True, slots=True)
class ProbeOutcome:
    """Calibrated request outcomes shared by fuzzing modules."""

    hits: tuple[ProbeHit, ...]
    usable_seeds: tuple[str, ...]
    skipped_seeds: int
    baseline_requests: int
    baseline_failures: int
    requests: int
    soft_404: int
    not_found: int
    failed: int
    errors: tuple[ModuleError, ...]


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


def normalize_parameter(value: str) -> str | None:
    """Return a safe parameter name, or ``None`` when the entry is unusable."""

    text = value.split("#", 1)[0].strip()
    if not text or not _PARAMETER_RE.match(text):
        return None
    return text


def normalize_vhost(value: str) -> str | None:
    """Return a safe host name or label for Host-header probing."""

    text = value.split("#", 1)[0].strip().casefold()
    if not text or len(text) > 253:
        return None
    if any(char in _VHOST_FORBIDDEN for char in text):
        return None
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        return None
    if ip_literal(text) is not None:
        return None
    try:
        return normalize_domain(text)
    except ValidationError:
        return None


def normalize_schemes(value: object) -> tuple[str, ...]:
    """Validate, deduplicate, and freeze configured HTTP schemes."""

    if not isinstance(value, tuple | list):
        raise ValueError("schemes must be a list of strings")
    schemes: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("schemes must contain strings")
        scheme = item.strip().casefold()
        if scheme not in _SCHEMES:
            raise ValueError(f"invalid scheme: {item!r}")
        if scheme not in schemes:
            schemes.append(scheme)
    if not schemes:
        raise ValueError("schemes must contain at least one entry")
    return tuple(schemes)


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


def normalize_suffixes(value: object) -> tuple[str, ...]:
    """Validate, deduplicate, and freeze backup filename suffixes."""

    if not isinstance(value, tuple | list):
        raise ValueError("suffixes must be a list of strings")
    suffixes: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError("suffixes must contain strings")
        suffix = item.strip().casefold()
        if suffix and not suffix.startswith((".", "~")):
            suffix = f".{suffix}"
        if not suffix or not _SUFFIX_RE.match(suffix):
            raise ValueError(f"invalid suffix: {item!r}")
        if suffix not in suffixes:
            suffixes.append(suffix)
    if len(suffixes) > 12:
        raise ValueError("suffixes must contain at most 12 entries")
    return tuple(suffixes)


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

    return await _load_wordlist(
        resource_name="paths.txt",
        resource_label="path",
        include_bundled=include_bundled,
        path=path,
        limit=limit,
        normalizer=normalize_path,
    )


async def load_backup_wordlist(
    *,
    include_bundled: bool,
    path: str | None,
    limit: int,
) -> tuple[str, ...]:
    """Load bundled and optional operator backup paths, deduplicated in order."""

    return await _load_wordlist(
        resource_name="backups.txt",
        resource_label="backup",
        include_bundled=include_bundled,
        path=path,
        limit=limit,
        normalizer=normalize_path,
    )


async def load_parameter_wordlist(
    *,
    include_bundled: bool,
    path: str | None,
    limit: int,
) -> tuple[str, ...]:
    """Load bundled and optional operator parameter names, deduplicated in order."""

    return await _load_wordlist(
        resource_name="params.txt",
        resource_label="parameter",
        include_bundled=include_bundled,
        path=path,
        limit=limit,
        normalizer=normalize_parameter,
    )


async def load_api_wordlist(
    *,
    include_bundled: bool,
    path: str | None,
    limit: int,
) -> tuple[str, ...]:
    """Load bundled and optional operator API document paths, deduplicated in order."""

    return await _load_wordlist(
        resource_name="api.txt",
        resource_label="API document",
        include_bundled=include_bundled,
        path=path,
        limit=limit,
        normalizer=normalize_path,
    )


async def load_vhost_wordlist(
    *,
    include_bundled: bool,
    path: str | None,
    limit: int,
) -> tuple[str, ...]:
    """Load bundled and optional operator virtual-host names, deduplicated in order."""

    return await _load_wordlist(
        resource_name="vhosts.txt",
        resource_label="virtual-host",
        include_bundled=include_bundled,
        path=path,
        limit=limit,
        normalizer=normalize_vhost,
    )


async def load_graphql_wordlist(
    *,
    include_bundled: bool,
    path: str | None,
    limit: int,
) -> tuple[str, ...]:
    """Load bundled and optional operator GraphQL endpoint paths, deduplicated in order."""

    return await _load_wordlist(
        resource_name="graphql.txt",
        resource_label="GraphQL endpoint",
        include_bundled=include_bundled,
        path=path,
        limit=limit,
        normalizer=normalize_path,
    )


async def _load_wordlist(
    *,
    resource_name: str,
    resource_label: str,
    include_bundled: bool,
    path: str | None,
    limit: int,
    normalizer: Callable[[str], str | None],
) -> tuple[str, ...]:
    if limit < 1:
        raise ValueError("limit must be positive")
    lines: list[str] = []
    if include_bundled:
        resource = importlib.resources.files("reconforge").joinpath("wordlists", resource_name)
        try:
            lines.extend(
                (await asyncio.to_thread(resource.read_text, encoding="utf-8")).splitlines()
            )
        except (OSError, UnicodeError) as exc:
            raise ConfigError(
                f"bundled {resource_label} wordlist is unreadable", detail=str(exc)
            ) from exc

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
        entry = normalizer(line)
        if entry is None or entry in seen:
            continue
        words.append(entry)
        seen.add(entry)
        if len(words) >= limit:
            break
    return tuple(words)


def target_url_assets(
    ctx: ExecutionContext,
    target: str,
    limit: int | None = None,
) -> tuple[tuple[Asset, ...], int]:
    """Return in-scope URL assets in the target tree and the total count.

    ``limit`` caps the returned assets; the second value always counts every
    matching asset so callers can tell "no assets" from "too many assets".
    """

    if limit is not None and limit < 1:
        raise ValueError("limit must be positive")
    ip_target = ip_literal(target) is not None
    selected: list[Asset] = []
    total = 0
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if asset.kind is not AssetKind.URL or not asset.in_scope:
            continue
        host = (urlsplit(asset.normalized).hostname or "").casefold()
        if not host:
            continue
        if host != target and (ip_target or not host.endswith(f".{target}")):
            continue
        total += 1
        if limit is not None and len(selected) >= limit:
            continue
        selected.append(asset)
    return tuple(selected), total


def seed_directories(
    ctx: ExecutionContext,
    target: str,
    limit: int,
) -> tuple[tuple[str, ...], int]:
    """Return in-scope seed directories from URL assets plus the asset count."""

    if limit < 1:
        raise ValueError("limit must be positive")
    assets, url_assets = target_url_assets(ctx, target)
    selected: list[str] = []
    seen: set[str] = set()
    for asset in assets:
        directory = directory_url(asset.normalized)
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


def is_stable_baseline(
    profiles: tuple[ResponseProfile, ...] | list[ResponseProfile],
    similarity_threshold: float,
) -> bool:
    """True when every baseline profile repeats the first one."""

    if not profiles:
        return False
    first = profiles[0]
    return all(
        is_soft_response(profile, (first,), similarity_threshold) for profile in profiles[1:]
    )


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


def classify_backup(prefix: bytes, content_type: str) -> str:
    """Describe the likely backup content from a bounded response prefix."""

    media_type = content_type.split(";", 1)[0].strip().casefold()
    if prefix.startswith(b"PK\x03\x04"):
        return "zip"
    if prefix.startswith(b"\x1f\x8b"):
        return "gzip"
    if prefix.startswith(b"BZh"):
        return "bzip2"
    if prefix.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if prefix.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if prefix.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if len(prefix) >= 262 and prefix[257:262] == b"ustar":
        return "tar"
    head = prefix[:512].decode("utf-8", errors="ignore")
    lowered = head.casefold()
    if "<?php" in lowered[:256]:
        return "php"
    if "create table" in lowered or "insert into" in lowered or "drop table" in lowered:
        return "sql"
    if _ENV_RE.search(head):
        return "env"
    if media_type == "text/html":
        return "html"
    if media_type.startswith("text/") or b"<html" in prefix[:512].lower():
        return "text"
    if media_type in {"application/json", "application/xml"}:
        return "structured"
    return "binary"


async def probe_targets(
    ctx: ExecutionContext,
    *,
    module: str,
    seeds: tuple[str, ...],
    targets: tuple[tuple[str, str], ...],
    concurrency: int,
    baseline_samples: int,
    similarity_threshold: float,
    max_redirects: int,
    max_body_bytes: int,
    capture_body: int = 0,
) -> ProbeOutcome:
    """Calibrate each seed, then probe the requested seed/candidate pairs.

    Baselines are random paths per seed. A candidate that repeats a baseline's
    status, content type, length tolerance, and body fingerprint is counted as
    a soft-404 instead of a hit. Scope violations are reported, not retried.

    ``capture_body`` retains up to that many response bytes on each hit for
    callers that must inspect the content, such as API document detection.
    """

    if capture_body < 0:
        raise ValueError("capture_body must not be negative")
    ctx.check_cancelled()
    errors: list[ModuleError] = []
    baseline_requests = 0
    baseline_failures = 0
    skipped_seeds = 0
    baselines: dict[str, tuple[ResponseProfile, ...]] = {}

    async def build_baseline(seed: str) -> tuple[ResponseProfile, ...] | None:
        nonlocal baseline_requests, baseline_failures
        label = secrets.token_hex(6)
        profiles: list[ResponseProfile] = []
        for index in range(baseline_samples):
            ctx.check_cancelled()
            url = join_candidate(seed, f"reconforge-baseline-{label}-{index}")
            baseline_requests += 1
            try:
                result = await ctx.http.request("GET", url, max_redirects=0)
            except ScopeViolation as exc:
                errors.append(module_error(module, exc))
                return None
            except ReconForgeError:
                baseline_failures += 1
                continue
            profiles.append(profile_response(result, max_body_bytes))
        return tuple(profiles) or None

    baseline_outcomes = await asyncio.gather(*(build_baseline(seed) for seed in seeds))
    usable_seeds: list[str] = []
    for seed, profiles in zip(seeds, baseline_outcomes, strict=True):
        if profiles is None:
            skipped_seeds += 1
            continue
        baselines[seed] = profiles
        usable_seeds.append(seed)

    if not usable_seeds:
        return ProbeOutcome(
            hits=(),
            usable_seeds=(),
            skipped_seeds=skipped_seeds,
            baseline_requests=baseline_requests,
            baseline_failures=baseline_failures,
            requests=0,
            soft_404=0,
            not_found=0,
            failed=0,
            errors=tuple(errors),
        )

    semaphore = asyncio.Semaphore(concurrency)
    requests = 0
    soft_404 = 0
    not_found = 0
    failed = 0

    async def probe(seed: str, candidate: str) -> ProbeHit | None:
        nonlocal requests, soft_404, not_found, failed
        async with semaphore:
            ctx.check_cancelled()
            url = join_candidate(seed, candidate)
            if not ctx.scope.matcher.check_url(url, "GET").allowed:
                errors.append(
                    module_error(
                        module,
                        ScopeViolation(f"{url} is not in scope for {module}", target=url),
                    )
                )
                return None
            requests += 1
            try:
                result = await ctx.http.request("GET", url, max_redirects=max_redirects)
            except ScopeViolation as exc:
                errors.append(module_error(module, exc))
                return None
            except ReconForgeError as exc:
                ctx.logger.debug("%s request failed for %s: %s", module, url, exc)
                failed += 1
                return None

            profile = profile_response(result, max_body_bytes)
            if not is_interesting_status(result.status_code):
                not_found += 1
                return None
            if is_soft_response(profile, baselines[seed], similarity_threshold):
                soft_404 += 1
                return None
            return ProbeHit(
                url=url,
                seed=seed,
                candidate=candidate,
                status_code=result.status_code,
                content_type=profile.content_type,
                length=profile.length,
                digest=profile.digest,
                final_url=result.url,
                redirects=result.redirects,
                elapsed_ms=result.elapsed_ms,
                prefix=result.content[:_HIT_PREFIX_BYTES],
                body=result.content[:capture_body] if capture_body else b"",
                full_length=len(result.content),
            )

    outcomes = await asyncio.gather(
        *(probe(seed, candidate) for seed, candidate in targets if seed in baselines)
    )
    return ProbeOutcome(
        hits=tuple(hit for hit in outcomes if hit is not None),
        usable_seeds=tuple(usable_seeds),
        skipped_seeds=skipped_seeds,
        baseline_requests=baseline_requests,
        baseline_failures=baseline_failures,
        requests=requests,
        soft_404=soft_404,
        not_found=not_found,
        failed=failed,
        errors=tuple(errors),
    )


def _jaccard(left: frozenset[str], right: frozenset[str]) -> float:
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def directory_url(value: str) -> str | None:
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
    "ProbeHit",
    "ProbeOutcome",
    "ResponseProfile",
    "classify_backup",
    "directory_url",
    "expand_candidates",
    "fallback_seed_directories",
    "is_interesting_status",
    "is_soft_response",
    "is_stable_baseline",
    "join_candidate",
    "load_api_wordlist",
    "load_backup_wordlist",
    "load_graphql_wordlist",
    "load_parameter_wordlist",
    "load_path_wordlist",
    "load_vhost_wordlist",
    "normalize_extensions",
    "normalize_parameter",
    "normalize_path",
    "normalize_schemes",
    "normalize_suffixes",
    "normalize_vhost",
    "probe_targets",
    "profile_response",
    "seed_directories",
    "target_url_assets",
]
