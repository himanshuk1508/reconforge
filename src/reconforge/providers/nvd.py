"""NVD CVE lookups through the public NVD API 2.0.

The adapter reads public vulnerability metadata only. It never contacts the scan
target, downloads exploit code, or executes anything. NVD applies a small
anonymous quota, so the adapter paces actual requests and caches responses for a
day; cached reads never wait. An API key is optional and is sent in the ``apiKey``
header, never in the URL or the cache key.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlsplit

from reconforge.core.errors import ProviderMalformedResponse
from reconforge.providers.base import JsonProvider
from reconforge.providers.runtime import ProviderRuntime

_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CPE_PREFIX = "cpe:2.3:"
_VERSION_RE = re.compile(r"^(\d+(?:\.\d+)*)")
_CWE_RE = re.compile(r"^CWE-\d{1,6}$")
_MAX_RESULTS = 200
_MAX_DESCRIPTION = 1000
_MAX_REFERENCES = 20
_MAX_CWE = 10
_MAX_CPE_MATCHES = 50
_MAX_URL_LENGTH = 2048
_CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


@dataclass(frozen=True, slots=True)
class CveReference:
    """One public reference attached to a CVE record."""

    url: str
    source: str | None = None
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CveCpeMatch:
    """A vulnerable CPE match, including optional version bounds."""

    criteria: str
    vendor: str
    product: str
    version: str
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None


@dataclass(frozen=True, slots=True)
class CveRecord:
    """Bounded, display-ready metadata for one NVD CVE entry."""

    cve_id: str
    description: str | None
    published: str | None
    last_modified: str | None
    vuln_status: str | None
    cvss_version: str | None
    cvss_score: float | None
    cvss_severity: str | None
    cvss_vector: str | None
    cwe_ids: tuple[str, ...]
    references: tuple[CveReference, ...]
    cpe_matches: tuple[CveCpeMatch, ...]
    cisa_kev: bool
    cisa_exploit_add: str | None
    cisa_action_due: str | None
    cisa_required_action: str | None
    cisa_vulnerability_name: str | None

    @property
    def rejected(self) -> bool:
        return (self.vuln_status or "").casefold() == "rejected"


@dataclass(frozen=True, slots=True)
class NvdSearchResult:
    """A bounded page of CVE records plus NVD's reported total."""

    total_results: int
    cves: tuple[CveRecord, ...]


class NvdProvider(JsonProvider):
    """Query the NVD CVE API with caching and provider-level pacing."""

    name = "nvd"
    ttl_s = 24 * 60 * 60.0
    allowed_hosts = frozenset({"services.nvd.nist.gov"})
    anonymous_interval_s = 6.0
    authenticated_interval_s = 0.6

    def __init__(
        self,
        runtime: ProviderRuntime,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        super().__init__(runtime)
        self._clock = clock
        self._sleep = sleep
        self._last_request_at: float | None = None
        self._pace_lock = asyncio.Lock()

    async def _before_request(self) -> None:
        """Wait for the NVD quota window before an actual request."""

        async with self._pace_lock:
            interval = (
                self.authenticated_interval_s
                if self.runtime.secret(self.name) is not None
                else self.anonymous_interval_s
            )
            now = self._clock()
            if self._last_request_at is not None:
                delay = interval - (now - self._last_request_at)
                if delay > 0:
                    await self._sleep(delay)
                    now = self._clock()
            self._last_request_at = now

    async def lookup_cve(self, cve_id: str) -> CveRecord | None:
        """Return one CVE record, or ``None`` when NVD has no such entry."""

        identifier = cve_id.strip().upper()
        if not _CVE_ID_RE.match(identifier):
            raise ValueError("cve_id must look like CVE-YYYY-NNNN")

        payload = await self.fetch_json(
            f"{_BASE_URL}?{urlencode({'cveId': identifier})}",
            headers=self._headers()[0],
            cache_discriminator=self._headers()[1],
        )
        result = parse_nvd_response(payload, max_results=1)
        if not result.cves:
            return None
        record = result.cves[0]
        return record if record.cve_id == identifier else None

    async def search_cpe(self, cpe: str, *, max_results: int = 50) -> NvdSearchResult:
        """Return CVEs whose configurations mention a CPE prefix."""

        if not valid_cpe_query(cpe):
            raise ValueError("cpe must be a CPE 2.3 prefix with vendor and product")
        if not 1 <= max_results <= _MAX_RESULTS:
            raise ValueError(f"max_results must be between 1 and {_MAX_RESULTS}")

        params = urlencode(
            {
                "virtualMatchString": cpe,
                "resultsPerPage": str(max_results),
            }
        )
        payload = await self.fetch_json(
            f"{_BASE_URL}?{params}",
            headers=self._headers()[0],
            cache_discriminator=self._headers()[1],
        )
        return parse_nvd_response(payload, max_results=max_results)

    def _headers(self) -> tuple[dict[str, str], str]:
        headers = {"Accept": "application/json"}
        secret = self.runtime.secret(self.name)
        if secret is None:
            return headers, "anonymous"
        headers["apiKey"] = secret.reveal()
        return headers, "api-key"


def parse_nvd_response(payload: object, *, max_results: int) -> NvdSearchResult:
    """Parse a bounded NVD response, skipping entries that are unsafe or malformed."""

    if not 1 <= max_results <= _MAX_RESULTS:
        raise ValueError(f"max_results must be between 1 and {_MAX_RESULTS}")
    if not isinstance(payload, Mapping):
        raise ProviderMalformedResponse("NVD returned a non-object payload")
    items = payload.get("vulnerabilities")
    if not isinstance(items, list):
        raise ProviderMalformedResponse("NVD payload has no vulnerabilities list")

    records: list[CveRecord] = []
    for item in items:
        record = _record(item)
        if record is None:
            continue
        records.append(record)
        if len(records) >= max_results:
            break
    return NvdSearchResult(
        total_results=_count(payload.get("totalResults")),
        cves=tuple(records),
    )


def parse_cpe(cpe: object) -> tuple[str, str, str, str] | None:
    """Return ``(part, vendor, product, version)`` for a CPE 2.3 prefix."""

    if not isinstance(cpe, str):
        return None
    raw = cpe.strip()
    if not raw.startswith(_CPE_PREFIX) or len(raw) > 256:
        return None
    if any(character.isspace() for character in raw):
        return None
    parts = _split_cpe(raw)
    if len(parts) < 5:
        return None
    part = parts[2].casefold()
    vendor = parts[3].casefold()
    product = parts[4].casefold()
    version = parts[5].casefold() if len(parts) > 5 and parts[5] else "*"
    if part not in {"a", "o", "h"}:
        return None
    if not vendor or vendor in {"*", "-"} or not product or product in {"*", "-"}:
        return None
    return part, vendor, product, version


def valid_cpe_query(cpe: object) -> bool:
    return parse_cpe(cpe) is not None


def match_quality(
    match: CveCpeMatch,
    *,
    vendor: str,
    product: str,
    version: str | None,
) -> str | None:
    """Classify how a vulnerable CPE match applies to a detected product.

    Returns ``exact`` for a concrete version match, ``range`` when a version
    falls inside a declared bound, ``product`` when only vendor/product are
    known, and ``None`` when the match does not apply.
    """

    if match.vendor != vendor.casefold() or match.product != product.casefold():
        return None
    if version is None:
        return "product"
    requested = version.strip()
    if match.version not in {"*", "-"}:
        return "exact" if versions_equal(requested, match.version) else None
    bounded = any(
        value is not None
        for value in (
            match.version_start_including,
            match.version_start_excluding,
            match.version_end_including,
            match.version_end_excluding,
        )
    )
    if bounded:
        return "range" if version_in_range(requested, match) else None
    return "product"


def versions_equal(left: str, right: str) -> bool:
    comparison = _compare_versions(left, right)
    if comparison is not None:
        return comparison == 0
    return left.strip().casefold() == right.strip().casefold()


def version_in_range(version: str, match: CveCpeMatch) -> bool:
    bounds: tuple[tuple[str | None, str], ...] = (
        (match.version_start_including, "start-inclusive"),
        (match.version_start_excluding, "start-exclusive"),
        (match.version_end_including, "end-inclusive"),
        (match.version_end_excluding, "end-exclusive"),
    )
    for bound, kind in bounds:
        if bound is None:
            continue
        comparison = _compare_versions(version, bound)
        if comparison is None:
            return False
        if kind == "start-inclusive" and comparison < 0:
            return False
        if kind == "start-exclusive" and comparison <= 0:
            return False
        if kind == "end-inclusive" and comparison > 0:
            return False
        if kind == "end-exclusive" and comparison >= 0:
            return False
    return True


def _record(item: object) -> CveRecord | None:
    if not isinstance(item, Mapping):
        return None
    cve = item.get("cve")
    if not isinstance(cve, Mapping):
        return None
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not _CVE_ID_RE.match(cve_id):
        return None

    cvss = _cvss(cve.get("metrics"))
    exploit_add = _clean_text(cve.get("cisaExploitAdd"), 40)
    return CveRecord(
        cve_id=cve_id,
        description=_description(cve.get("descriptions")),
        published=_clean_text(cve.get("published"), 40),
        last_modified=_clean_text(cve.get("lastModified"), 40),
        vuln_status=_clean_text(cve.get("vulnStatus"), 40),
        cvss_version=cvss[0],
        cvss_score=cvss[1],
        cvss_severity=cvss[2],
        cvss_vector=cvss[3],
        cwe_ids=_cwe_ids(cve.get("weaknesses")),
        references=_references(cve.get("references")),
        cpe_matches=_cpe_matches(cve.get("configurations")),
        cisa_kev=exploit_add is not None,
        cisa_exploit_add=exploit_add,
        cisa_action_due=_clean_text(cve.get("cisaActionDue"), 40),
        cisa_required_action=_clean_text(cve.get("cisaRequiredAction"), 500),
        cisa_vulnerability_name=_clean_text(cve.get("cisaVulnerabilityName"), 200),
    )


def _description(value: object) -> str | None:
    if not isinstance(value, list):
        return None
    fallback: str | None = None
    for entry in value:
        if not isinstance(entry, Mapping):
            continue
        text = _clean_text(entry.get("value"), _MAX_DESCRIPTION)
        if text is None:
            continue
        if entry.get("lang") == "en":
            return text
        fallback = fallback or text
    return fallback


def _cvss(
    value: object,
) -> tuple[str | None, float | None, str | None, str | None]:
    if not isinstance(value, Mapping):
        return (None, None, None, None)
    for key in _CVSS_KEYS:
        entries = value.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        entry = next(
            (
                candidate
                for candidate in entries
                if isinstance(candidate, Mapping) and candidate.get("type") == "Primary"
            ),
            entries[0],
        )
        if not isinstance(entry, Mapping):
            continue
        data = entry.get("cvssData")
        if not isinstance(data, Mapping):
            continue
        score = data.get("baseScore")
        if (
            isinstance(score, bool)
            or not isinstance(score, int | float)
            or not 0.0 <= float(score) <= 10.0
        ):
            score = None
        return (
            _clean_text(data.get("version"), 20),
            float(score) if score is not None else None,
            _clean_text(data.get("baseSeverity") or entry.get("baseSeverity"), 20),
            _clean_text(data.get("vectorString"), 200),
        )
    return (None, None, None, None)


def _cwe_ids(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    identifiers: list[str] = []
    seen: set[str] = set()
    for weakness in value:
        if not isinstance(weakness, Mapping):
            continue
        descriptions = weakness.get("description")
        if not isinstance(descriptions, list):
            continue
        for description in descriptions:
            if not isinstance(description, Mapping):
                continue
            candidate = _clean_text(description.get("value"), 20)
            if candidate is None or not _CWE_RE.match(candidate):
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            identifiers.append(candidate)
            if len(identifiers) >= _MAX_CWE:
                return tuple(identifiers)
    return tuple(identifiers)


def _references(value: object) -> tuple[CveReference, ...]:
    if not isinstance(value, list):
        return ()
    references: list[CveReference] = []
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, Mapping):
            continue
        url = _safe_http_url(entry.get("url"))
        if url is None or url in seen:
            continue
        seen.add(url)
        references.append(
            CveReference(
                url=url,
                source=_clean_text(entry.get("source"), 200),
                tags=_string_tuple(entry.get("tags"), 20, 40),
            )
        )
        if len(references) >= _MAX_REFERENCES:
            break
    return tuple(references)


def _cpe_matches(value: object) -> tuple[CveCpeMatch, ...]:
    if not isinstance(value, list):
        return ()
    matches: list[CveCpeMatch] = []
    seen: set[str] = set()

    def walk(node: object) -> None:
        if not isinstance(node, Mapping):
            return
        raw_matches = node.get("cpeMatch")
        if isinstance(raw_matches, list):
            for item in raw_matches:
                match = _cpe_match(item)
                if match is None or match.criteria in seen:
                    continue
                seen.add(match.criteria)
                matches.append(match)
        children = node.get("children")
        if isinstance(children, list):
            for child in children:
                walk(child)

    for configuration in value:
        if not isinstance(configuration, Mapping):
            continue
        nodes = configuration.get("nodes")
        if isinstance(nodes, list):
            for node in nodes:
                walk(node)
        if len(matches) >= _MAX_CPE_MATCHES:
            break
    return tuple(matches[:_MAX_CPE_MATCHES])


def _cpe_match(value: object) -> CveCpeMatch | None:
    if not isinstance(value, Mapping) or value.get("vulnerable") is not True:
        return None
    criteria = value.get("criteria")
    parsed = parse_cpe(criteria)
    if parsed is None or not isinstance(criteria, str):
        return None
    _, vendor, product, version = parsed
    return CveCpeMatch(
        criteria=criteria,
        vendor=vendor,
        product=product,
        version=version,
        version_start_including=_clean_text(value.get("versionStartIncluding"), 64),
        version_start_excluding=_clean_text(value.get("versionStartExcluding"), 64),
        version_end_including=_clean_text(value.get("versionEndIncluding"), 64),
        version_end_excluding=_clean_text(value.get("versionEndExcluding"), 64),
    )


def _split_cpe(value: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(character)
    parts.append("".join(current))
    return parts


def _compare_versions(left: str, right: str) -> int | None:
    first = _version_tuple(left)
    second = _version_tuple(right)
    if first is None or second is None:
        return None
    width = max(len(first), len(second))
    padded_first = first + (0,) * (width - len(first))
    padded_second = second + (0,) * (width - len(second))
    return (padded_first > padded_second) - (padded_first < padded_second)


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = _VERSION_RE.match(value.strip())
    if match is None:
        return None
    try:
        return tuple(int(part) for part in match.group(1).split("."))
    except ValueError:
        return None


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


def _string_tuple(value: object, limit: int, text_limit: int) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    items: list[str] = []
    seen: set[str] = set()
    for entry in value:
        text = _clean_text(entry, text_limit)
        if text is None or text in seen:
            continue
        seen.add(text)
        items.append(text)
        if len(items) >= limit:
            break
    return tuple(items)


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


__all__ = [
    "CveCpeMatch",
    "CveRecord",
    "CveReference",
    "NvdProvider",
    "NvdSearchResult",
    "match_quality",
    "parse_cpe",
    "parse_nvd_response",
    "valid_cpe_query",
    "version_in_range",
    "versions_equal",
]
