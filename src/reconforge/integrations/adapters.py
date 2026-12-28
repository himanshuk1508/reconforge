"""Bounded adapters for optional reconnaissance binaries.

Each adapter describes the tool's capabilities, builds an argument array from
validated options, parses structured output as untrusted data, and optionally
re-checks every parsed host against a caller-supplied scope predicate. Missing
or unsupported tools are reported as skipped results, never as pipeline errors.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import ClassVar
from urllib.parse import urlsplit

from reconforge.core.cancellation import CancellationToken
from reconforge.core.errors import ToolNotFound, ValidationError
from reconforge.integrations.tools import (
    ParsedOutput,
    ToolRunner,
    ToolRunResult,
    ToolSpec,
    parse_jsonl,
)

_MAX_STRING = 512
_MAX_URL = 2048
_MAX_XML_BYTES = 8 * 1024 * 1024
_HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical", "unknown"})


@dataclass(frozen=True, slots=True)
class AdapterResult:
    """Outcome of one adapter invocation, including graceful skips."""

    adapter: str
    executed: bool
    note: str | None = None
    run: ToolRunResult | None = None
    records: tuple[dict[str, object], ...] = ()
    malformed: int = 0
    truncated: int = 0
    out_of_scope: int = 0

    @property
    def ok(self) -> bool:
        return self.run is not None and self.run.ok

    @property
    def timed_out(self) -> bool:
        return self.run is not None and self.run.timed_out

    @property
    def returncode(self) -> int | None:
        return self.run.returncode if self.run is not None else None


def _clean_text(value: object, *, limit: int = _MAX_STRING) -> str | None:
    if not isinstance(value, str):
        return None
    collapsed = " ".join(value.split())
    if not collapsed:
        return None
    return collapsed[:limit]


def _clean_host(value: object, *, limit: int = 253) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower().rstrip(".")
    if not candidate or len(candidate) > limit or not _HOST_RE.match(candidate):
        return None
    if candidate.startswith("-") or candidate.startswith(".") or ".." in candidate:
        return None
    return candidate


def _as_int(value: object, *, minimum: int, maximum: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if not minimum <= value <= maximum:
        return None
    return value


def _string_list(value: object, *, limit: int = 64) -> list[str]:
    if isinstance(value, str):
        candidates: Iterable[object] = list(value.split(","))
    elif isinstance(value, (list, tuple)):
        candidates = value
    else:
        return []
    selected: list[str] = []
    for candidate in candidates:
        cleaned = _clean_text(candidate, limit=256)
        if cleaned is not None:
            selected.append(cleaned)
        if len(selected) >= limit:
            break
    return selected


def _host_from_url(value: object) -> str | None:
    text = _clean_text(value, limit=_MAX_URL)
    if text is None:
        return None
    if "://" not in text:
        return _clean_host(text)
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return None
    return _clean_host(host)


def _target(value: object, *, name: str = "target", limit: int = 512) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a string")
    stripped = value.strip()
    if not stripped or len(stripped) > limit:
        raise ValidationError(f"{name} must be between 1 and {limit} characters")
    if any(ord(character) < 32 for character in stripped):
        raise ValidationError(f"{name} must not contain control characters")
    if stripped.startswith("-"):
        raise ValidationError(f"{name} must not start with '-'")
    return stripped


def _option(options: Mapping[str, object], key: str) -> object | None:
    return options.get(key)


def _option_string(
    options: Mapping[str, object],
    key: str,
    *,
    required: bool = False,
    limit: int = _MAX_STRING,
) -> str | None:
    value = _option(options, key)
    if value is None:
        if required:
            raise ValidationError(f"adapter option '{key}' is required")
        return None
    return _target(value, name=key, limit=limit)


def _option_ports(options: Mapping[str, object]) -> tuple[int, ...]:
    value = _option(options, "ports")
    if value is None:
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ValidationError("adapter option 'ports' must be a sequence of integers")
    ports: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
            raise ValidationError("adapter ports must be integers between 1 and 65535")
        if item not in ports:
            ports.append(item)
        if len(ports) >= 1024:
            raise ValidationError("adapter ports exceed the 1024-port limit")
    return tuple(ports)


def _option_string_tuple(
    options: Mapping[str, object],
    key: str,
    *,
    required: bool = False,
) -> tuple[str, ...]:
    value = _option(options, key)
    if value is None:
        if required:
            raise ValidationError(f"adapter option '{key}' is required")
        return ()
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ValidationError(f"adapter option '{key}' must be a sequence of strings")
    selected: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(f"adapter option '{key}' must contain non-empty strings")
        cleaned = _target(item, name=key, limit=_MAX_URL)
        if cleaned not in selected:
            selected.append(cleaned)
        if len(selected) >= 64:
            raise ValidationError(f"adapter option '{key}' exceeds the 64-item limit")
    return tuple(selected)


def _bounded_jsonl(
    text: str,
    normalize: Callable[[Mapping[str, object]], dict[str, object] | None],
    *,
    max_records: int = 1000,
) -> ParsedOutput:
    raw = parse_jsonl(text, max_records=max_records)
    records: list[dict[str, object]] = []
    malformed = raw.malformed
    for item in raw.records:
        normalized = normalize(item)
        if normalized is None:
            malformed += 1
            continue
        records.append(normalized)
    return ParsedOutput(
        records=tuple(records),
        malformed=malformed,
        truncated=raw.truncated,
    )


def _normalize_subfinder(record: Mapping[str, object]) -> dict[str, object] | None:
    host = _clean_host(record.get("host"))
    if host is None:
        return None
    result: dict[str, object] = {"host": host}
    source = _clean_text(record.get("source"), limit=128)
    if source is not None:
        result["source"] = source
    ip = _clean_text(record.get("ip"), limit=128)
    if ip is not None:
        result["ip"] = ip
    return result


def _normalize_amass(record: Mapping[str, object]) -> dict[str, object] | None:
    name = _clean_host(record.get("name") or record.get("domain"))
    if name is None:
        return None
    addresses: list[str] = []
    raw_addresses = record.get("addresses")
    if isinstance(raw_addresses, (list, tuple)):
        for item in raw_addresses:
            if isinstance(item, Mapping):
                value = _clean_text(item.get("ip"), limit=128)
            else:
                value = _clean_text(item, limit=128)
            if value is not None and value not in addresses:
                addresses.append(value)
            if len(addresses) >= 64:
                break
    result: dict[str, object] = {
        "name": name,
        "addresses": addresses,
        "sources": _string_list(record.get("sources")),
    }
    domain = _clean_host(record.get("domain"))
    if domain is not None:
        result["domain"] = domain
    return result


def _normalize_httpx(record: Mapping[str, object]) -> dict[str, object] | None:
    url = _clean_text(record.get("url") or record.get("input"), limit=_MAX_URL)
    if url is None or "://" not in url:
        return None
    host = _host_from_url(url)
    if host is None:
        return None
    result: dict[str, object] = {"url": url, "host": host}
    status = _as_int(record.get("status_code"), minimum=100, maximum=999)
    if status is not None:
        result["status_code"] = status
    title = _clean_text(record.get("title"), limit=512)
    if title is not None:
        result["title"] = title
    tech = _string_list(record.get("tech") or record.get("technologies"))
    if tech:
        result["tech"] = tech
    scheme = _clean_text(record.get("scheme"), limit=16)
    if scheme is not None:
        result["scheme"] = scheme
    return result


def _normalize_naabu(record: Mapping[str, object]) -> dict[str, object] | None:
    host = _clean_host(record.get("host") or record.get("ip"))
    if host is None:
        return None
    port = _as_int(record.get("port"), minimum=1, maximum=65535)
    if port is None:
        return None
    protocol = _clean_text(record.get("protocol"), limit=16) or "tcp"
    result: dict[str, object] = {"host": host, "port": port, "protocol": protocol.lower()}
    ip = _clean_text(record.get("ip"), limit=128)
    if ip is not None:
        result["ip"] = ip
    return result


def _normalize_nuclei(record: Mapping[str, object]) -> dict[str, object] | None:
    info = record.get("info")
    info_map: Mapping[str, object] = info if isinstance(info, Mapping) else {}
    template_id = _clean_text(
        record.get("template-id") or info_map.get("template-id") or info_map.get("templateID"),
        limit=256,
    )
    matched_at = _clean_text(
        record.get("matched-at") or record.get("matched") or record.get("host"),
        limit=_MAX_URL,
    )
    if template_id is None and matched_at is None:
        return None
    severity_text = _clean_text(info_map.get("severity"), limit=32) or "unknown"
    severity = severity_text.lower()
    if severity not in _SEVERITIES:
        severity = "unknown"
    result: dict[str, object] = {
        "template_id": template_id or "unknown",
        "severity": severity,
        "name": _clean_text(info_map.get("name"), limit=512),
        "matched_at": matched_at,
        "tags": _string_list(info_map.get("tags")),
    }
    host = _host_from_url(matched_at) if matched_at is not None else None
    if host is not None:
        result["host"] = host
    return result


def _normalize_ffuf(record: Mapping[str, object]) -> dict[str, object] | None:
    url = _clean_text(record.get("url"), limit=_MAX_URL)
    if url is None or "://" not in url:
        return None
    host = _host_from_url(url)
    if host is None:
        return None
    status = _as_int(record.get("status"), minimum=100, maximum=999)
    if status is None:
        return None
    result: dict[str, object] = {"url": url, "host": host, "status": status}
    for source, target in (
        ("length", "length"),
        ("words", "words"),
        ("lines", "lines"),
        ("duration", "duration_ns"),
    ):
        value = _as_int(record.get(source), minimum=0, maximum=2**63 - 1)
        if value is not None:
            result[target] = value
    input_value = _clean_text(record.get("input"), limit=_MAX_STRING)
    if input_value is not None:
        result["input"] = input_value
    content_type = _clean_text(record.get("content-type"), limit=128)
    if content_type is not None:
        result["content_type"] = content_type
    return result


def _parse_ffuf_document(text: str, *, max_records: int = 1000) -> ParsedOutput:
    if len(text.encode("utf-8", errors="replace")) > _MAX_XML_BYTES:
        return ParsedOutput(malformed=1, truncated=1)
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        return ParsedOutput(malformed=1)
    if not isinstance(payload, Mapping):
        return ParsedOutput(malformed=1)
    results = payload.get("results")
    if not isinstance(results, list):
        return ParsedOutput(malformed=1)
    records: list[dict[str, object]] = []
    malformed = 0
    truncated = 0
    for item in results:
        if not isinstance(item, Mapping):
            malformed += 1
            continue
        normalized = _normalize_ffuf(item)
        if normalized is None:
            malformed += 1
            continue
        if len(records) >= max_records:
            truncated += 1
            continue
        records.append(normalized)
    return ParsedOutput(records=tuple(records), malformed=malformed, truncated=truncated)


def _parse_nmap_xml(text: str, *, max_records: int = 1000) -> ParsedOutput:
    if len(text.encode("utf-8", errors="replace")) > _MAX_XML_BYTES:
        return ParsedOutput(malformed=1, truncated=1)
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        # ElementTree does not fetch external entities, but rejecting DTD and
        # entity declarations also blocks internal expansion attacks.
        return ParsedOutput(malformed=1)
    try:
        # Entity declarations were rejected above and the input is size-capped.
        root = ET.fromstring(text)  # noqa: S314
    except (ET.ParseError, ValueError):
        return ParsedOutput(malformed=1)
    records: list[dict[str, object]] = []
    malformed = 0
    truncated = 0
    for host_element in root.findall(".//host"):
        address_element = host_element.find("address")
        host = None
        if address_element is not None:
            host = _clean_host(address_element.get("addr"), limit=253)
        if host is None:
            hostnames = host_element.find("hostnames")
            if hostnames is not None:
                hostname = hostnames.find("hostname")
                if hostname is not None:
                    host = _clean_host(hostname.get("name"))
        if host is None:
            malformed += 1
            continue
        ports_element = host_element.find("ports")
        if ports_element is None:
            continue
        for port_element in ports_element.findall("port"):
            raw_port = port_element.get("portid", "")
            port = (
                _as_int(int(raw_port), minimum=1, maximum=65535)
                if raw_port.isdigit() and len(raw_port) <= 5 and raw_port.isascii()
                else None
            )
            if port is None:
                malformed += 1
                continue
            state_element = port_element.find("state")
            state = state_element.get("state") if state_element is not None else None
            if state != "open":
                continue
            service_element = port_element.find("service")
            record: dict[str, object] = {
                "host": host,
                "port": port,
                "protocol": (port_element.get("protocol") or "tcp").lower(),
                "state": "open",
            }
            if service_element is not None:
                for attribute in ("name", "product", "version", "extrainfo"):
                    value = _clean_text(service_element.get(attribute), limit=256)
                    if value is not None:
                        record[attribute] = value
            if len(records) >= max_records:
                truncated += 1
                continue
            records.append(record)
    return ParsedOutput(records=tuple(records), malformed=malformed, truncated=truncated)


def _subfinder_parser(text: str) -> Iterable[dict[str, object]]:
    return _bounded_jsonl(text, _normalize_subfinder).records


def _amass_parser(text: str) -> Iterable[dict[str, object]]:
    return _bounded_jsonl(text, _normalize_amass).records


def _httpx_parser(text: str) -> Iterable[dict[str, object]]:
    return _bounded_jsonl(text, _normalize_httpx).records


def _naabu_parser(text: str) -> Iterable[dict[str, object]]:
    return _bounded_jsonl(text, _normalize_naabu).records


def _nuclei_parser(text: str) -> Iterable[dict[str, object]]:
    return _bounded_jsonl(text, _normalize_nuclei).records


def _ffuf_parser(text: str) -> Iterable[dict[str, object]]:
    return _parse_ffuf_document(text).records


def _nmap_parser(text: str) -> Iterable[dict[str, object]]:
    return _parse_nmap_xml(text).records


def _spec(
    binary: str,
    min_version: tuple[int, ...],
    version_args: tuple[str, ...],
    capabilities: frozenset[str],
    parser: Callable[[str], Iterable[dict[str, object]]],
) -> ToolSpec:
    return ToolSpec(
        binary=binary,
        min_version=min_version,
        version_args=version_args,
        capabilities=capabilities,
        parser=parser,
    )


class ToolAdapter:
    """Base class for one bounded external-tool adapter."""

    name: ClassVar[str]
    title: ClassVar[str]
    spec: ClassVar[ToolSpec]

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        raise NotImplementedError

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        raise NotImplementedError

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        return None

    async def run(
        self,
        runner: ToolRunner,
        target: str,
        *,
        options: Mapping[str, object] | None = None,
        timeout_s: float | None = None,
        cancel: CancellationToken | None = None,
        scope_check: Callable[[str], bool] | None = None,
        require_tool: bool = False,
    ) -> AdapterResult:
        args = self.build_args(target, options or {})
        availability = await runner.detect(self.spec)
        if not availability.available:
            if require_tool:
                raise ToolNotFound(
                    f"external tool unavailable: {self.spec.binary}",
                    detail=availability.detail,
                )
            return AdapterResult(
                adapter=self.name,
                executed=False,
                note=availability.detail,
            )
        try:
            run = await runner.run(
                self.spec,
                args,
                timeout_s=timeout_s,
                cancel=cancel,
                parse=True,
            )
        except ToolNotFound as exc:
            if require_tool:
                raise
            return AdapterResult(
                adapter=self.name,
                executed=False,
                note=str(exc),
            )
        parsed = self.parse_output(run.stdout)
        kept: list[dict[str, object]] = []
        rejected = 0
        for record in parsed.records:
            if scope_check is not None:
                host = self.scope_host(record)
                if host is None:
                    rejected += 1
                    continue
                try:
                    allowed = scope_check(host)
                except Exception:
                    allowed = False
                if not allowed:
                    rejected += 1
                    continue
            kept.append(record)
        notes: list[str] = []
        if run.timed_out:
            notes.append(f"{self.name} timed out")
        elif run.returncode not in (0, None):
            notes.append(f"{self.name} exited with status {run.returncode}")
        if parsed.truncated:
            notes.append(f"{parsed.truncated} result(s) were truncated")
        if rejected:
            notes.append(f"{rejected} out-of-scope result(s) discarded")
        return AdapterResult(
            adapter=self.name,
            executed=True,
            note="; ".join(notes) if notes else None,
            run=run,
            records=tuple(kept),
            malformed=parsed.malformed,
            truncated=parsed.truncated,
            out_of_scope=rejected,
        )


class SubfinderAdapter(ToolAdapter):
    name = "subfinder"
    title = "Subfinder"
    spec: ClassVar[ToolSpec] = _spec(
        "subfinder",
        (2, 6, 0),
        ("-version",),
        frozenset({"subdomains", "passive"}),
        _subfinder_parser,
    )

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        del options
        domain = _target(target, name="target", limit=253)
        return ("-d", domain, "-json", "-silent")

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        return _bounded_jsonl(text, _normalize_subfinder, max_records=max_records)

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        return _clean_host(record.get("host"))


class AmassAdapter(ToolAdapter):
    name = "amass"
    title = "Amass"
    spec: ClassVar[ToolSpec] = _spec(
        "amass",
        (4, 0, 0),
        ("-version",),
        frozenset({"subdomains", "dns", "enumeration"}),
        _amass_parser,
    )

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        del options
        domain = _target(target, name="target", limit=253)
        return ("enum", "-passive", "-d", domain, "-json", "/dev/stdout")

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        return _bounded_jsonl(text, _normalize_amass, max_records=max_records)

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        return _clean_host(record.get("name"))


class HttpxAdapter(ToolAdapter):
    name = "httpx"
    title = "HTTPX"
    spec: ClassVar[ToolSpec] = _spec(
        "httpx",
        (1, 6, 0),
        ("-version",),
        frozenset({"http", "probe"}),
        _httpx_parser,
    )

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        del options
        value = _target(target, name="target", limit=_MAX_URL)
        return ("-u", value, "-json", "-silent", "-no-color")

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        return _bounded_jsonl(text, _normalize_httpx, max_records=max_records)

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        return _host_from_url(record.get("url"))


class NmapAdapter(ToolAdapter):
    name = "nmap"
    title = "Nmap"
    spec: ClassVar[ToolSpec] = _spec(
        "nmap",
        (7, 90),
        ("--version",),
        frozenset({"ports", "tcp", "service"}),
        _nmap_parser,
    )

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        opts = options or {}
        host = _target(target, name="target", limit=253)
        args = ["-Pn", "-sT", "-oX", "-"]
        service_detection = opts.get("service_detection")
        if service_detection is not None and not isinstance(service_detection, bool):
            raise ValidationError("adapter option 'service_detection' must be a boolean")
        if service_detection:
            args.append("-sV")
        ports = _option_ports(opts)
        if ports:
            args.extend(["-p", ",".join(str(port) for port in ports)])
        args.append(host)
        return tuple(args)

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        return _parse_nmap_xml(text, max_records=max_records)

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        return _clean_host(record.get("host"))


class NaabuAdapter(ToolAdapter):
    name = "naabu"
    title = "Naabu"
    spec: ClassVar[ToolSpec] = _spec(
        "naabu",
        (2, 3, 0),
        ("-version",),
        frozenset({"ports", "tcp"}),
        _naabu_parser,
    )

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        opts = options or {}
        host = _target(target, name="target", limit=253)
        args = ["-host", host, "-json", "-silent"]
        ports = _option_ports(opts)
        if ports:
            args.extend(["-p", ",".join(str(port) for port in ports)])
        return tuple(args)

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        return _bounded_jsonl(text, _normalize_naabu, max_records=max_records)

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        return _clean_host(record.get("host") or record.get("ip"))


class FfufAdapter(ToolAdapter):
    name = "ffuf"
    title = "FFUF"
    spec: ClassVar[ToolSpec] = _spec(
        "ffuf",
        (2, 0, 0),
        ("-V",),
        frozenset({"fuzz", "content_discovery"}),
        _ffuf_parser,
    )

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        opts = options or {}
        url = _target(target, name="target", limit=_MAX_URL)
        if "FUZZ" not in url:
            raise ValidationError("ffuf target URL must contain the FUZZ keyword")
        wordlist = _option_string(opts, "wordlist", required=True, limit=_MAX_URL)
        if wordlist is None:  # pragma: no cover - required=True raises above
            raise ValidationError("adapter option 'wordlist' is required")
        return (
            "-u",
            url,
            "-w",
            wordlist,
            "-of",
            "json",
            "-o",
            "/dev/stdout",
            "-noninteractive",
            "-s",
        )

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        return _parse_ffuf_document(text, max_records=max_records)

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        return _host_from_url(record.get("url"))


class NucleiAdapter(ToolAdapter):
    name = "nuclei"
    title = "Nuclei"
    spec: ClassVar[ToolSpec] = _spec(
        "nuclei",
        (3, 0, 0),
        ("-version",),
        frozenset({"vuln", "templates"}),
        _nuclei_parser,
    )

    def build_args(
        self,
        target: str,
        options: Mapping[str, object] | None = None,
    ) -> tuple[str, ...]:
        opts = options or {}
        value = _target(target, name="target", limit=_MAX_URL)
        templates = _option_string_tuple(opts, "templates", required=True)
        args = [
            "-u",
            value,
            "-jsonl",
            "-silent",
            "-no-color",
            "-disable-update-check",
            "-no-interactsh",
        ]
        for template in templates:
            args.extend(["-t", template])
        severity = opts.get("severity")
        if severity is not None:
            if isinstance(severity, (str, bytes)) or not isinstance(severity, Sequence):
                raise ValidationError("adapter option 'severity' must be a sequence of strings")
            values = [
                part.strip().lower() for part in severity if isinstance(part, str) and part.strip()
            ]
            if values:
                args.extend(["-severity", ",".join(values)])
        return tuple(args)

    def parse_output(self, text: str, *, max_records: int = 1000) -> ParsedOutput:
        return _bounded_jsonl(text, _normalize_nuclei, max_records=max_records)

    def scope_host(self, record: Mapping[str, object]) -> str | None:
        matched = record.get("matched_at") or record.get("host")
        if isinstance(matched, str) and "://" in matched:
            return _host_from_url(matched)
        return _clean_host(matched)


ADAPTERS: tuple[ToolAdapter, ...] = (
    SubfinderAdapter(),
    AmassAdapter(),
    HttpxAdapter(),
    NmapAdapter(),
    NaabuAdapter(),
    FfufAdapter(),
    NucleiAdapter(),
)


def get_adapter(name: str) -> ToolAdapter:
    for adapter in ADAPTERS:
        if adapter.name == name:
            return adapter
    raise ValidationError(f"unknown external tool adapter: {name}")


def tool_specs() -> tuple[ToolSpec, ...]:
    return tuple(adapter.spec for adapter in ADAPTERS)


def default_tool_runner() -> ToolRunner:
    """Return a runner pre-registered with every optional adapter spec."""

    return ToolRunner(tool_specs())


__all__ = [
    "ADAPTERS",
    "AdapterResult",
    "AmassAdapter",
    "FfufAdapter",
    "HttpxAdapter",
    "NaabuAdapter",
    "NmapAdapter",
    "NucleiAdapter",
    "SubfinderAdapter",
    "ToolAdapter",
    "default_tool_runner",
    "get_adapter",
    "tool_specs",
]
