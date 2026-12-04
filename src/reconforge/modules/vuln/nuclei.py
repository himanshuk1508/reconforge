"""User-supplied Nuclei template integration for authorized targets.

The module runs the external ``nuclei`` binary against in-scope targets using
only templates the operator supplies. It never downloads templates, never enables
out-of-band interaction, never writes to the target, and never interprets a
template result as an exploit. Template source paths and SHA-256 digests are
logged so a report can be tied back to the exact inputs.

The module is skipped when the binary is absent, the ``tools`` section is
disabled, no templates are configured, or no target passes scope validation.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ReconForgeError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    require_target,
    scope_allows_host,
    url_asset,
)

_MAX_OUTPUT_BYTES = 5 * 1024 * 1024
_MAX_TEMPLATE_BYTES = 8 * 1024 * 1024
_MAX_TEMPLATE_FILES = 500
_MAX_RESULT_STRING = 512
_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical", "unknown"})


@dataclass(frozen=True, slots=True)
class NucleiConfig:
    """Templates, bounds, and execution limits for one Nuclei run."""

    templates: tuple[str, ...] = ()
    severity: tuple[str, ...] = ()
    max_targets: int = 25
    max_results: int = 200
    timeout_s: int = 300
    request_timeout_s: int = 10
    rate_limit: int = 50

    def __post_init__(self) -> None:
        object.__setattr__(self, "templates", _string_tuple(self.templates, "templates"))
        object.__setattr__(self, "severity", _severity_tuple(self.severity))
        if not 1 <= self.max_targets <= 200:
            raise ValueError("max_targets must be between 1 and 200")
        if not 1 <= self.max_results <= 1000:
            raise ValueError("max_results must be between 1 and 1000")
        if not 1 <= self.timeout_s <= 3600:
            raise ValueError("timeout_s must be between 1 and 3600")
        if not 1 <= self.request_timeout_s <= 60:
            raise ValueError("request_timeout_s must be between 1 and 60")
        if not 1 <= self.rate_limit <= 1000:
            raise ValueError("rate_limit must be between 1 and 1000")


@dataclass(frozen=True, slots=True)
class TemplateSource:
    """One template file or directory with a stable content digest."""

    path: str
    digest: str
    files: int


@dataclass(frozen=True, slots=True)
class NucleiResult:
    """A bounded, non-destructive view of one Nuclei JSONL result."""

    template_id: str
    template_path: str | None
    name: str | None
    severity: Severity
    description: str | None
    matched_at: str | None
    host: str | None
    matcher: str | None
    result_type: str | None
    tags: tuple[str, ...]
    references: tuple[str, ...]
    extracted: tuple[str, ...]


class NucleiModule(BaseModule[NucleiConfig]):
    name = "Nuclei template scanning"
    slug = "vuln.nuclei"
    description = "Run operator-supplied Nuclei templates against authorized in-scope targets."
    category = ModuleCategory.VULN
    config_type = NucleiConfig
    requires_network = True
    requires_authorization = True
    dependencies = ("active.http",)

    async def run(self, ctx: ExecutionContext, config: NucleiConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)

        if ctx.offline:
            return _skipped(target, started_at, "the scan is offline")
        if not ctx.config.tools.enabled:
            return _skipped(target, started_at, "external tools are disabled in config.tools")
        if not config.templates:
            return _skipped(
                target,
                started_at,
                "no Nuclei templates were configured; set vuln.nuclei.templates",
            )
        binary = find_nuclei()
        if binary is None:
            return _skipped(
                target,
                started_at,
                "the nuclei binary was not found on PATH",
            )

        sources = await asyncio.to_thread(load_template_sources, config.templates)
        if not sources:
            return _skipped(
                target,
                started_at,
                "none of the configured template paths exist or contain files",
            )
        for source in sources:
            ctx.logger.info(
                "nuclei template source",
                extra={
                    "template": source.path,
                    "sha256": source.digest,
                    "files": source.files,
                },
            )

        targets = await _validated_targets(ctx, target, config.max_targets)
        if not targets:
            return _skipped(
                target,
                started_at,
                "no in-scope target passed address validation",
            )

        target_file = await asyncio.to_thread(_write_targets, targets)
        try:
            command = _build_command(binary, sources, target_file, config)
            try:
                stdout, stderr, returncode, timed_out = await _execute(command, config.timeout_s)
            except OSError as exc:
                return ModuleResult.failed(
                    module=self.slug,
                    category=self.category,
                    target=target,
                    started_at=started_at,
                    finished_at=utc_now(),
                    errors=(
                        ModuleError(
                            code="module.error",
                            message=f"could not start nuclei: {exc}",
                            retryable=False,
                            context={"module": self.slug},
                        ),
                    ),
                )
        finally:
            await asyncio.to_thread(_remove_quietly, target_file)

        errors: list[ModuleError] = []
        notes: list[str] = []
        if timed_out:
            notes.append(f"nuclei exceeded the {config.timeout_s}s timeout and was stopped")
            errors.append(
                ModuleError(
                    code="module.timeout",
                    message=f"nuclei exceeded the {config.timeout_s}s timeout",
                    retryable=False,
                    context={"module": self.slug},
                )
            )
        if returncode not in (0, None) and not timed_out:
            notes.append(f"nuclei exited with status {returncode}")
        if stderr:
            ctx.logger.debug(
                "nuclei stderr",
                extra={"module": self.slug, "stderr": stderr[-2000:]},
            )

        text = stdout.decode("utf-8", errors="replace") if stdout else ""
        parsed = parse_nuclei_jsonl(text)
        selected = parsed[: config.max_results]
        if len(parsed) > len(selected):
            notes.append(f"{len(parsed) - len(selected)} result(s) were truncated")

        digests = {source.path: source.digest for source in sources}
        digest_evidence = [
            {"path": source.path, "sha256": source.digest, "files": source.files}
            for source in sources
        ]
        assets: dict[str, Asset] = {}
        findings: list[Finding] = []
        for item in selected:
            digest = _digest_for(item.template_path, digests)
            if digest is None and len(sources) == 1:
                digest = sources[0].digest
            evidence: dict[str, object] = {
                "template_id": item.template_id,
                "template_path": item.template_path,
                "template_digest": digest,
                "template_digests": digest_evidence,
                "matched_at": item.matched_at,
                "host": item.host,
                "matcher": item.matcher,
                "type": item.result_type,
                "tags": list(item.tags),
                "extracted": list(item.extracted),
            }
            findings.append(
                Finding(
                    module=self.slug,
                    type="vuln.nuclei",
                    title=f"Nuclei: {item.name or item.template_id}",
                    description=(
                        item.description or f"Nuclei template {item.template_id} matched a target."
                    ),
                    severity=item.severity,
                    confidence=Confidence.MEDIUM,
                    asset_key=item.matched_at or target,
                    evidence=evidence,
                    references=item.references,
                    tags=("vuln", "nuclei", "template", *item.tags),
                )
            )
            if item.matched_at:
                asset = url_asset(
                    ctx,
                    item.matched_at,
                    attributes={
                        "source": self.slug,
                        "template_id": item.template_id,
                        "template_digest": digest,
                        "severity": item.severity.value,
                    },
                )
                if asset is not None:
                    assets[asset.dedupe_key] = asset

        if not selected and not timed_out and returncode in (0, None):
            notes.append("nuclei returned no matching results")
        if not selected and returncode not in (0, None):
            errors.append(
                ModuleError(
                    code="module.error",
                    message=f"nuclei exited with status {returncode}",
                    retryable=False,
                    context={"module": self.slug},
                )
            )

        metrics: dict[str, float] = {
            "targets": len(targets),
            "templates": len(sources),
            "results": len(parsed),
            "findings": len(findings),
            "returncode": returncode if returncode is not None else -1,
        }
        if timed_out:
            metrics["timed_out"] = 1

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics=metrics,
            notes=tuple(notes),
        )


def find_nuclei() -> str | None:
    """Return the Nuclei binary path, or ``None`` when it is not installed."""

    return shutil.which("nuclei")


def load_template_sources(paths: tuple[str, ...]) -> tuple[TemplateSource, ...]:
    """Resolve and digest template files and directories."""

    sources: list[TemplateSource] = []
    for raw in paths:
        candidate = Path(raw).expanduser()
        if candidate.is_file():
            sources.append(
                TemplateSource(
                    path=str(candidate),
                    digest=_digest_file(candidate),
                    files=1,
                )
            )
        elif candidate.is_dir():
            selected: list[Path] = []
            for item in candidate.rglob("*"):
                if not item.is_file():
                    continue
                selected.append(item)
                if len(selected) >= _MAX_TEMPLATE_FILES:
                    break
            selected.sort()
            if not selected:
                continue
            digest = hashlib.sha256()
            for item in selected:
                digest.update(item.relative_to(candidate).as_posix().encode("utf-8"))
                digest.update(b"\x00")
                digest.update(_digest_file(item).encode("ascii"))
            sources.append(
                TemplateSource(
                    path=str(candidate),
                    digest=digest.hexdigest(),
                    files=len(selected),
                )
            )
    return tuple(sources)


def parse_nuclei_jsonl(text: str) -> tuple[NucleiResult, ...]:
    """Parse Nuclei JSONL output into bounded result records."""

    results: list[NucleiResult] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
        except ValueError:
            continue
        if not isinstance(payload, Mapping):
            continue
        info = payload.get("info")
        info_map = info if isinstance(info, Mapping) else {}
        template_id = (
            _clean(
                payload.get("template-id")
                or info_map.get("template-id")
                or info_map.get("templateID")
            )
            or "unknown"
        )
        results.append(
            NucleiResult(
                template_id=template_id,
                template_path=_clean(payload.get("template") or payload.get("template-path")),
                name=_clean(info_map.get("name")),
                severity=_severity(info_map.get("severity")),
                description=_clean(info_map.get("description")),
                matched_at=_clean(payload.get("matched-at") or payload.get("matched")),
                host=_clean(payload.get("host")),
                matcher=_clean(payload.get("matcher-name")),
                result_type=_clean(payload.get("type")),
                tags=_string_list(info_map.get("tags")),
                references=_string_list(info_map.get("reference")),
                extracted=_string_list(payload.get("extracted-results")),
            )
        )
    return tuple(results)


async def _validated_targets(
    ctx: ExecutionContext,
    target: str,
    max_targets: int,
) -> tuple[str, ...]:
    candidates: list[str] = []
    for asset in sorted(ctx.known_assets, key=lambda item: item.normalized):
        if len(candidates) >= max_targets:
            break
        if not asset.in_scope:
            continue
        if asset.kind is AssetKind.URL:
            candidates.append(asset.normalized)
        elif asset.kind in {AssetKind.DOMAIN, AssetKind.SUBDOMAIN, AssetKind.HOST}:
            candidates.append(f"https://{asset.normalized}")
    if not candidates:
        candidates.append(f"https://{target}")

    async def validate(value: str) -> str | None:
        host = urlsplit(value).hostname
        if not host or not scope_allows_host(ctx, host):
            return None
        try:
            await ctx.scope.require_host(host)
        except ReconForgeError:
            return None
        return value

    outcomes = await asyncio.gather(*(validate(value) for value in candidates))
    selected: list[str] = []
    seen: set[str] = set()
    for outcome in outcomes:
        if outcome is None or outcome in seen:
            continue
        seen.add(outcome)
        selected.append(outcome)
        if len(selected) >= max_targets:
            break
    return tuple(selected)


def _build_command(
    binary: str,
    sources: tuple[TemplateSource, ...],
    target_file: str,
    config: NucleiConfig,
) -> list[str]:
    command = [
        binary,
        "-jsonl",
        "-silent",
        "-no-color",
        "-disable-update-check",
        "-no-interactsh",
        "-l",
        target_file,
        "-timeout",
        str(config.request_timeout_s),
        "-rate-limit",
        str(config.rate_limit),
        "-retries",
        "0",
    ]
    for source in sources:
        command.extend(["-t", source.path])
    if config.severity:
        command.extend(["-severity", ",".join(config.severity)])
    return command


async def _execute(
    command: list[str],
    timeout_s: int,
) -> tuple[bytes, str, int | None, bool]:
    process = await asyncio.create_subprocess_exec(
        *command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout_s)
    except TimeoutError:
        process.kill()
        await process.wait()
        return b"", "", None, True
    return (
        stdout[:_MAX_OUTPUT_BYTES],
        stderr.decode("utf-8", errors="replace")[:_MAX_OUTPUT_BYTES],
        process.returncode,
        False,
    )


def _write_targets(targets: tuple[str, ...]) -> str:
    descriptor, path = tempfile.mkstemp(prefix="reconforge-nuclei-", suffix=".txt")
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("\n".join(targets))
        handle.write("\n")
    return path


def _remove_quietly(path: str) -> None:
    try:
        Path(path).unlink()
    except OSError:
        return


def _digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    remaining = _MAX_TEMPLATE_BYTES
    with path.open("rb") as handle:
        while remaining > 0:
            chunk = handle.read(min(65536, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def _digest_for(path: str | None, digests: Mapping[str, str]) -> str | None:
    if path is None:
        return None
    if path in digests:
        return digests[path]
    for source, digest in digests.items():
        if path.startswith(source):
            return digest
    return None


def _severity(value: object) -> Severity:
    if isinstance(value, str):
        lowered = value.strip().casefold()
        if lowered in _SEVERITIES:
            try:
                return Severity(lowered)
            except ValueError:
                return Severity.INFO
    return Severity.INFO


def _clean(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    collapsed = " ".join(value.split())
    if not collapsed:
        return None
    return collapsed[:_MAX_RESULT_STRING]


def _string_list(value: object) -> tuple[str, ...]:
    items: list[str] = []
    if isinstance(value, str):
        raw = [part.strip() for part in value.replace(";", ",").split(",")]
    elif isinstance(value, (list, tuple)):
        raw = [item for item in value if isinstance(item, str)]
    else:
        return ()
    for item in raw:
        cleaned = _clean(item)
        if cleaned is not None and cleaned not in items:
            items.append(cleaned)
    return tuple(items)


def _string_tuple(value: object, name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{name} must be a list of strings")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{name} must contain non-empty strings")
        items.append(item.strip())
    return tuple(items)


def _severity_tuple(value: object) -> tuple[str, ...]:
    items = _string_tuple(value, "severity")
    for item in items:
        if item.casefold() not in _SEVERITIES:
            raise ValueError(f"unsupported severity: {item!r}")
    return tuple(item.casefold() for item in items)


def _skipped(target: str, started_at: datetime, note: str) -> ModuleResult:
    return ModuleResult.skipped(
        module="vuln.nuclei",
        category=ModuleCategory.VULN,
        target=target,
        started_at=started_at,
        note=note,
    )


__all__ = [
    "NucleiConfig",
    "NucleiModule",
    "NucleiResult",
    "TemplateSource",
    "find_nuclei",
    "load_template_sources",
    "parse_nuclei_jsonl",
]
