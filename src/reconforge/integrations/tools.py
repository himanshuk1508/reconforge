"""Shared runner for optional external reconnaissance binaries.

External tools are accelerators, never requirements. This module is the single
place allowed to spawn a third-party binary: detection resolves an absolute
path, runs a bounded version probe, and caches the result for the process;
execution uses an argument array (never a shell), a minimal environment, a
temporary working directory, an explicit timeout, process-group termination on
timeout or cancellation, and bounded stdout/stderr capture.

All tool output is untrusted input. JSONL parsing skips malformed or oversized
records and counts them instead of failing the run.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import signal
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from reconforge.core.cancellation import CancellationToken
from reconforge.core.errors import (
    ScanCancelled,
    ToolError,
    ToolNotFound,
    ValidationError,
)

DEFAULT_TIMEOUT_S = 300.0
DEFAULT_VERSION_TIMEOUT_S = 3.0
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_VERSION_OUTPUT_BYTES = 64 * 1024
MAX_OUTPUT_RECORDS = 10_000
MAX_RECORD_CHARS = 256 * 1024
MAX_ARGV_ARGS = 256
MAX_ARG_CHARS = 4096
_KILL_GRACE_S = 2.0

_VERSION_RE = re.compile(r"(?<![A-Za-z0-9.])v?(\d+)\.(\d+)(?:\.(\d+))?")
_LOGGER = logging.getLogger("reconforge.integrations.tools")


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Static description of one optional external tool."""

    binary: str
    min_version: tuple[int, ...]
    version_args: tuple[str, ...]
    capabilities: frozenset[str]
    parser: Callable[[str], Iterable[dict[str, object]]]


@dataclass(frozen=True, slots=True)
class ParsedOutput:
    """Bounded result of parsing one tool's structured output."""

    records: tuple[dict[str, object], ...] = ()
    malformed: int = 0
    truncated: int = 0

    @property
    def count(self) -> int:
        return len(self.records)


class ToolAvailabilityStatus(StrEnum):
    """Outcome of binary detection and version probing."""

    AVAILABLE = "available"
    MISSING = "missing"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ToolAvailability:
    """Detection result for one tool specification."""

    spec: ToolSpec
    status: ToolAvailabilityStatus
    path: str | None = None
    version: tuple[int, ...] | None = None
    version_text: str | None = None
    detail: str = ""

    @property
    def available(self) -> bool:
        return self.status is ToolAvailabilityStatus.AVAILABLE

    @property
    def found(self) -> bool:
        return self.path is not None

    def to_dict(self) -> dict[str, object]:
        return {
            "binary": self.spec.binary,
            "status": self.status.value,
            "path": self.path,
            "version": self.version_text,
            "version_tuple": list(self.version) if self.version is not None else None,
            "min_version": list(self.spec.min_version),
            "capabilities": sorted(self.spec.capabilities),
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ToolRunResult:
    """Raw plus parsed outcome of one bounded external-tool invocation."""

    binary: str
    path: str
    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    parsed: ParsedOutput | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    @property
    def output_truncated(self) -> bool:
        return self.stdout_truncated or self.stderr_truncated

    def audit_detail(self) -> dict[str, object]:
        """Audit-friendly invocation metadata with bounded, non-secret argv."""

        return {
            "binary": self.binary,
            "argv": [_bounded_argument(argument) for argument in self.argv],
            "returncode": self.returncode,
            "duration_s": round(self.duration_s, 3),
            "timed_out": self.timed_out,
            "stdout_bytes": len(self.stdout.encode("utf-8", errors="replace")),
            "stderr_bytes": len(self.stderr.encode("utf-8", errors="replace")),
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "records": self.parsed.count if self.parsed is not None else 0,
            "malformed_records": self.parsed.malformed if self.parsed is not None else 0,
        }

    def to_dict(self) -> dict[str, object]:
        payload = self.audit_detail()
        payload["path"] = self.path
        return payload


@dataclass(frozen=True, slots=True)
class _ProcessOutcome:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    duration_s: float
    timed_out: bool
    cancelled: bool
    stdout_truncated: bool
    stderr_truncated: bool


def parse_jsonl_iter(text: str) -> Iterable[dict[str, object]]:
    """Yield JSON objects from JSONL text, skipping malformed lines."""

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or len(stripped) > MAX_RECORD_CHARS:
            continue
        try:
            payload = json.loads(stripped)
        except (ValueError, RecursionError):
            continue
        if not isinstance(payload, Mapping):
            continue
        if not all(isinstance(key, str) for key in payload):
            continue
        yield dict(payload)


def parse_jsonl(
    text: str,
    *,
    max_records: int = MAX_OUTPUT_RECORDS,
) -> ParsedOutput:
    """Parse bounded JSONL, counting malformed and excess records."""

    if max_records < 1:
        raise ValueError("max_records must be positive")
    records: list[dict[str, object]] = []
    malformed = 0
    truncated = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if len(stripped) > MAX_RECORD_CHARS:
            malformed += 1
            continue
        try:
            payload = json.loads(stripped)
        except (ValueError, RecursionError):
            malformed += 1
            continue
        if not isinstance(payload, Mapping) or not all(isinstance(key, str) for key in payload):
            malformed += 1
            continue
        if len(records) >= max_records:
            truncated += 1
            continue
        records.append(dict(payload))
    return ParsedOutput(records=tuple(records), malformed=malformed, truncated=truncated)


def parse_version(text: str) -> tuple[tuple[int, ...], str] | None:
    """Extract the first dotted version token from a bounded version banner."""

    for line in text.splitlines()[:20]:
        match = _VERSION_RE.search(line[:512])
        if match is None:
            continue
        parts = tuple(int(group) for group in match.groups() if group is not None)
        return parts, match.group(0).lstrip("vV")
    return None


def format_version(version: tuple[int, ...] | None) -> str | None:
    if version is None:
        return None
    return ".".join(str(part) for part in version)


def version_at_least(found: tuple[int, ...], required: tuple[int, ...]) -> bool:
    """Compare version tuples without assuming equal length."""

    width = max(len(found), len(required))
    padded_found = found + (0,) * (width - len(found))
    padded_required = required + (0,) * (width - len(required))
    return padded_found >= padded_required


# Process-lifetime cache keyed by the resolved path and spec metadata. Tests and
# long-lived embedding processes can clear it explicitly.
_DETECTION_CACHE: dict[
    tuple[str, str, tuple[str, ...], tuple[int, ...]],
    ToolAvailability,
] = {}


def clear_detection_cache() -> None:
    """Forget cached tool paths and version probes."""

    _DETECTION_CACHE.clear()


def _validate_spec(spec: ToolSpec) -> None:
    if not isinstance(spec.binary, str) or not spec.binary.strip():
        raise ValidationError("tool spec binary must be a non-empty string")
    if "/" in spec.binary or "\\" in spec.binary:
        raise ValidationError("tool spec binary must be a name, not a path")
    if not isinstance(spec.version_args, tuple) or not spec.version_args:
        raise ValidationError("tool spec version_args must be a non-empty tuple")
    if not all(isinstance(argument, str) and argument for argument in spec.version_args):
        raise ValidationError("tool spec version_args must contain non-empty strings")
    if not isinstance(spec.min_version, tuple) or not all(
        isinstance(part, int) and not isinstance(part, bool) and part >= 0
        for part in spec.min_version
    ):
        raise ValidationError("tool spec min_version must be a tuple of non-negative integers")
    if not isinstance(spec.capabilities, frozenset) or not all(
        isinstance(capability, str) and capability for capability in spec.capabilities
    ):
        raise ValidationError("tool spec capabilities must be a frozenset of strings")


def _validate_arguments(args: Sequence[str]) -> tuple[str, ...]:
    if isinstance(args, (str, bytes)):
        raise ValidationError("tool arguments must be a sequence of strings, not a string")
    if len(args) > MAX_ARGV_ARGS:
        raise ValidationError(f"tool invocation exceeds {MAX_ARGV_ARGS} arguments")
    validated: list[str] = []
    for argument in args:
        if not isinstance(argument, str):
            raise ValidationError("tool arguments must all be strings")
        if "\x00" in argument:
            raise ValidationError("tool arguments must not contain NUL bytes")
        if len(argument) > MAX_ARG_CHARS:
            raise ValidationError(f"tool argument exceeds {MAX_ARG_CHARS} characters")
        validated.append(argument)
    return tuple(validated)


def _bounded_argument(argument: str) -> str:
    if len(argument) <= 256:
        return argument
    return argument[:253] + "..."


def _minimal_environment(workdir: str) -> dict[str, str]:
    environment = {
        "HOME": workdir,
        "TMPDIR": workdir,
        "TEMP": workdir,
        "TMP": workdir,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
        "TERM": "dumb",
    }
    path = os.environ.get("PATH")
    if path:
        environment["PATH"] = path
    if os.name == "nt":  # pragma: no cover - Linux is the target platform
        for name in ("SYSTEMROOT", "COMSPEC", "PATHEXT"):
            value = os.environ.get(name)
            if value:
                environment[name] = value
    return environment


async def _read_bounded(
    stream: asyncio.StreamReader,
    limit: int,
) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    stored = 0
    truncated = False
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        remaining = limit - stored
        if remaining > 0:
            keep = chunk[:remaining]
            chunks.append(keep)
            stored += len(keep)
            if len(keep) < len(chunk):
                truncated = True
        else:
            truncated = True
    return b"".join(chunks), truncated


async def _kill_process(process: asyncio.subprocess.Process) -> None:
    """Kill the whole process group when possible, then reap the child."""

    pid = getattr(process, "pid", None)
    if os.name == "posix" and isinstance(pid, int) and pid > 0:
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            with contextlib.suppress(ProcessLookupError, OSError):
                process.kill()
    else:
        with contextlib.suppress(ProcessLookupError, OSError):
            process.kill()
    with contextlib.suppress(TimeoutError, ProcessLookupError, OSError, AttributeError):
        await asyncio.wait_for(process.wait(), timeout=_KILL_GRACE_S)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


async def _run_process(
    argv: tuple[str, ...],
    *,
    timeout_s: float,
    cancel: CancellationToken | None,
    max_output_bytes: int,
) -> _ProcessOutcome:
    if timeout_s <= 0:
        raise ValidationError("tool timeout must be positive")
    if max_output_bytes < 1:
        raise ValidationError("tool output cap must be positive")
    if cancel is not None:
        cancel.raise_if_cancelled()

    started = time.perf_counter()
    workdir = tempfile.mkdtemp(prefix="reconforge-tool-")
    process: asyncio.subprocess.Process | None = None
    cancel_task: asyncio.Task[Any] | None = None
    stream_tasks: list[asyncio.Task[Any]] = []
    main_task: asyncio.Task[Any] | None = None
    timed_out = False
    cancelled = False
    try:
        environment = _minimal_environment(workdir)
        spawn_kwargs: dict[str, Any] = {
            "stdin": asyncio.subprocess.DEVNULL,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
            "cwd": workdir,
            "env": environment,
        }
        if os.name == "posix":
            spawn_kwargs["start_new_session"] = True
        process = await asyncio.create_subprocess_exec(*argv, **spawn_kwargs)

        stdout_stream = getattr(process, "stdout", None)
        stderr_stream = getattr(process, "stderr", None)
        streaming = isinstance(stdout_stream, asyncio.StreamReader) and isinstance(
            stderr_stream, asyncio.StreamReader
        )
        fallback_output: tuple[bytes, bytes] = (b"", b"")
        stdout_truncated = False
        stderr_truncated = False

        if streaming:
            if not isinstance(stdout_stream, asyncio.StreamReader) or not isinstance(
                stderr_stream, asyncio.StreamReader
            ):  # pragma: no cover - guarded by the isinstance check above
                raise ToolError("external tool streams are not asyncio streams")
            stdout_task = asyncio.create_task(_read_bounded(stdout_stream, max_output_bytes))
            stderr_task = asyncio.create_task(_read_bounded(stderr_stream, max_output_bytes))
            stream_tasks = [stdout_task, stderr_task]
            main_task = asyncio.create_task(process.wait())
        else:
            main_task = asyncio.create_task(process.communicate())

        waiters: set[asyncio.Task[Any]] = {main_task}
        if cancel is not None:
            cancel_task = asyncio.create_task(cancel.wait())
            waiters.add(cancel_task)

        done, _pending = await asyncio.wait(
            waiters,
            timeout=timeout_s,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if not done:
            timed_out = True
            await _kill_process(process)
        elif cancel_task is not None and cancel_task in done:
            cancelled = True
            await _kill_process(process)

        if cancel_task is not None:
            if not cancel_task.done():
                cancel_task.cancel()
            with contextlib.suppress(ScanCancelled, asyncio.CancelledError):
                await cancel_task

        if main_task is not None and not main_task.done():
            try:
                await asyncio.wait_for(asyncio.shield(main_task), timeout=_KILL_GRACE_S)
            except (TimeoutError, asyncio.CancelledError, ProcessLookupError, OSError):
                main_task.cancel()

        if streaming and stream_tasks:
            results = await asyncio.gather(*stream_tasks, return_exceptions=True)
            stdout = b""
            stderr = b""
            if isinstance(results[0], tuple):
                stdout, stdout_truncated = results[0]
            if isinstance(results[1], tuple):
                stderr, stderr_truncated = results[1]
        elif main_task is not None and not main_task.cancelled():
            try:
                fallback_output = main_task.result()
            except TimeoutError:
                timed_out = True
                await _kill_process(process)
                fallback_output = (b"", b"")
            except (ProcessLookupError, OSError):
                fallback_output = (b"", b"")
            stdout, stderr = fallback_output
            if len(stdout) > max_output_bytes:
                stdout = stdout[:max_output_bytes]
                stdout_truncated = True
            if len(stderr) > max_output_bytes:
                stderr = stderr[:max_output_bytes]
                stderr_truncated = True
        else:
            stdout = b""
            stderr = b""

        returncode = getattr(process, "returncode", None)
        if returncode is None and main_task is not None and main_task.done():
            try:
                result = main_task.result()
            except (TimeoutError, ProcessLookupError, OSError):
                result = None
            if isinstance(result, int):
                returncode = result
        if timed_out or cancelled:
            returncode = None

        return _ProcessOutcome(
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            duration_s=time.perf_counter() - started,
            timed_out=timed_out,
            cancelled=cancelled,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
        )
    except FileNotFoundError as exc:
        raise ToolNotFound(f"tool binary could not be executed: {argv[0]}") from exc
    except OSError as exc:
        raise ToolError(
            f"could not start external tool: {argv[0]}",
            detail=str(exc),
        ) from exc
    finally:
        if cancel_task is not None and not cancel_task.done():
            cancel_task.cancel()
            with contextlib.suppress(ScanCancelled, asyncio.CancelledError):
                await cancel_task
        for task in stream_tasks:
            if not task.done():
                task.cancel()
        if stream_tasks:
            await asyncio.gather(*stream_tasks, return_exceptions=True)
        if main_task is not None and not main_task.done():
            main_task.cancel()
            with contextlib.suppress(ScanCancelled, asyncio.CancelledError, TimeoutError, OSError):
                await main_task
        await asyncio.to_thread(shutil.rmtree, workdir, True)


class ToolRunner:
    """Registry, detector, bounded executor, and parser facade for tools."""

    def __init__(
        self,
        specs: Iterable[ToolSpec] = (),
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        version_timeout_s: float = DEFAULT_VERSION_TIMEOUT_S,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> None:
        self._specs: dict[str, ToolSpec] = {}
        self._timeout_s = timeout_s
        self._version_timeout_s = version_timeout_s
        self._max_output_bytes = max_output_bytes
        for spec in specs:
            self.register(spec)

    def register(self, spec: ToolSpec) -> None:
        _validate_spec(spec)
        if spec.binary in self._specs:
            raise ToolError(f"duplicate tool spec: {spec.binary}")
        self._specs[spec.binary] = spec

    @property
    def specs(self) -> tuple[ToolSpec, ...]:
        return tuple(self._specs[name] for name in sorted(self._specs))

    def get_spec(self, tool: str | ToolSpec) -> ToolSpec:
        if isinstance(tool, ToolSpec):
            _validate_spec(tool)
            return tool
        try:
            return self._specs[tool]
        except KeyError as exc:
            raise ValidationError(f"unknown external tool: {tool}") from exc

    async def detect(
        self,
        tool: str | ToolSpec,
        *,
        refresh: bool = False,
    ) -> ToolAvailability:
        spec = self.get_spec(tool)
        path = shutil.which(spec.binary)
        cache_key = (spec.binary, path or "", spec.version_args, spec.min_version)
        if not refresh and cache_key in _DETECTION_CACHE:
            return _DETECTION_CACHE[cache_key]
        if path is None:
            availability = ToolAvailability(
                spec=spec,
                status=ToolAvailabilityStatus.MISSING,
                detail=f"{spec.binary} was not found on PATH",
            )
            _DETECTION_CACHE[cache_key] = availability
            return availability

        try:
            outcome = await _run_process(
                (path, *spec.version_args),
                timeout_s=self._version_timeout_s,
                cancel=None,
                max_output_bytes=MAX_VERSION_OUTPUT_BYTES,
            )
        except ToolError as exc:
            availability = ToolAvailability(
                spec=spec,
                status=ToolAvailabilityStatus.ERROR,
                path=path,
                detail=f"version probe failed: {exc}",
            )
            _DETECTION_CACHE[cache_key] = availability
            return availability

        combined = _decode(outcome.stdout) + "\n" + _decode(outcome.stderr)
        parsed = parse_version(combined)
        if outcome.timed_out:
            availability = ToolAvailability(
                spec=spec,
                status=ToolAvailabilityStatus.ERROR,
                path=path,
                detail=f"version probe exceeded {self._version_timeout_s:g}s",
            )
        elif parsed is None:
            availability = ToolAvailability(
                spec=spec,
                status=ToolAvailabilityStatus.ERROR,
                path=path,
                detail="could not parse tool version from version probe output",
            )
        else:
            version, version_text = parsed
            if version_at_least(version, spec.min_version):
                availability = ToolAvailability(
                    spec=spec,
                    status=ToolAvailabilityStatus.AVAILABLE,
                    path=path,
                    version=version,
                    version_text=version_text,
                    detail=f"{spec.binary} {version_text} at {path}",
                )
            else:
                availability = ToolAvailability(
                    spec=spec,
                    status=ToolAvailabilityStatus.UNSUPPORTED,
                    path=path,
                    version=version,
                    version_text=version_text,
                    detail=(
                        f"{spec.binary} {version_text} is older than required "
                        f"{format_version(spec.min_version)}"
                    ),
                )
        _DETECTION_CACHE[cache_key] = availability
        return availability

    async def detect_all(
        self,
        *,
        refresh: bool = False,
    ) -> tuple[ToolAvailability, ...]:
        return tuple(
            await asyncio.gather(*(self.detect(spec, refresh=refresh) for spec in self.specs))
        )

    def parse(self, tool: str | ToolSpec, text: str) -> ParsedOutput:
        spec = self.get_spec(tool)
        records: list[dict[str, object]] = []
        truncated = 0
        for record in spec.parser(text):
            if not isinstance(record, Mapping) or not all(isinstance(key, str) for key in record):
                continue
            if len(records) >= MAX_OUTPUT_RECORDS:
                truncated += 1
                continue
            records.append(dict(record))
        return ParsedOutput(records=tuple(records), truncated=truncated)

    async def run(
        self,
        tool: str | ToolSpec,
        args: Sequence[str] = (),
        *,
        timeout_s: float | None = None,
        cancel: CancellationToken | None = None,
        max_output_bytes: int | None = None,
        parse: bool = False,
        require_tool: bool = False,
    ) -> ToolRunResult:
        spec = self.get_spec(tool)
        availability = await self.detect(spec)
        if not availability.available:
            if require_tool or availability.status is ToolAvailabilityStatus.UNSUPPORTED:
                raise ToolNotFound(
                    f"external tool unavailable: {spec.binary}",
                    detail=availability.detail,
                )
            raise ToolNotFound(
                f"external tool not found: {spec.binary}",
                detail=availability.detail,
            )
        if availability.path is None:  # pragma: no cover - available implies a path
            raise ToolNotFound(f"external tool unavailable: {spec.binary}")
        validated_args = _validate_arguments(args)
        effective_timeout = self._timeout_s if timeout_s is None else timeout_s
        if not 0 < effective_timeout <= 3600:
            raise ValidationError("tool timeout must be between 0 and 3600 seconds")
        effective_limit = self._max_output_bytes if max_output_bytes is None else max_output_bytes
        argv = (availability.path, *validated_args)
        outcome = await _run_process(
            argv,
            timeout_s=effective_timeout,
            cancel=cancel,
            max_output_bytes=effective_limit,
        )
        if outcome.cancelled:
            reason = cancel.reason if cancel is not None else "cancelled by operator"
            raise ScanCancelled(reason)
        stdout = _decode(outcome.stdout)
        stderr = _decode(outcome.stderr)
        parsed = self.parse(spec, stdout) if parse else None
        result = ToolRunResult(
            binary=spec.binary,
            path=availability.path,
            argv=argv,
            returncode=outcome.returncode,
            stdout=stdout,
            stderr=stderr,
            duration_s=outcome.duration_s,
            timed_out=outcome.timed_out,
            stdout_truncated=outcome.stdout_truncated,
            stderr_truncated=outcome.stderr_truncated,
            parsed=parsed,
        )
        _LOGGER.info(
            "external tool finished",
            extra={
                "tool": spec.binary,
                "path": availability.path,
                "returncode": outcome.returncode,
                "duration_s": round(outcome.duration_s, 3),
                "timed_out": outcome.timed_out,
                "records": parsed.count if parsed is not None else 0,
                "malformed_records": parsed.malformed if parsed is not None else 0,
            },
        )
        return result


_DEFAULT_RUNNER = ToolRunner()


async def detect_tool(
    tool: str | ToolSpec,
    *,
    refresh: bool = False,
) -> ToolAvailability:
    """Detect a tool with the module-level default runner."""

    return await _DEFAULT_RUNNER.detect(tool, refresh=refresh)


async def run_tool(
    tool: str | ToolSpec,
    args: Sequence[str] = (),
    *,
    timeout_s: float | None = None,
    cancel: CancellationToken | None = None,
    max_output_bytes: int | None = None,
    parse: bool = False,
    require_tool: bool = False,
) -> ToolRunResult:
    """Run a tool with the module-level default runner."""

    return await _DEFAULT_RUNNER.run(
        tool,
        args,
        timeout_s=timeout_s,
        cancel=cancel,
        max_output_bytes=max_output_bytes,
        parse=parse,
        require_tool=require_tool,
    )


__all__ = [
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_TIMEOUT_S",
    "DEFAULT_VERSION_TIMEOUT_S",
    "MAX_OUTPUT_RECORDS",
    "ParsedOutput",
    "ToolAvailability",
    "ToolAvailabilityStatus",
    "ToolRunResult",
    "ToolRunner",
    "ToolSpec",
    "clear_detection_cache",
    "detect_tool",
    "format_version",
    "parse_jsonl",
    "parse_jsonl_iter",
    "parse_version",
    "run_tool",
    "version_at_least",
]
