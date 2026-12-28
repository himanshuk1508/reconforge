"""Unit tests for the shared external-tool runner and parsers."""

from __future__ import annotations

import asyncio
import os
import signal
import sys

import pytest

from reconforge.core.cancellation import CancellationToken
from reconforge.core.errors import ScanCancelled, ToolNotFound, ValidationError
from reconforge.integrations import tools as tools_module
from reconforge.integrations.tools import (
    MAX_RECORD_CHARS,
    ToolAvailabilityStatus,
    ToolRunner,
    ToolSpec,
    clear_detection_cache,
    parse_jsonl,
    parse_jsonl_iter,
    parse_version,
    version_at_least,
)


@pytest.fixture(autouse=True)
def _fresh_cache() -> None:
    clear_detection_cache()
    yield
    clear_detection_cache()


def _spec(
    *,
    binary: str = "fake",
    min_version: tuple[int, ...] = (1, 0, 0),
    version_args: tuple[str, ...] = ("--version",),
) -> ToolSpec:
    return ToolSpec(
        binary=binary,
        min_version=min_version,
        version_args=version_args,
        capabilities=frozenset({"test"}),
        parser=parse_jsonl_iter,
    )


class FakeProcess:
    """Small subprocess stand-in supporting communicate-style tests."""

    def __init__(
        self,
        *,
        stdout: bytes = b"",
        stderr: bytes = b"",
        returncode: int | None = 0,
        pid: int | None = None,
    ) -> None:
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode
        self.killed = False
        if pid is not None:
            self.pid = pid

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    async def wait(self) -> int:
        return self.returncode if self.returncode is not None else 0


class HangingProcess:
    """Process that keeps running until it is killed or the test releases it."""

    def __init__(self, *, pid: int | None = None) -> None:
        self._done = asyncio.Event()
        self.returncode: int | None = None
        self.killed = False
        if pid is not None:
            self.pid = pid

    async def communicate(self) -> tuple[bytes, bytes]:
        await self._done.wait()
        return b"", b""

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9
        self._done.set()

    def signal_killed(self) -> None:
        self.killed = True
        self.returncode = -9
        self._done.set()

    async def wait(self) -> int:
        await self._done.wait()
        return self.returncode if self.returncode is not None else 0


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("nmap version 7.94 ( https://nmap.org )", (7, 94)),
        ("subfinder version 2.6.6", (2, 6, 6)),
        ("amass version v4.2.0", (4, 2, 0)),
        ("ffuf version 2.1.0-dev", (2, 1, 0)),
        ("go1.22.1\nnuclei version 3.2.9", (3, 2, 9)),
        ("no version here", None),
        ("", None),
    ],
)
def test_parse_version_handles_common_banners(text: str, expected: tuple[int, ...] | None) -> None:
    parsed = parse_version(text)
    assert (parsed[0] if parsed is not None else None) == expected


def test_version_at_least_pads_missing_components() -> None:
    assert version_at_least((7, 94), (7, 90)) is True
    assert version_at_least((7, 94, 0), (7, 94)) is True
    assert version_at_least((7, 80), (7, 90)) is False
    assert version_at_least((2, 6), (2, 6, 1)) is False


def test_parse_jsonl_skips_malformed_and_caps_records() -> None:
    oversized = "x" * (MAX_RECORD_CHARS + 10)
    text = "\n".join(
        [
            '{"a": 1}',
            "not-json",
            "[1, 2, 3]",
            f'{{"huge": "{oversized}"}}',
            "",
            '{"a": 2}',
            '{"a": 3}',
        ]
    )
    result = parse_jsonl(text, max_records=2)
    assert [record["a"] for record in result.records] == [1, 2]
    assert result.malformed == 3
    assert result.truncated == 1


def test_parse_jsonl_survives_deeply_nested_json() -> None:
    nested = "[" * 5000 + "]" * 5000
    result = parse_jsonl(nested + '\n{"ok": true}\n')
    assert result.records == ({"ok": True},)
    assert result.malformed == 1


def test_parse_jsonl_requires_positive_limit() -> None:
    with pytest.raises(ValueError, match="positive"):
        parse_jsonl("{}", max_records=0)


async def test_missing_tool_is_reported_without_spawning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: None)
    called = False

    async def fail_exec(*args: object, **kwargs: object) -> object:
        nonlocal called
        called = True
        raise AssertionError("missing tools must not be spawned")

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fail_exec)
    runner = ToolRunner([_spec()])
    availability = await runner.detect("fake")
    assert availability.status is ToolAvailabilityStatus.MISSING
    assert availability.found is False
    assert availability.available is False
    assert not called
    assert "PATH" in availability.detail

    with pytest.raises(ToolNotFound, match="fake"):
        await runner.run("fake", ["--scan"])


async def test_detection_probes_and_caches_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        calls.append((args, kwargs))
        return FakeProcess(stdout=b"fake version 1.4.2\n")

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setenv("RECONFORGE_SECRET_TOKEN", "must-not-leak")
    runner = ToolRunner([_spec()], version_timeout_s=1.5)

    first = await runner.detect("fake")
    second = await runner.detect("fake")
    third = await runner.detect("fake", refresh=True)

    assert first.available and second.available and third.available
    assert first.version == (1, 4, 2)
    assert first.version_text == "1.4.2"
    assert len(calls) == 2  # cached second call plus one explicit refresh
    args, kwargs = calls[0]
    assert args == ("/opt/fake/fake", "--version")
    env = kwargs["env"]
    assert isinstance(env, dict)
    assert "RECONFORGE_SECRET_TOKEN" not in env
    assert env["NO_COLOR"] == "1"
    assert kwargs["stdin"] is asyncio.subprocess.DEVNULL
    if os.name == "posix":
        assert kwargs["start_new_session"] is True
        assert kwargs["cwd"]
    assert isinstance(kwargs["stdout"], int)
    assert isinstance(kwargs["stderr"], int)


async def test_detection_reports_old_versions_and_probe_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")

    async def old_exec(*args: object, **kwargs: object) -> FakeProcess:
        return FakeProcess(stdout=b"fake version 0.9.0\n")

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", old_exec)
    runner = ToolRunner([_spec(min_version=(1, 0, 0))])
    old = await runner.detect("fake")
    assert old.status is ToolAvailabilityStatus.UNSUPPORTED
    assert "older than required" in old.detail

    async def bad_exec(*args: object, **kwargs: object) -> FakeProcess:
        return FakeProcess(stdout=b"unknown output")

    clear_detection_cache()
    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", bad_exec)
    bad = await runner.detect("fake")
    assert bad.status is ToolAvailabilityStatus.ERROR
    assert "could not parse" in bad.detail


async def test_run_executes_argument_array_and_parses_jsonl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")
    calls: list[tuple[object, ...]] = []

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        calls.append(args)
        if "--version" in args:
            return FakeProcess(stdout=b"fake version 1.2.3\n")
        return FakeProcess(stdout=b'{"host":"a.example.com"}\nbad\n{"host":"b"}\n')

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    runner = ToolRunner([_spec()])
    result = await runner.run("fake", ["--json", "value"], parse=True, timeout_s=2)

    assert result.ok
    assert result.argv == ("/opt/fake/fake", "--json", "value")
    assert result.parsed is not None
    assert result.parsed.count == 2
    assert calls[-1] == ("/opt/fake/fake", "--json", "value")
    detail = result.audit_detail()
    assert detail["records"] == 2


async def test_output_is_capped_and_marked_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        if "--version" in args:
            return FakeProcess(stdout=b"fake version 1.2.3\n")
        return FakeProcess(stdout=b"a" * 500, stderr=b"b" * 500)

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    runner = ToolRunner([_spec()], max_output_bytes=64)
    result = await runner.run("fake", [], parse=False)

    assert len(result.stdout) == 64
    assert len(result.stderr) == 64
    assert result.stdout_truncated is True
    assert result.stderr_truncated is True
    assert result.output_truncated is True


async def test_timeout_kills_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")
    process = HangingProcess(pid=424242)
    killpg_calls: list[tuple[int, int]] = []

    def fake_killpg(pid: int, sig: int) -> None:
        killpg_calls.append((pid, sig))
        process.signal_killed()

    if os.name == "posix":
        monkeypatch.setattr(tools_module.os, "killpg", fake_killpg)

    async def fake_exec(*args: object, **kwargs: object) -> HangingProcess:
        if "--version" in args:
            return FakeProcess(stdout=b"fake version 1.2.3\n")
        return process

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    runner = ToolRunner([_spec()])
    result = await runner.run("fake", ["--scan"], timeout_s=0.05)

    assert result.timed_out is True
    assert result.returncode is None
    assert process.killed is True
    if os.name == "posix":
        assert killpg_calls == [(424242, signal.SIGKILL)]


async def test_cancellation_kills_process_and_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")
    process = HangingProcess(pid=525252)
    token = CancellationToken("stop now")
    started = asyncio.Event()

    def fake_killpg(pid: int, sig: int) -> None:
        del pid, sig
        process.signal_killed()

    if os.name == "posix":
        monkeypatch.setattr(tools_module.os, "killpg", fake_killpg)

    async def fake_exec(*args: object, **kwargs: object) -> HangingProcess:
        if "--version" in args:
            return FakeProcess(stdout=b"fake version 1.2.3\n")
        started.set()
        return process

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    runner = ToolRunner([_spec()])
    task = asyncio.create_task(runner.run("fake", ["--scan"], timeout_s=10, cancel=token))
    await asyncio.wait_for(started.wait(), timeout=2)
    token.cancel("stop now")
    with pytest.raises(ScanCancelled, match="stop now"):
        await task
    assert process.killed is True


async def test_cancelled_before_start_does_not_spawn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        if "--version" in args:
            return FakeProcess(stdout=b"fake version 1.2.3\n")
        raise AssertionError("cancelled run must not spawn")

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    token = CancellationToken()
    token.cancel()
    with pytest.raises(ScanCancelled):
        await ToolRunner([_spec()]).run("fake", [], cancel=token)


async def test_run_rejects_malformed_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda name: "/opt/fake/fake")

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        return FakeProcess(stdout=b"fake version 1.2.3\n")

    monkeypatch.setattr(tools_module.asyncio, "create_subprocess_exec", fake_exec)
    runner = ToolRunner([_spec()])
    with pytest.raises(ValidationError, match="not a string"):
        await runner.run("fake", "single-string")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="NUL"):
        await runner.run("fake", ["bad\x00arg"])
    with pytest.raises(ValidationError, match="timeout"):
        await runner.run("fake", [], timeout_s=0)


async def test_real_stream_capture_remains_bounded() -> None:
    script = "import sys; sys.stdout.write('a'*200000); sys.stderr.write('b'*200000)"
    outcome = await tools_module._run_process(
        (sys.executable, "-c", script),
        timeout_s=10,
        cancel=None,
        max_output_bytes=1024,
    )
    assert outcome.returncode == 0
    assert len(outcome.stdout) == 1024
    assert len(outcome.stderr) == 1024
    assert outcome.stdout_truncated is True
    assert outcome.stderr_truncated is True
