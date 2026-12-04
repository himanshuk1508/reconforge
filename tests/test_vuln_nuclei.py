"""Unit tests for the vuln.nuclei module and JSONL parser."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

import pytest

from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.models.enums import AssetKind, Confidence, ModuleStatus, Severity
from reconforge.modules.vuln import nuclei as nuclei_module
from reconforge.modules.vuln.nuclei import (
    NucleiConfig,
    NucleiModule,
    load_template_sources,
    parse_nuclei_jsonl,
)
from tests.support import make_guard, make_scope


def _context(*, config: AppConfig | None = None) -> ExecutionContext:
    guard, _resolver = make_guard(
        make_scope(domains=("example.com",)),
        {"example.com": ("93.184.216.34",)},
    )
    return ExecutionContext(
        config=config or AppConfig(),
        scope=guard,
        http=None,  # type: ignore[arg-type]
        resolver=None,  # type: ignore[arg-type]
        cancel=CancellationToken(),
        logger=logging.getLogger("test.vuln.nuclei"),
        target="example.com",
    )


def _jsonl(**overrides: object) -> bytes:
    payload = {
        "template-id": "test-template",
        "info": {
            "name": "Test Template",
            "severity": "high",
            "description": "A test template.",
            "tags": ["test", "exposure"],
            "reference": ["https://example.com/reference"],
        },
        "matched-at": "https://example.com/admin",
        "host": "example.com",
        "matcher-name": "word",
        "type": "http",
        "extracted-results": ["secret-value"],
    }
    payload.update(overrides)
    return (json.dumps(payload) + "\n").encode()


def test_parse_nuclei_jsonl_keeps_bounded_fields() -> None:
    results = parse_nuclei_jsonl(_jsonl().decode())
    assert len(results) == 1
    result = results[0]
    assert result.template_id == "test-template"
    assert result.name == "Test Template"
    assert result.severity is Severity.HIGH
    assert result.matched_at == "https://example.com/admin"
    assert result.tags == ("test", "exposure")
    assert result.references == ("https://example.com/reference",)
    assert result.extracted == ("secret-value",)


def test_parse_nuclei_jsonl_ignores_malformed_lines() -> None:
    assert parse_nuclei_jsonl("not json\n[]\n\n") == ()


def test_load_template_sources_digests_files_and_directories(tmp_path: Path) -> None:
    template = tmp_path / "template.yaml"
    template.write_text("id: test\n", encoding="utf-8")
    sources = load_template_sources((str(template),))
    assert len(sources) == 1
    assert sources[0].files == 1
    assert sources[0].digest == hashlib.sha256(b"id: test\n").hexdigest()

    directory = tmp_path / "templates"
    directory.mkdir()
    (directory / "one.yaml").write_text("id: one\n", encoding="utf-8")
    (directory / "two.yaml").write_text("id: two\n", encoding="utf-8")
    directory_sources = load_template_sources((str(directory),))
    assert len(directory_sources) == 1
    assert directory_sources[0].files == 2


def test_config_validates_templates_and_severity() -> None:
    with pytest.raises(ValueError, match="templates"):
        NucleiConfig(templates=("",))
    with pytest.raises(ValueError, match="severity"):
        NucleiConfig(severity=("urgent",))


async def test_nuclei_skips_when_binary_is_missing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    template = tmp_path / "template.yaml"
    template.write_text("id: test\n", encoding="utf-8")
    monkeypatch.setattr(nuclei_module, "find_nuclei", lambda: None)

    result = await NucleiModule().run(
        _context(),
        NucleiConfig(templates=(str(template),)),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "binary" in result.notes[0]


async def test_nuclei_skips_without_templates() -> None:
    result = await NucleiModule().run(_context(), NucleiConfig())
    assert result.status is ModuleStatus.SKIPPED
    assert "templates" in result.notes[0]


async def test_nuclei_skips_when_tools_are_disabled(tmp_path: Path) -> None:
    template = tmp_path / "template.yaml"
    template.write_text("id: test\n", encoding="utf-8")
    config = AppConfig.from_mapping({"tools": {"enabled": False}})

    result = await NucleiModule().run(
        _context(config=config),
        NucleiConfig(templates=(str(template),)),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "disabled" in result.notes[0]


async def test_nuclei_runs_a_fake_process(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    template = tmp_path / "template.yaml"
    template.write_text("id: test\n", encoding="utf-8")
    captured: dict[str, object] = {}

    class FakeProcess:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return _jsonl(), b""

        def kill(self) -> None:
            return None

        async def wait(self) -> int:
            return 0

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(nuclei_module, "find_nuclei", lambda: "/usr/bin/nuclei")
    monkeypatch.setattr(nuclei_module.asyncio, "create_subprocess_exec", fake_exec)

    result = await NucleiModule().run(
        _context(),
        NucleiConfig(
            templates=(str(template),),
            severity=("high",),
            max_targets=5,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.MEDIUM
    assert finding.type == "vuln.nuclei"
    assert finding.evidence["template_id"] == "test-template"
    assert finding.evidence["template_digest"] == hashlib.sha256(b"id: test\n").hexdigest()
    assert finding.evidence["matched_at"] == "https://example.com/admin"
    assert len(result.assets) == 1
    assert result.assets[0].kind is AssetKind.URL

    args = captured["args"]
    assert isinstance(args, tuple)
    assert "-no-interactsh" in args
    assert "-jsonl" in args
    assert "-t" in args
    assert str(template) in args
    assert "-severity" in args
    assert result.metrics["targets"] == 1


async def test_nuclei_reports_a_nonzero_exit_without_results(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    template = tmp_path / "template.yaml"
    template.write_text("id: test\n", encoding="utf-8")

    class FakeProcess:
        returncode = 2

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b"template parse error"

        def kill(self) -> None:
            return None

        async def wait(self) -> int:
            return 0

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        return FakeProcess()

    monkeypatch.setattr(nuclei_module, "find_nuclei", lambda: "/usr/bin/nuclei")
    monkeypatch.setattr(nuclei_module.asyncio, "create_subprocess_exec", fake_exec)

    result = await NucleiModule().run(
        _context(),
        NucleiConfig(templates=(str(template),)),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors
    assert "status 2" in result.errors[0].message


async def test_nuclei_timeout_is_partial(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    template = tmp_path / "template.yaml"
    template.write_text("id: test\n", encoding="utf-8")
    killed: list[bool] = []

    class FakeProcess:
        returncode = None

        async def communicate(self) -> tuple[bytes, bytes]:
            raise TimeoutError

        def kill(self) -> None:
            killed.append(True)

        async def wait(self) -> int:
            return 0

    async def fake_exec(*args: object, **kwargs: object) -> FakeProcess:
        return FakeProcess()

    monkeypatch.setattr(nuclei_module, "find_nuclei", lambda: "/usr/bin/nuclei")
    monkeypatch.setattr(nuclei_module.asyncio, "create_subprocess_exec", fake_exec)

    result = await NucleiModule().run(
        _context(),
        NucleiConfig(templates=(str(template),), timeout_s=1),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert killed == [True]
    assert result.errors[0].code == "module.timeout"
    assert result.metrics["timed_out"] == 1
