"""Deterministic unit tests for doctor checks and their failure modes."""

from __future__ import annotations

import importlib.metadata
import shutil
from pathlib import Path

import pytest

from reconforge.cli.commands import doctor as doctor_module
from reconforge.cli.commands.doctor import DoctorCheck, run_checks
from reconforge.config.loader import AppPaths, LoadedConfig
from reconforge.config.schema import AppConfig
from reconforge.integrations.tools import clear_detection_cache


def _loaded(tmp_path: Path) -> LoadedConfig:
    paths = AppPaths(
        config_dir=tmp_path / "config",
        config_file=tmp_path / "config" / "config.yml",
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "reconforge.db",
        cache_dir=tmp_path / "cache",
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "state" / "logs",
    )
    return LoadedConfig(config=AppConfig(), paths=paths, sources=("defaults",))


def _checks(loaded: LoadedConfig | None, error: str | None = None) -> dict[str, DoctorCheck]:
    return {
        check.name: check
        for check in run_checks(
            loaded,
            error,
            include_tools=False,
            check_network=False,
        )
    }


def test_run_checks_reports_healthy_installation(tmp_path: Path) -> None:
    checks = _checks(_loaded(tmp_path))
    assert checks["python"].status == "ok"
    assert checks["platform"].status == "ok"
    assert checks["sqlite"].status == "ok"
    assert checks["dependencies"].status == "ok"
    assert checks["configuration"].status == "ok"
    assert checks["directories"].status == "ok"
    assert "external tools" not in checks
    assert "network" not in checks


def test_run_checks_reports_invalid_configuration(tmp_path: Path) -> None:
    checks = _checks(None, "bad configuration")
    assert checks["configuration"].status == "fail"
    assert checks["configuration"].detail == "bad configuration"
    assert checks["directories"].status == "warn"


def test_run_checks_reports_unloaded_configuration() -> None:
    checks = _checks(None)
    assert checks["configuration"].status == "warn"
    assert checks["directories"].status == "warn"


def test_run_checks_reports_missing_dependencies(monkeypatch: pytest.MonkeyPatch) -> None:
    original = importlib.metadata.version

    def fake_version(package: str) -> str:
        if package == "httpx":
            raise importlib.metadata.PackageNotFoundError(package)
        return original(package)

    monkeypatch.setattr(importlib.metadata, "version", fake_version)
    checks = _checks(None)
    assert checks["dependencies"].status == "fail"
    assert "missing: httpx" in checks["dependencies"].detail


def test_run_checks_reports_directory_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loaded = _loaded(tmp_path)

    def fail(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise OSError("read-only filesystem")

    monkeypatch.setattr(AppPaths, "ensure_directories", fail)
    checks = _checks(loaded)
    assert checks["directories"].status == "fail"
    assert "read-only filesystem" in checks["directories"].detail


def test_run_checks_optional_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)
    checks = {
        check.name: check
        for check in run_checks(None, "bad", include_tools=True, check_network=False)
    }
    assert checks["external tools"].status == "info"
    assert "1/" in checks["external tools"].detail
    assert "nmap" not in checks["external tools"].detail


def test_run_checks_tool_matrix_lists_every_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_detection_cache()
    try:
        monkeypatch.setattr(shutil, "which", lambda name: None)
        checks = {
            check.name: check
            for check in run_checks(None, "bad", include_tools=True, check_network=False)
        }
    finally:
        clear_detection_cache()
    tool_check = checks["external tools"]
    assert tool_check.status == "info"
    assert len(tool_check.tools) == 7
    assert [tool.name for tool in tool_check.tools] == [
        "subfinder",
        "amass",
        "httpx",
        "nmap",
        "naabu",
        "ffuf",
        "nuclei",
    ]
    assert all(tool.status == "missing" for tool in tool_check.tools)
    assert all(tool.min_version for tool in tool_check.tools)
    assert all(tool.capabilities for tool in tool_check.tools)


async def _fake_probe() -> str:
    return "resolved example.com to 93.184.216.34"


async def _failing_probe() -> str:
    raise RuntimeError("no network")


def test_run_checks_network_probe_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(doctor_module, "_probe_network", _fake_probe)
    checks = {
        check.name: check
        for check in run_checks(None, "bad", include_tools=False, check_network=True)
    }
    assert checks["network"].status == "ok"
    assert "93.184.216.34" in checks["network"].detail


def test_run_checks_network_probe_failure_is_not_fatal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(doctor_module, "_probe_network", _failing_probe)
    checks = {
        check.name: check
        for check in run_checks(None, "bad", include_tools=False, check_network=True)
    }
    assert checks["network"].status == "warn"
    assert "no network" in checks["network"].detail
