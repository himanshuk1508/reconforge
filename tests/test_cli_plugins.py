"""CLI integration tests for opt-in plugin loading and audit records."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from reconforge.cli.main import app
from reconforge.core.time import utc_now
from reconforge.models.enums import ModuleCategory
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.plugins.loader import distribution_digest
from reconforge.storage.storage import Storage

runner = CliRunner()


@dataclass(slots=True)
class PluginConfig:
    value: int = 1


async def _run_plugin(self: object, ctx: object, config: object) -> ModuleResult:
    del self, config
    target = getattr(ctx, "target", "example.com")
    now = utc_now()
    return ModuleResult.ok(
        module="test.cli_plugin",
        category=ModuleCategory.PASSIVE,
        target=str(target),
        started_at=now,
        finished_at=now,
    )


class FakeDistribution:
    def __init__(self, root: Path, name: str = "fake-plugin") -> None:
        self.root = root
        self.name = name
        self.version = "1.0.0"
        self.files = sorted(
            path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()
        )

    def locate_file(self, path: object) -> Path:
        return self.root / str(path)


class FakeEntryPoint:
    def __init__(self, name: str, target: object, dist: FakeDistribution) -> None:
        self.name = name
        self.value = "fake_plugin:Plugin"
        self.dist = dist
        self.group = "reconforge.modules"
        self.load_calls = 0
        self._target = target

    def load(self) -> object:
        self.load_calls += 1
        return self._target


def _dist(tmp_path: Path) -> FakeDistribution:
    root = tmp_path / "fake-plugin-dist"
    package = root / "fake_plugin"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    metadata = root / "fake_plugin-1.0.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Name: fake-plugin\nVersion: 1.0.0\n", encoding="utf-8")
    return FakeDistribution(root)


def _plugin_class() -> type[BaseModule[Any]]:
    namespace: dict[str, object] = {
        "name": "CLI plugin module",
        "slug": "test.cli_plugin",
        "description": "Plugin fixture used by CLI integration tests.",
        "category": ModuleCategory.PASSIVE,
        "config_type": PluginConfig,
        "requires_authorization": False,
        "requires_network": False,
        "dependencies": (),
        "plugin_manifest": {
            "api_version": 1,
            "module_class": "CliPluginModule",
            "min_reconforge": "0.1.0",
            "permissions": [],
            "author": "Test Author",
        },
        "run": _run_plugin,
        "__module__": __name__,
    }
    return type("CliPluginModule", (BaseModule,), namespace)  # type: ignore[return-value]


def _env(tmp_path: Path) -> dict[str, str]:
    return {
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
    }


def _create_workspace(tmp_path: Path) -> dict[str, str]:
    env = _env(tmp_path)
    scope = tmp_path / "scope.yml"
    scope.write_text(
        "version: 1\n"
        "authorization:\n"
        "  reference: TICKET-1\n"
        "  confirmed: true\n"
        "allow:\n"
        "  domains: [example.com]\n"
        "  methods: [GET, HEAD]\n",
        encoding="utf-8",
    )
    created = runner.invoke(
        app,
        ["workspace", "create", "Acme", "--scope", str(scope)],
        env=env,
    )
    assert created.exit_code == 0, created.stdout + created.stderr
    return env


def _audits(tmp_path: Path) -> tuple[Any, ...]:
    storage = Storage.open(tmp_path / "data" / "reconforge" / "reconforge.db")

    async def collect() -> tuple[Any, ...]:
        try:
            return await storage.list_audit(limit=100)
        finally:
            storage.close()

    return asyncio.run(collect())


def test_scan_loads_plugin_with_explicit_allow_and_audits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    dist = _dist(tmp_path)
    entry = FakeEntryPoint("fake_plugin", _plugin_class(), dist)
    monkeypatch.setattr(
        "reconforge.plugins.loader.discover_entry_points",
        lambda: (entry,),
    )

    result = runner.invoke(
        app,
        [
            "--json",
            "scan",
            "example.com",
            "--module",
            "test.cli_plugin",
            "--allow-plugin",
            "fake_plugin",
        ],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    assert [module["module"] for module in payload["scan"]["modules"]] == ["test.cli_plugin"]
    assert entry.load_calls == 1

    audits = _audits(tmp_path)
    loaded = [record for record in audits if record.action == "plugin.loaded"]
    assert len(loaded) == 1
    assert loaded[0].target == "fake_plugin"
    assert loaded[0].decision == "allow"
    assert loaded[0].detail is not None
    assert loaded[0].detail["digest"] == distribution_digest(dist)
    assert loaded[0].detail["slug"] == "test.cli_plugin"


def test_scan_loads_plugin_from_config_digest_allowlist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    dist = _dist(tmp_path)
    digest = distribution_digest(dist)
    config = tmp_path / "config.yml"
    config.write_text(
        f"plugins:\n  enabled: true\n  allowlist:\n    - fake-plugin@sha256:{digest}\n",
        encoding="utf-8",
    )
    entry = FakeEntryPoint("fake_plugin", _plugin_class(), dist)
    monkeypatch.setattr(
        "reconforge.plugins.loader.discover_entry_points",
        lambda: (entry,),
    )

    result = runner.invoke(
        app,
        [
            "--config",
            str(config),
            "--json",
            "scan",
            "example.com",
            "--module",
            "test.cli_plugin",
        ],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert entry.load_calls == 1
    loaded = [record for record in _audits(tmp_path) if record.action == "plugin.loaded"]
    assert len(loaded) == 1
    assert "allowlist" in loaded[0].reason


def test_scan_without_trust_refuses_plugin_and_still_runs_builtin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    dist = _dist(tmp_path)
    config = tmp_path / "config.yml"
    config.write_text("plugins:\n  enabled: true\n", encoding="utf-8")
    entry = FakeEntryPoint("fake_plugin", _plugin_class(), dist)
    monkeypatch.setattr(
        "reconforge.plugins.loader.discover_entry_points",
        lambda: (entry,),
    )

    result = runner.invoke(
        app,
        [
            "--config",
            str(config),
            "--json",
            "scan",
            "example.com",
            "--module",
            "osint.documents",
        ],
        env=env,
    )

    assert result.exit_code == 0, result.stdout + result.stderr
    assert entry.load_calls == 0
    refused = [record for record in _audits(tmp_path) if record.action == "plugin.refused"]
    assert len(refused) == 1
    assert refused[0].target == "fake_plugin"
    assert refused[0].decision == "deny"
    assert "not trusted" in refused[0].reason


def test_scan_missing_requested_plugin_fails_and_audits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_workspace(tmp_path)
    monkeypatch.setattr(
        "reconforge.plugins.loader.discover_entry_points",
        lambda: (),
    )

    result = runner.invoke(
        app,
        [
            "--json",
            "scan",
            "example.com",
            "--module",
            "subdomain.merge",
            "--allow-plugin",
            "not-installed",
        ],
        env=env,
    )

    assert result.exit_code == 1
    payload = json.loads(result.stderr[result.stderr.index("{") :])
    assert payload["ok"] is False
    assert payload["error"]["code"] == "plugin.error"
    assert "not-installed" in payload["error"]["message"]
    refused = [record for record in _audits(tmp_path) if record.action == "plugin.refused"]
    assert len(refused) == 1
    assert refused[0].target == "not-installed"
    assert refused[0].detail is not None
    assert refused[0].detail["requested"] is True
