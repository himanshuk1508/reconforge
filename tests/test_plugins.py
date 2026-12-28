"""Tests for plugin manifests, trust decisions, and entry-point loading."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

import pytest

from reconforge.config.schema import PluginsConfig
from reconforge.core.errors import PluginError
from reconforge.core.registry import ModuleRegistry
from reconforge.models.enums import ModuleCategory
from reconforge.modules.base import BaseModule
from reconforge.plugins.loader import (
    discover_entry_points,
    distribution_digest,
    load_plugins,
    normalize_plugin_name,
    parse_allowlist,
)
from reconforge.plugins.manifest import (
    PLUGIN_API_VERSION,
    check_compatibility,
    parse_manifest,
    parse_version,
    version_at_least,
)


@dataclass(slots=True)
class PluginConfig:
    value: int = 1


async def _plugin_run(self: object, ctx: object, config: object) -> object:
    del self, ctx, config
    raise NotImplementedError


def make_plugin_class(
    name: str = "FakePluginModule",
    *,
    slug: str = "test.plugin",
    manifest: dict[str, object] | None = None,
    requires_network: bool = True,
) -> type[BaseModule[Any]]:
    if manifest is None:
        manifest = {
            "api_version": PLUGIN_API_VERSION,
            "module_class": name,
            "min_reconforge": "0.1.0",
            "permissions": ["network"] if requires_network else [],
            "author": "Test Author",
        }
    namespace: dict[str, object] = {
        "name": "Fake plugin module",
        "slug": slug,
        "description": "A plugin fixture used by the trust tests.",
        "category": ModuleCategory.PASSIVE,
        "config_type": PluginConfig,
        "requires_authorization": False,
        "requires_network": requires_network,
        "dependencies": (),
        "plugin_manifest": manifest,
        "run": _plugin_run,
        "__module__": __name__,
    }
    return type(name, (BaseModule,), namespace)  # type: ignore[return-value]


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
    def __init__(
        self,
        name: str,
        target: object,
        dist: FakeDistribution | None,
        *,
        value: str = "fake_plugin:Plugin",
        load_error: Exception | None = None,
        group: str = "reconforge.modules",
    ) -> None:
        self.name = name
        self.value = value
        self.dist = dist
        self.group = group
        self.load_calls = 0
        self._target = target
        self._load_error = load_error

    def load(self) -> object:
        self.load_calls += 1
        if self._load_error is not None:
            raise self._load_error
        return self._target


def _distribution(tmp_path: Path, name: str = "fake-plugin") -> FakeDistribution:
    root = tmp_path / name
    package = root / "fake_plugin"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / f"{name.replace('-', '_')}-1.0.0.dist-info").mkdir()
    (root / f"{name.replace('-', '_')}-1.0.0.dist-info" / "METADATA").write_text(
        f"Name: {name}\nVersion: 1.0.0\n",
        encoding="utf-8",
    )
    return FakeDistribution(root, name=name)


def _digest_line(dist: FakeDistribution) -> str:
    return f"{dist.name}@sha256:{distribution_digest(dist)}"


@pytest.fixture(autouse=True)
def _clean_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "reconforge.plugins.loader.discover_entry_points",
        lambda: (),
    )


def test_disabled_plugins_are_not_imported(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    plugin_class = make_plugin_class()
    entry = FakeEntryPoint("fake_plugin", plugin_class, dist)
    result = load_plugins(PluginsConfig(), entry_points=[entry])
    assert result.enabled is False
    assert result.loaded == ()
    assert result.refused == ()
    assert entry.load_calls == 0


def test_untrusted_plugin_is_refused_before_import(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    plugin_class = make_plugin_class()
    entry = FakeEntryPoint("fake_plugin", plugin_class, dist)
    result = load_plugins(PluginsConfig(enabled=True), entry_points=[entry])
    assert result.enabled is True
    assert result.loaded == ()
    assert entry.load_calls == 0
    assert len(result.refused) == 1
    refusal = result.refused[0]
    assert refusal.name == "fake_plugin"
    assert refusal.digest == distribution_digest(dist)
    assert "not trusted" in refusal.reason
    assert "plugins.allowlist" in refusal.reason
    assert "--allow-plugin" in refusal.reason
    assert refusal.requested is False


def test_config_allowlist_digest_must_match(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    plugin_class = make_plugin_class()
    digest = distribution_digest(dist)
    wrong = PluginsConfig(
        enabled=True,
        allowlist=(f"fake-plugin@sha256:{'0' * 64}",),
    )
    bad_entry = FakeEntryPoint("fake_plugin", plugin_class, dist)
    refused = load_plugins(wrong, entry_points=[bad_entry])
    assert refused.loaded == ()
    assert bad_entry.load_calls == 0
    assert "digest mismatch" in refused.refused[0].reason

    good = PluginsConfig(enabled=True, allowlist=(f"fake-plugin@sha256:{digest}",))
    good_entry = FakeEntryPoint("fake_plugin", plugin_class, dist)
    loaded = load_plugins(
        good,
        entry_points=[good_entry],
        existing_slugs=("active.http",),
    )
    assert len(loaded.loaded) == 1
    assert good_entry.load_calls == 1
    plugin = loaded.loaded[0]
    assert plugin.module_class is plugin_class
    assert plugin.digest == digest
    assert "allowlist" in plugin.reason
    assert loaded.modules == (plugin_class,)
    registry = ModuleRegistry(loaded.modules)
    assert registry.get("test.plugin") is plugin_class
    assert loaded.requested_failures == ()


@pytest.mark.parametrize(
    "entry_text",
    [
        "fake-plugin@sha256:" + "a" * 64,
        "fake-plugin=sha256:" + "a" * 64,
        "fake_plugin:sha256:" + "A" * 64,
    ],
)
def test_parse_allowlist_accepts_documented_separators(entry_text: str) -> None:
    parsed = parse_allowlist((entry_text,))
    assert len(parsed) == 1
    assert parsed[0].name == "fake-plugin"
    assert parsed[0].digest == "a" * 64


@pytest.mark.parametrize(
    "entry_text",
    [
        "fake-plugin",
        "fake-plugin@sha256:short",
        "@sha256:" + "a" * 64,
        "fake-plugin@md5:" + "a" * 32,
    ],
)
def test_parse_allowlist_rejects_malformed_entries(entry_text: str) -> None:
    with pytest.raises(PluginError, match="allowlist"):
        parse_allowlist((entry_text,))


def test_malformed_config_allowlist_is_refused_when_enabled() -> None:
    with pytest.raises(PluginError, match="expected"):
        load_plugins(
            PluginsConfig(enabled=True, allowlist=("not-a-digest",)),
            entry_points=(),
        )


def test_explicit_allow_plugin_bypasses_disabled_config(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    plugin_class = make_plugin_class()
    entry = FakeEntryPoint("fake_plugin", plugin_class, dist)
    result = load_plugins(PluginsConfig(), allow=["fake_plugin"], entry_points=[entry])
    assert len(result.loaded) == 1
    assert entry.load_calls == 1
    assert "--allow-plugin" in result.loaded[0].reason
    assert result.requested == ("fake_plugin",)

    by_package = FakeEntryPoint("other_name", plugin_class, dist)
    result_two = load_plugins(
        PluginsConfig(),
        allow=["fake-plugin"],
        entry_points=[by_package],
    )
    assert len(result_two.loaded) == 1


def test_missing_requested_plugin_fails_with_clear_message() -> None:
    result = load_plugins(PluginsConfig(), allow=["not-installed"], entry_points=())
    assert result.loaded == ()
    assert len(result.requested_failures) == 1
    failure = result.requested_failures[0]
    assert failure.name == "not-installed"
    assert "not found" in failure.reason
    with pytest.raises(PluginError, match="not-installed") as caught:
        result.raise_for_requested()
    assert caught.value.detail is not None
    assert "not found" in caught.value.detail


def test_explicit_request_for_refused_plugin_is_marked(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    plugin_class = make_plugin_class(
        manifest={
            "api_version": 2,
            "module_class": "FakePluginModule",
            "min_reconforge": "0.1.0",
            "permissions": ["network"],
            "author": "Test",
        }
    )
    entry = FakeEntryPoint("fake_plugin", plugin_class, dist)
    result = load_plugins(PluginsConfig(), allow=["fake_plugin"], entry_points=[entry])
    assert result.loaded == ()
    assert len(result.requested_failures) == 1
    assert "API version" in result.requested_failures[0].reason


def test_api_version_min_core_and_unknown_permission_refusals(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    cases = [
        (
            "ApiTwoPlugin",
            {
                "api_version": 2,
                "module_class": "ApiTwoPlugin",
                "min_reconforge": "0.1.0",
                "permissions": ["network"],
                "author": "Test",
            },
            "API version",
        ),
        (
            "FuturePlugin",
            {
                "api_version": 1,
                "module_class": "FuturePlugin",
                "min_reconforge": "99.0.0",
                "permissions": ["network"],
                "author": "Test",
            },
            "requires ReconForge",
        ),
        (
            "RootkitPlugin",
            {
                "api_version": 1,
                "module_class": "RootkitPlugin",
                "min_reconforge": "0.1.0",
                "permissions": ["rootkit"],
                "author": "Test",
            },
            "unknown permission",
        ),
        (
            "NoNetworkPermissionPlugin",
            {
                "api_version": 1,
                "module_class": "NoNetworkPermissionPlugin",
                "min_reconforge": "0.1.0",
                "permissions": [],
                "author": "Test",
                "slug": "test.no_network_permission",
            },
            "network",
        ),
    ]
    for class_name, manifest, expected in cases:
        plugin_class = make_plugin_class(
            class_name,
            slug=str(manifest.get("slug", f"test.{class_name.lower()}")),
            manifest=manifest,
        )
        entry = FakeEntryPoint("fake_plugin", plugin_class, dist)
        result = load_plugins(PluginsConfig(), allow=["fake_plugin"], entry_points=[entry])
        assert result.loaded == ()
        assert expected in result.refused[0].reason, result.refused[0].reason


def test_missing_manifest_contract_violation_and_duplicates_are_refused(
    tmp_path: Path,
) -> None:
    dist = _distribution(tmp_path)

    class NoManifestPlugin(BaseModule[PluginConfig]):
        name = "No manifest"
        slug = "test.no_manifest"
        description = "Missing manifest fixture."
        category = ModuleCategory.PASSIVE
        config_type = PluginConfig
        requires_network = False

        async def run(self, ctx: Any, config: PluginConfig) -> Any:
            del ctx, config
            raise NotImplementedError

    entry = FakeEntryPoint("no_manifest", NoManifestPlugin, dist)
    result = load_plugins(PluginsConfig(), allow=["no_manifest"], entry_points=[entry])
    assert result.loaded == ()
    assert "missing manifest" in result.refused[0].reason

    bad_contract = make_plugin_class(
        "BadContractPlugin",
        slug="Not A Slug",
        requires_network=False,
        manifest={
            "api_version": 1,
            "module_class": "BadContractPlugin",
            "min_reconforge": "0.1.0",
            "permissions": [],
            "author": "Test",
        },
    )
    entry_two = FakeEntryPoint("bad_contract", bad_contract, dist)
    refused = load_plugins(
        PluginsConfig(enabled=True, allowlist=(_digest_line(dist),)),
        entry_points=[entry_two],
    )
    assert refused.loaded == ()
    assert "module contract" in refused.refused[0].reason

    good = make_plugin_class(
        "DuplicateSlugPlugin",
        slug="active.http",
        requires_network=False,
        manifest={
            "api_version": 1,
            "module_class": "DuplicateSlugPlugin",
            "min_reconforge": "0.1.0",
            "permissions": [],
            "author": "Test",
        },
    )
    entry_three = FakeEntryPoint("duplicate", good, dist)
    duplicate = load_plugins(
        PluginsConfig(),
        allow=["duplicate"],
        entry_points=[entry_three],
        existing_slugs=("active.http",),
    )
    assert duplicate.loaded == ()
    assert "duplicate module slug" in duplicate.refused[0].reason

    class NotAModule:
        plugin_manifest: ClassVar[dict[str, object]] = {
            "api_version": 1,
            "module_class": "NotAModule",
            "min_reconforge": "0.1.0",
            "permissions": [],
            "author": "Test",
        }

    entry_four = FakeEntryPoint("not_a_module", NotAModule, dist)
    wrong_type = load_plugins(
        PluginsConfig(),
        allow=["not_a_module"],
        entry_points=[entry_four],
    )
    assert wrong_type.loaded == ()
    assert "must subclass BaseModule" in wrong_type.refused[0].reason


def test_entry_point_import_failure_is_refused(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    entry = FakeEntryPoint(
        "broken_plugin",
        None,
        dist,
        load_error=RuntimeError("boom"),
    )
    result = load_plugins(
        PluginsConfig(),
        allow=["broken_plugin"],
        entry_points=[entry],
    )
    assert result.loaded == ()
    assert "failed to import plugin" in result.refused[0].reason
    assert "boom" in result.refused[0].reason


def test_distribution_digest_is_deterministic_and_ignores_bytecode(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    first = distribution_digest(dist)
    assert len(first) == 64
    cache = dist.root / "fake_plugin" / "__pycache__"
    cache.mkdir()
    (cache / "module.pyc").write_bytes(b"bytecode")
    assert distribution_digest(dist) == first
    (dist.root / "fake_plugin" / "__init__.py").write_text("VALUE = 2\n", encoding="utf-8")
    second = distribution_digest(dist)
    assert second != first


def test_distribution_digest_rejects_unlisted_distribution() -> None:
    class EmptyDistribution:
        files = None

    with pytest.raises(PluginError, match="file list"):
        distribution_digest(EmptyDistribution())


def test_manifest_validation_and_compatibility_directly() -> None:
    valid = {
        "api_version": 1,
        "module_class": "MyModule",
        "min_reconforge": "0.1.0",
        "permissions": ["network", "filesystem"],
        "author": "Author",
    }
    manifest = parse_manifest(valid)
    assert manifest.permissions == frozenset({"network", "filesystem"})
    check_compatibility(manifest, core_version="0.1.0")
    with pytest.raises(PluginError, match="API version"):
        check_compatibility(
            parse_manifest({**valid, "api_version": 7}),
            core_version="1.0.0",
        )
    with pytest.raises(PluginError, match="requires ReconForge"):
        check_compatibility(manifest, core_version="0.0.9")

    missing = dict(valid)
    del missing["author"]
    with pytest.raises(PluginError, match="missing required field: author"):
        parse_manifest(missing)
    with pytest.raises(PluginError, match="unknown permission"):
        parse_manifest({**valid, "permissions": ["admin"]})
    with pytest.raises(PluginError, match="permissions"):
        parse_manifest({**valid, "permissions": "network"})
    with pytest.raises(PluginError, match="api_version"):
        parse_manifest({**valid, "api_version": "1"})
    with pytest.raises(PluginError, match="module_class"):
        parse_manifest({**valid, "module_class": "Not A Class"})
    with pytest.raises(PluginError, match="min_reconforge"):
        parse_manifest({**valid, "min_reconforge": "v1"})


def test_version_helpers() -> None:
    assert parse_version("1.2.3") == (1, 2, 3)
    assert version_at_least("1.2", "1.2.0") is True
    assert version_at_least("0.9.9", "1.0.0") is False
    with pytest.raises(PluginError):
        parse_version("1.x")
    assert normalize_plugin_name("My_Plugin.Name") == "my-plugin-name"


def test_discover_entry_points_filters_group(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from reconforge.plugins import loader as loader_module

    dist = _distribution(tmp_path)
    wanted = FakeEntryPoint("wanted", make_plugin_class(), dist)
    other = FakeEntryPoint("other", make_plugin_class(), dist, group="other.group")
    monkeypatch.setattr(loader_module.importlib.metadata, "entry_points", lambda: [other, wanted])
    discovered = discover_entry_points()
    assert [entry.name for entry in discovered] == ["wanted"]


def test_allowlist_digest_matches_sha256_contract(tmp_path: Path) -> None:
    dist = _distribution(tmp_path)
    digest = distribution_digest(dist)
    # Recompute independently over the documented path + NUL + bytes framing.
    hasher = hashlib.sha256()
    for relative in sorted(dist.files):
        if relative.endswith(".pyc") or "/__pycache__/" in f"/{relative}":
            continue
        hasher.update(relative.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update((dist.root / relative).read_bytes())
        hasher.update(b"\x00")
    assert digest == hasher.hexdigest()
