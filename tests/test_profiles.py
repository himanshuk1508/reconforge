"""Profile parsing, hard caps, and module-plan construction."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from reconforge.core.errors import ProfileError
from reconforge.core.profiles import (
    BUILTIN_PROFILES,
    HARD_LIMITS,
    Profile,
    ProfileLimits,
    build_plan,
    load_profile_file,
    resolve_profile,
)
from reconforge.core.registry import ModuleRegistry, default_registry
from reconforge.models.enums import ModuleCategory, ModuleStatus
from reconforge.modules.base import BaseModule


@dataclass
class DummyConfig:
    timeout_s: int = 5
    label: str = "default"


class PassiveModule(BaseModule[DummyConfig]):
    name = "Passive DNS"
    slug = "passive.dns"
    description = "Fake passive DNS module."
    category = ModuleCategory.PASSIVE
    config_type = DummyConfig
    requires_network = True

    async def run(self, ctx, config):  # type: ignore[no-untyped-def]
        raise NotImplementedError


class OsintModule(BaseModule[DummyConfig]):
    name = "OSINT Search"
    slug = "osint.search"
    description = "Fake OSINT module."
    category = ModuleCategory.OSINT
    config_type = DummyConfig
    requires_network = False

    async def run(self, ctx, config):  # type: ignore[no-untyped-def]
        raise NotImplementedError


class ActiveModule(BaseModule[DummyConfig]):
    name = "HTTP Probe"
    slug = "active.probe"
    description = "Fake active module."
    category = ModuleCategory.ACTIVE
    config_type = DummyConfig
    requires_network = True
    requires_authorization = True

    async def run(self, ctx, config):  # type: ignore[no-untyped-def]
        raise NotImplementedError


class FuzzModule(BaseModule[DummyConfig]):
    name = "Content Discovery"
    slug = "fuzz.content"
    description = "Fake fuzz module."
    category = ModuleCategory.FUZZ
    config_type = DummyConfig
    requires_network = True

    async def run(self, ctx, config):  # type: ignore[no-untyped-def]
        raise NotImplementedError


def _registry() -> ModuleRegistry:
    return ModuleRegistry([ActiveModule, FuzzModule, OsintModule, PassiveModule])


def test_builtin_profiles_exist_and_respect_hard_caps() -> None:
    assert set(BUILTIN_PROFILES) == {"passive", "safe", "standard", "deep"}
    for profile in BUILTIN_PROFILES.values():
        assert profile.limits.max_concurrency <= HARD_LIMITS.max_concurrency
        assert profile.limits.global_rps <= HARD_LIMITS.global_rps
    assert BUILTIN_PROFILES["passive"].requires_authorization is False
    assert BUILTIN_PROFILES["safe"].requires_authorization is False
    assert BUILTIN_PROFILES["standard"].requires_authorization is True
    assert BUILTIN_PROFILES["deep"].requires_authorization is True


def test_safe_profile_excludes_dns_brute_force() -> None:
    safe = build_plan(default_registry(), BUILTIN_PROFILES["safe"])
    safe_slugs = [module.slug for module in safe.modules]
    assert "subdomain.passive" in safe_slugs
    assert "subdomain.merge" in safe_slugs
    assert "osint.github" in safe_slugs
    assert "subdomain.bruteforce" not in safe_slugs
    assert "subdomain.alive" not in safe_slugs
    assert "active.ports" not in safe_slugs
    assert "active.services" not in safe_slugs
    assert "active.http" not in safe_slugs
    assert "active.tls" not in safe_slugs
    assert "active.headers" not in safe_slugs
    assert "active.tech" not in safe_slugs
    assert "active.methods" not in safe_slugs
    assert "active.crawl" not in safe_slugs
    assert "active.screenshots" not in safe_slugs
    assert "fuzz.api" not in safe_slugs
    assert "fuzz.backups" not in safe_slugs
    assert "fuzz.discovery" not in safe_slugs
    assert "fuzz.graphql" not in safe_slugs
    assert "fuzz.js" not in safe_slugs
    assert "fuzz.params" not in safe_slugs
    assert "fuzz.recursive" not in safe_slugs
    assert "fuzz.vhosts" not in safe_slugs

    standard = build_plan(default_registry(), BUILTIN_PROFILES["standard"])
    standard_slugs = [module.slug for module in standard.modules]
    assert "subdomain.passive" in standard_slugs
    assert "subdomain.bruteforce" in standard_slugs
    assert "subdomain.alive" in standard_slugs
    assert "subdomain.merge" in standard_slugs
    assert "active.ports" in standard_slugs
    assert "active.services" in standard_slugs
    assert "active.http" in standard_slugs
    assert "active.tls" in standard_slugs
    assert "active.headers" in standard_slugs
    assert "active.methods" in standard_slugs
    assert "active.crawl" in standard_slugs
    assert "active.screenshots" in standard_slugs
    assert "fuzz.api" not in standard_slugs
    assert "fuzz.backups" not in standard_slugs
    assert "fuzz.discovery" not in standard_slugs
    assert "fuzz.graphql" not in standard_slugs
    assert "fuzz.js" not in standard_slugs
    assert "fuzz.params" not in standard_slugs
    assert "fuzz.recursive" not in standard_slugs
    assert "fuzz.vhosts" not in standard_slugs
    assert standard_slugs.index("active.ports") < standard_slugs.index("active.services")
    assert standard_slugs.index("active.services") < standard_slugs.index("active.http")
    assert standard_slugs.index("active.http") < standard_slugs.index("active.crawl")
    assert standard_slugs.index("active.http") < standard_slugs.index("active.headers")
    assert standard_slugs.index("active.http") < standard_slugs.index("active.methods")
    assert standard_slugs.index("active.http") < standard_slugs.index("active.tech")
    assert standard_slugs.index("active.http") < standard_slugs.index("active.screenshots")
    assert standard_slugs.index("active.services") < standard_slugs.index("active.tls")

    deep = build_plan(default_registry(), BUILTIN_PROFILES["deep"])
    deep_slugs = [module.slug for module in deep.modules]
    assert "fuzz.discovery" in deep_slugs
    assert "fuzz.api" in deep_slugs
    assert "fuzz.backups" in deep_slugs
    assert "fuzz.graphql" in deep_slugs
    assert "fuzz.js" in deep_slugs
    assert "fuzz.params" in deep_slugs
    assert "fuzz.recursive" in deep_slugs
    assert "fuzz.vhosts" in deep_slugs
    assert deep_slugs.index("active.http") < deep_slugs.index("fuzz.api")
    assert deep_slugs.index("fuzz.api") < deep_slugs.index("fuzz.backups")
    assert deep_slugs.index("fuzz.backups") < deep_slugs.index("fuzz.discovery")
    assert deep_slugs.index("fuzz.discovery") < deep_slugs.index("fuzz.graphql")
    assert deep_slugs.index("fuzz.graphql") < deep_slugs.index("fuzz.js")
    assert deep_slugs.index("fuzz.js") < deep_slugs.index("fuzz.params")
    assert deep_slugs.index("fuzz.params") < deep_slugs.index("fuzz.recursive")
    assert deep_slugs.index("fuzz.recursive") < deep_slugs.index("fuzz.vhosts")


def test_custom_profile_extends_builtin_and_tightens_limits() -> None:
    profile = Profile.from_mapping(
        {
            "version": 1,
            "name": "lab-quiet",
            "description": "A quieter safe profile.",
            "extends": "safe",
            "limits": {"global_rps": 1.0, "max_concurrency": 2},
            "options": {"passive.dns": {"timeout_s": 10}},
        }
    )

    assert profile.name == "lab-quiet"
    assert profile.categories == BUILTIN_PROFILES["safe"].categories
    assert profile.limits.global_rps == 1.0
    assert profile.limits.max_concurrency == 2
    assert profile.limits.per_host_rps == BUILTIN_PROFILES["safe"].limits.per_host_rps
    assert profile.options["passive.dns"]["timeout_s"] == 10


def test_custom_profile_cannot_exceed_hard_caps() -> None:
    with pytest.raises(ProfileError, match="above the hard cap"):
        Profile.from_mapping(
            {
                "version": 1,
                "name": "too-fast",
                "description": "Too fast.",
                "categories": ["passive"],
                "limits": {"global_rps": HARD_LIMITS.global_rps + 1},
            }
        )


def test_custom_profile_rejects_unknown_keys_and_bad_extends() -> None:
    with pytest.raises(ProfileError, match="unknown profile key"):
        Profile.from_mapping({"version": 1, "name": "bad", "description": "Bad.", "surprise": True})

    with pytest.raises(ProfileError, match="unknown built-in"):
        Profile.from_mapping(
            {
                "version": 1,
                "name": "bad",
                "description": "Bad.",
                "extends": "missing",
            }
        )


def test_profile_requires_name_and_description() -> None:
    with pytest.raises(ProfileError, match="name is required"):
        Profile.from_mapping({"version": 1, "description": "No name."})
    with pytest.raises(ProfileError, match="must have a description"):
        Profile.from_mapping({"version": 1, "name": "quiet"})


def test_load_profile_file(tmp_path: Path) -> None:
    path = tmp_path / "lab.yml"
    path.write_text(
        "version: 1\n"
        "name: lab\n"
        "description: Lab profile.\n"
        "categories: [passive, osint]\n"
        "limits:\n"
        "  module_timeout_s: 30\n",
        encoding="utf-8",
    )

    profile = load_profile_file(path)
    assert profile.name == "lab"
    assert profile.categories == (ModuleCategory.PASSIVE, ModuleCategory.OSINT)
    assert profile.limits.module_timeout_s == 30
    assert resolve_profile(str(path)) == profile


def test_resolve_profile_rejects_unknown_name() -> None:
    with pytest.raises(ProfileError, match="unknown profile"):
        resolve_profile("does-not-exist")


def test_build_plan_orders_by_category_then_slug_and_builds_configs() -> None:
    profile = Profile.from_mapping(
        {
            "version": 1,
            "name": "ordered",
            "description": "Ordered plan.",
            "categories": ["active", "passive", "osint"],
            "options": {"active.probe": {"label": "from-profile"}},
        }
    )

    plan = build_plan(
        _registry(),
        profile,
        options={"active.probe": {"timeout_s": 12}},
    )

    assert [module.slug for module in plan.modules] == [
        "passive.dns",
        "osint.search",
        "active.probe",
    ]
    assert plan.requires_authorization is True
    active = plan.modules[-1]
    assert active.config.label == "from-profile"
    assert active.config.timeout_s == 12
    assert active.timeout_s == profile.limits.module_timeout_s


def test_build_plan_rejects_unknown_module_and_option() -> None:
    unknown_module = Profile.from_mapping(
        {
            "version": 1,
            "name": "unknown",
            "description": "Unknown module.",
            "modules": ["passive.missing"],
        }
    )
    with pytest.raises(ProfileError, match="unknown module"):
        build_plan(_registry(), unknown_module)

    bad_option = Profile.from_mapping(
        {
            "version": 1,
            "name": "bad-option",
            "description": "Bad option.",
            "modules": ["passive.dns"],
            "options": {"passive.dns": {"nope": 1}},
        }
    )
    with pytest.raises(ProfileError, match="unknown option"):
        build_plan(_registry(), bad_option)


def test_build_plan_offline_filters_network_modules() -> None:
    profile = Profile.from_mapping(
        {
            "version": 1,
            "name": "offline",
            "description": "Offline plan.",
            "categories": ["passive", "osint"],
        }
    )

    plan = build_plan(_registry(), profile, offline=True)
    assert [module.slug for module in plan.modules] == ["osint.search"]

    only_network = Profile.from_mapping(
        {
            "version": 1,
            "name": "network-only",
            "description": "Network only.",
            "categories": ["active"],
        }
    )
    with pytest.raises(ProfileError, match="selects no runnable modules"):
        build_plan(_registry(), only_network, offline=True)


def test_profile_digest_is_stable() -> None:
    profile = BUILTIN_PROFILES["safe"]
    assert profile.digest == Profile.from_dict(profile.to_dict()).digest
    assert ProfileLimits().to_dict()["max_concurrency"] == 8
    assert ModuleStatus.OK.value == "ok"
