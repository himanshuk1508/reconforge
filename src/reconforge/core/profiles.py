"""Profiles turn a safety posture into an ordered module plan.

Profiles are data, not code. Built-in profiles describe the everyday postures;
custom YAML profiles may extend one of them and tighten limits, but they can
never exceed the hard caps compiled into this module.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml

from reconforge.core.errors import ProfileError, ValidationError
from reconforge.core.registry import ModuleRegistry
from reconforge.models.enums import ModuleCategory

_PROFILE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_SLUG_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+$")
_MAX_PROFILE_BYTES = 1024 * 1024

CATEGORY_ORDER: tuple[ModuleCategory, ...] = (
    ModuleCategory.PASSIVE,
    ModuleCategory.OSINT,
    ModuleCategory.SUBDOMAIN,
    ModuleCategory.ACTIVE,
    ModuleCategory.FUZZ,
    ModuleCategory.VULN,
)

_AUTHORIZED_CATEGORIES = frozenset(
    {
        ModuleCategory.SUBDOMAIN,
        ModuleCategory.ACTIVE,
        ModuleCategory.FUZZ,
        ModuleCategory.VULN,
    }
)


@dataclass(frozen=True, slots=True)
class ProfileLimits:
    """Scan-wide limits; every value has a hard upper bound."""

    global_rps: float = 2.0
    per_host_rps: float = 1.0
    max_concurrency: int = 8
    request_timeout_s: float = 10.0
    max_redirects: int = 5
    module_timeout_s: float = 600.0
    retries: int = 2

    @classmethod
    def from_mapping(
        cls,
        value: Any,
        *,
        base: ProfileLimits | None = None,
        path: str = "limits",
    ) -> ProfileLimits:
        data = _mapping(value, path)
        _unknown(
            data,
            {
                "global_rps",
                "per_host_rps",
                "max_concurrency",
                "request_timeout_s",
                "max_redirects",
                "module_timeout_s",
                "retries",
            },
            path,
        )
        defaults = base or cls()
        return cls(
            global_rps=_number(data, "global_rps", defaults.global_rps, path, 0.1, 100.0),
            per_host_rps=_number(data, "per_host_rps", defaults.per_host_rps, path, 0.1, 100.0),
            max_concurrency=_integer(
                data, "max_concurrency", defaults.max_concurrency, path, 1, 64
            ),
            request_timeout_s=_number(
                data, "request_timeout_s", defaults.request_timeout_s, path, 0.1, 300.0
            ),
            max_redirects=_integer(data, "max_redirects", defaults.max_redirects, path, 0, 20),
            module_timeout_s=_number(
                data, "module_timeout_s", defaults.module_timeout_s, path, 1.0, 7200.0
            ),
            retries=_integer(data, "retries", defaults.retries, path, 0, 5),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "global_rps": self.global_rps,
            "per_host_rps": self.per_host_rps,
            "max_concurrency": self.max_concurrency,
            "request_timeout_s": self.request_timeout_s,
            "max_redirects": self.max_redirects,
            "module_timeout_s": self.module_timeout_s,
            "retries": self.retries,
        }


HARD_LIMITS = ProfileLimits(
    global_rps=20.0,
    per_host_rps=10.0,
    max_concurrency=32,
    request_timeout_s=60.0,
    max_redirects=10,
    module_timeout_s=3600.0,
    retries=3,
)


@dataclass(frozen=True, slots=True)
class Profile:
    """A named module selection plus limit overrides."""

    name: str
    description: str
    categories: tuple[ModuleCategory, ...] = ()
    modules: tuple[str, ...] = ()
    options: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    limits: ProfileLimits = field(default_factory=ProfileLimits)
    requires_authorization: bool = False

    def __post_init__(self) -> None:
        if not _PROFILE_NAME_RE.match(self.name):
            raise ProfileError(
                f"invalid profile name: {self.name!r}",
                detail="use lower-case letters, digits, '-' and '_'",
            )
        if not self.description.strip():
            raise ProfileError(f"profile {self.name} must have a description")
        for module in self.modules:
            if not _SLUG_RE.match(module):
                raise ProfileError(f"profile {self.name} has an invalid module slug: {module}")
        frozen_options = {
            slug: MappingProxyType(dict(values)) for slug, values in self.options.items()
        }
        object.__setattr__(self, "options", MappingProxyType(frozen_options))
        _check_hard_limits(self.name, self.limits)

    @property
    def digest(self) -> str:
        import json

        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "categories": [category.value for category in self.categories],
            "modules": list(self.modules),
            "options": {slug: dict(values) for slug, values in self.options.items()},
            "limits": self.limits.to_dict(),
            "requires_authorization": self.requires_authorization,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Profile:
        return cls.from_mapping(value)

    @classmethod
    def from_mapping(cls, value: Any, *, path: str = "profile") -> Profile:
        data = _mapping(value, path)
        _unknown(
            data,
            {
                "version",
                "name",
                "description",
                "extends",
                "categories",
                "modules",
                "options",
                "limits",
                "requires_authorization",
            },
            path,
        )
        version = data.get("version", 1)
        if isinstance(version, bool) or not isinstance(version, int) or version != 1:
            raise ProfileError(f"{path}.version must be 1")

        extends = data.get("extends")
        base: Profile | None = None
        if extends is not None:
            if not isinstance(extends, str) or extends not in BUILTIN_PROFILES:
                raise ProfileError(f"profile extends unknown built-in: {extends!r}")
            if extends == data.get("name"):
                raise ProfileError("profile cannot extend itself")
            base = BUILTIN_PROFILES[extends]

        name = data.get("name", base.name if base else None)
        if not isinstance(name, str) or not name:
            raise ProfileError(f"{path}.name is required")
        description = data.get("description", base.description if base else "")
        if not isinstance(description, str):
            raise ProfileError(f"{path}.description must be a string")

        categories = _categories(data.get("categories"), base.categories if base else (), path)
        modules = _modules(data.get("modules"), base.modules if base else (), path)
        options = _options(data.get("options"), base.options if base else {}, path)
        limits = ProfileLimits.from_mapping(
            data.get("limits"),
            base=base.limits if base else None,
            path=f"{path}.limits",
        )
        default_authorization = _default_requires_authorization(categories)
        requires_authorization = _boolean(
            data,
            "requires_authorization",
            base.requires_authorization if base else default_authorization,
            path,
        )
        return cls(
            name=name,
            description=description,
            categories=categories,
            modules=modules,
            options=options,
            limits=limits,
            requires_authorization=requires_authorization,
        )


@dataclass(frozen=True, slots=True)
class PlannedModule:
    """One module plus the config the engine will hand to it."""

    slug: str
    category: ModuleCategory
    config: Any
    requires_authorization: bool
    timeout_s: float
    dependencies: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ScanPlan:
    profile: Profile
    modules: tuple[PlannedModule, ...]
    requires_authorization: bool


_BUILTIN_DATA: dict[str, dict[str, Any]] = {
    "passive": {
        "version": 1,
        "name": "passive",
        "description": "Passive DNS and OSINT sources only; no requests to the target.",
        "categories": ["passive", "osint"],
        "limits": {
            "global_rps": 1.0,
            "per_host_rps": 0.5,
            "max_concurrency": 4,
            "request_timeout_s": 10.0,
            "max_redirects": 3,
            "module_timeout_s": 300.0,
            "retries": 1,
        },
        "requires_authorization": False,
    },
    "safe": {
        "version": 1,
        "name": "safe",
        "description": "Passive sources and passive subdomain discovery; no brute force.",
        "modules": [
            "passive.asn",
            "passive.ct",
            "passive.dns",
            "passive.dnssec",
            "passive.emails",
            "passive.ipintel",
            "passive.mail",
            "passive.ptr",
            "passive.rdap",
            "passive.tech",
            "passive.wayback",
            "osint.github",
            "subdomain.merge",
            "subdomain.passive",
        ],
        "limits": {
            "global_rps": 2.0,
            "per_host_rps": 1.0,
            "max_concurrency": 8,
            "request_timeout_s": 10.0,
            "max_redirects": 5,
            "module_timeout_s": 600.0,
            "retries": 2,
        },
        "requires_authorization": False,
    },
    "standard": {
        "version": 1,
        "name": "standard",
        "description": "Safe coverage plus DNS brute force and active probing.",
        "categories": ["passive", "osint", "subdomain", "active"],
        "limits": {
            "global_rps": 5.0,
            "per_host_rps": 2.0,
            "max_concurrency": 8,
            "request_timeout_s": 10.0,
            "max_redirects": 5,
            "module_timeout_s": 900.0,
            "retries": 2,
        },
        "requires_authorization": True,
    },
    "deep": {
        "version": 1,
        "name": "deep",
        "description": "Explicit opt-in profile with fuzzing and vulnerability checks.",
        "categories": ["passive", "osint", "subdomain", "active", "fuzz", "vuln"],
        "limits": {
            "global_rps": 10.0,
            "per_host_rps": 5.0,
            "max_concurrency": 16,
            "request_timeout_s": 15.0,
            "max_redirects": 8,
            "module_timeout_s": 1800.0,
            "retries": 3,
        },
        "requires_authorization": True,
    },
}


def resolve_profile(value: str, *, base_dir: Path | None = None) -> Profile:
    """Resolve a built-in name or a YAML profile path."""

    if value in BUILTIN_PROFILES:
        return BUILTIN_PROFILES[value]
    candidate = Path(value).expanduser()
    if not candidate.is_absolute() and base_dir is not None:
        candidate = base_dir / candidate
    if candidate.exists():
        return load_profile_file(candidate)
    raise ProfileError(
        f"unknown profile: {value}",
        detail=f"built-ins are: {', '.join(sorted(BUILTIN_PROFILES))}",
    )


def load_profile_file(path: Path) -> Profile:
    """Load a custom profile from YAML."""

    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ProfileError(f"cannot read profile: {path}", detail=str(exc)) from exc
    if size > _MAX_PROFILE_BYTES:
        raise ProfileError(f"profile is too large: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ProfileError(f"cannot read profile: {path}", detail=str(exc)) from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ProfileError(f"invalid YAML in profile: {path}", detail=str(exc)) from exc
    return Profile.from_mapping(data, path=f"profile {path.name}")


def build_plan(
    registry: ModuleRegistry,
    profile: Profile,
    *,
    options: Mapping[str, Mapping[str, Any]] | None = None,
    offline: bool = False,
) -> ScanPlan:
    """Select and order modules for ``profile`` and build their configs."""

    overrides = options or {}
    if profile.modules:
        selected = []
        for slug in profile.modules:
            try:
                selected.append(registry.get(slug))
            except ValidationError as exc:
                raise ProfileError(
                    f"profile {profile.name} references unknown module: {slug}"
                ) from exc
    else:
        selected = [module for module in registry.all() if module.category in profile.categories]

    if offline:
        selected = [module for module in selected if not module.requires_network]

    unique = {module.slug: module for module in selected}
    ordered = _order_modules(sorted(unique.values(), key=_module_order))
    if not ordered:
        detail = "offline mode excludes every selected module" if offline else None
        raise ProfileError(f"profile {profile.name} selects no runnable modules", detail=detail)

    planned: list[PlannedModule] = []
    for module in ordered:
        merged = _merge_options(
            profile.options.get(module.slug, {}),
            overrides.get(module.slug, {}),
        )
        config = _build_config(module.config_type, merged, profile.name, module.slug)
        planned.append(
            PlannedModule(
                slug=module.slug,
                category=module.category,
                config=config,
                requires_authorization=module.requires_authorization,
                timeout_s=profile.limits.module_timeout_s,
                dependencies=tuple(module.dependencies),
            )
        )

    return ScanPlan(
        profile=profile,
        modules=tuple(planned),
        requires_authorization=profile.requires_authorization
        or any(module.requires_authorization for module in planned),
    )


def _module_order(module: Any) -> tuple[int, str]:
    return (CATEGORY_ORDER.index(module.category), module.slug)


def _order_modules(modules: list[Any]) -> list[Any]:
    """Place declared dependencies before dependants within their category.

    Cross-category dependencies are already satisfied by category order. The
    topological pass is stable: modules that are ready keep their slug order.
    A dependency cycle falls back to the original order rather than looping.
    """

    ordered: list[Any] = []
    for category in CATEGORY_ORDER:
        group = [module for module in modules if module.category is category]
        ordered.extend(_order_group(group))
    return ordered


def _order_group(group: list[Any]) -> list[Any]:
    pending = list(group)
    available: list[Any] = []
    placed: set[str] = set()
    group_slugs = {module.slug for module in group}
    while pending:
        for index, module in enumerate(pending):
            dependencies = set(module.dependencies) & group_slugs
            if dependencies <= placed:
                available.append(module)
                placed.add(module.slug)
                pending.pop(index)
                break
        else:
            available.extend(pending)
            break
    return available


def _build_config(
    config_type: type[Any], options: Mapping[str, Any], profile_name: str, slug: str
) -> Any:
    if not dataclasses.is_dataclass(config_type):
        raise ProfileError(f"module {slug} does not declare a dataclass config_type")
    allowed = {item.name for item in dataclasses.fields(config_type)}
    unknown = sorted(set(options) - allowed)
    if unknown:
        raise ProfileError(
            f"profile {profile_name} has unknown option(s) for {slug}: {', '.join(unknown)}"
        )
    try:
        return config_type(**options)
    except TypeError as exc:
        raise ProfileError(f"invalid options for module {slug}: {exc}") from exc


def _merge_options(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    merged.update(override)
    return merged


def _categories(
    value: Any, default: tuple[ModuleCategory, ...], path: str
) -> tuple[ModuleCategory, ...]:
    if value is None:
        return default
    if not isinstance(value, list | tuple):
        raise ProfileError(f"{path}.categories must be a list")
    categories: list[ModuleCategory] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise ProfileError(f"{path}.categories[{index}] must be a string")
        try:
            category = ModuleCategory(item.strip().casefold())
        except ValueError as exc:
            allowed = ", ".join(category.value for category in CATEGORY_ORDER)
            raise ProfileError(
                f"{path}.categories[{index}] is not a known category: {item!r}",
                detail=f"allowed categories: {allowed}",
            ) from exc
        if category not in categories:
            categories.append(category)
    return tuple(categories)


def _modules(value: Any, default: tuple[str, ...], path: str) -> tuple[str, ...]:
    if value is None:
        return default
    if not isinstance(value, list | tuple):
        raise ProfileError(f"{path}.modules must be a list")
    modules: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not _SLUG_RE.match(item.strip()):
            raise ProfileError(f"{path}.modules[{index}] is not a valid module slug")
        slug = item.strip()
        if slug not in modules:
            modules.append(slug)
    return tuple(modules)


def _options(
    value: Any, default: Mapping[str, Mapping[str, Any]], path: str
) -> Mapping[str, Mapping[str, Any]]:
    merged: dict[str, dict[str, Any]] = {slug: dict(values) for slug, values in default.items()}
    if value is None:
        return merged
    data = _mapping(value, f"{path}.options")
    for slug, options in data.items():
        if not isinstance(slug, str) or not _SLUG_RE.match(slug):
            raise ProfileError(f"{path}.options contains an invalid module slug: {slug!r}")
        if not isinstance(options, Mapping):
            raise ProfileError(f"{path}.options.{slug} must be a mapping")
        merged.setdefault(slug, {}).update(options)
    return merged


def _default_requires_authorization(categories: tuple[ModuleCategory, ...]) -> bool:
    return any(category in _AUTHORIZED_CATEGORIES for category in categories)


def _check_hard_limits(name: str, limits: ProfileLimits) -> None:
    checks = {
        "global_rps": HARD_LIMITS.global_rps,
        "per_host_rps": HARD_LIMITS.per_host_rps,
        "max_concurrency": HARD_LIMITS.max_concurrency,
        "request_timeout_s": HARD_LIMITS.request_timeout_s,
        "max_redirects": HARD_LIMITS.max_redirects,
        "module_timeout_s": HARD_LIMITS.module_timeout_s,
        "retries": HARD_LIMITS.retries,
    }
    for field_name, maximum in checks.items():
        value = getattr(limits, field_name)
        if value > maximum:
            raise ProfileError(
                f"profile {name} sets {field_name} above the hard cap",
                detail=f"{value} > {maximum}",
            )


def _mapping(value: Any, path: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ProfileError(f"{path} must be a mapping")
    return value


def _unknown(mapping: Mapping[str, Any], allowed: set[str], path: str) -> None:
    extra = sorted(set(mapping) - allowed)
    if extra:
        raise ProfileError(f"unknown profile key(s) at {path}: {', '.join(extra)}")


def _boolean(mapping: Mapping[str, Any], key: str, default: bool, path: str) -> bool:
    value = mapping.get(key, default)
    if not isinstance(value, bool):
        raise ProfileError(f"{path}.{key} must be a boolean")
    return value


def _integer(
    mapping: Mapping[str, Any],
    key: str,
    default: int,
    path: str,
    minimum: int,
    maximum: int,
) -> int:
    value = mapping.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProfileError(f"{path}.{key} must be an integer")
    if not minimum <= value <= maximum:
        raise ProfileError(f"{path}.{key} must be between {minimum} and {maximum}")
    return value


def _number(
    mapping: Mapping[str, Any],
    key: str,
    default: float,
    path: str,
    minimum: float,
    maximum: float,
) -> float:
    value = mapping.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ProfileError(f"{path}.{key} must be a number")
    number = float(value)
    if not minimum <= number <= maximum:
        raise ProfileError(f"{path}.{key} must be between {minimum} and {maximum}")
    return number


# Built-ins are built after the helpers above exist. ``from_mapping`` only
# consults this table when a custom profile declares ``extends``.
BUILTIN_PROFILES: dict[str, Profile] = {
    name: Profile.from_mapping(data) for name, data in _BUILTIN_DATA.items()
}
