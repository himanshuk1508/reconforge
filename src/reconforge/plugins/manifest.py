"""Plugin manifest parsing and compatibility checks."""

from __future__ import annotations

import contextlib
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from reconforge import __version__
from reconforge.core.errors import PluginError

PLUGIN_API_VERSION = 1
PLUGIN_ENTRY_POINT_GROUP = "reconforge.modules"
ALLOWED_PERMISSIONS = frozenset({"network", "filesystem", "subprocess"})

_REQUIRED_FIELDS = (
    "api_version",
    "module_class",
    "min_reconforge",
    "permissions",
    "author",
)
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,3}$")
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")


@dataclass(frozen=True, slots=True)
class PluginManifest:
    """Validated metadata declared by an installed plugin."""

    api_version: int
    module_class: str
    min_reconforge: str
    permissions: frozenset[str]
    author: str
    name: str | None = None
    description: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "api_version": self.api_version,
            "module_class": self.module_class,
            "min_reconforge": self.min_reconforge,
            "permissions": sorted(self.permissions),
            "author": self.author,
            "name": self.name,
            "description": self.description,
        }


def parse_version(value: str) -> tuple[int, ...]:
    """Parse a dotted numeric version used by manifests and core releases."""

    if not isinstance(value, str):
        raise PluginError("plugin version values must be strings")
    stripped = value.strip()
    if not _VERSION_RE.match(stripped):
        raise PluginError(
            f"invalid plugin version: {value!r}",
            detail="use up to four dot-separated integers such as 1.0.0",
        )
    return tuple(int(part) for part in stripped.split("."))


def version_at_least(found: str, required: str) -> bool:
    """Return True when ``found`` is greater than or equal to ``required``."""

    left = parse_version(found)
    right = parse_version(required)
    width = max(len(left), len(right))
    return left + (0,) * (width - len(left)) >= right + (0,) * (width - len(right))


def parse_manifest(data: Mapping[str, object], *, path: str = "plugin manifest") -> PluginManifest:
    """Validate manifest fields and reject unknown permissions."""

    if not isinstance(data, Mapping):
        raise PluginError(f"{path} must be a mapping")
    for field_name in _REQUIRED_FIELDS:
        if field_name not in data:
            raise PluginError(f"{path} is missing required field: {field_name}")

    api_version = data["api_version"]
    if isinstance(api_version, bool) or not isinstance(api_version, int):
        raise PluginError(f"{path}.api_version must be an integer")
    if api_version < 1:
        raise PluginError(f"{path}.api_version must be positive")

    module_class = data["module_class"]
    if not isinstance(module_class, str) or not module_class.strip():
        raise PluginError(f"{path}.module_class must be a non-empty string")
    module_class = module_class.strip()
    if len(module_class) > 256 or not _IDENTIFIER_RE.match(module_class):
        raise PluginError(
            f"{path}.module_class must be a dotted Python identifier",
        )

    min_reconforge = data["min_reconforge"]
    if not isinstance(min_reconforge, str) or not min_reconforge.strip():
        raise PluginError(f"{path}.min_reconforge must be a non-empty string")
    min_reconforge = min_reconforge.strip()
    try:
        parse_version(min_reconforge)
    except PluginError as exc:
        raise PluginError(
            f"{path}.min_reconforge must be a dotted numeric version",
            detail=str(exc),
        ) from exc

    permissions_raw = data["permissions"]
    if isinstance(permissions_raw, (str, bytes)) or not isinstance(
        permissions_raw, (list, tuple, set, frozenset)
    ):
        raise PluginError(f"{path}.permissions must be a sequence of permission names")
    permissions: set[str] = set()
    for permission in permissions_raw:
        if not isinstance(permission, str) or not permission.strip():
            raise PluginError(f"{path}.permissions must contain non-empty strings")
        normalized = permission.strip().lower()
        if normalized not in ALLOWED_PERMISSIONS:
            raise PluginError(
                f"{path} requests unknown permission: {permission}",
                detail=f"allowed permissions are: {', '.join(sorted(ALLOWED_PERMISSIONS))}",
            )
        permissions.add(normalized)

    author = data["author"]
    if not isinstance(author, str) or not author.strip():
        raise PluginError(f"{path}.author must be a non-empty string")
    author = " ".join(author.split())
    if len(author) > 256:
        raise PluginError(f"{path}.author exceeds 256 characters")

    name = data.get("name")
    if name is not None:
        if not isinstance(name, str) or not name.strip():
            raise PluginError(f"{path}.name must be a non-empty string when present")
        name = name.strip()[:128]

    description = data.get("description")
    if description is not None:
        if not isinstance(description, str):
            raise PluginError(f"{path}.description must be a string when present")
        description = " ".join(description.split())[:512]

    return PluginManifest(
        api_version=api_version,
        module_class=module_class,
        min_reconforge=min_reconforge,
        permissions=frozenset(permissions),
        author=author,
        name=name,
        description=description,
    )


def check_compatibility(
    manifest: PluginManifest,
    *,
    core_version: str = __version__,
) -> None:
    """Refuse manifests for another plugin API or a newer core requirement."""

    if manifest.api_version != PLUGIN_API_VERSION:
        raise PluginError(
            f"plugin API version {manifest.api_version} is not supported",
            detail=f"this ReconForge build implements plugin API version {PLUGIN_API_VERSION}",
        )
    if not version_at_least(core_version, manifest.min_reconforge):
        raise PluginError(
            f"plugin requires ReconForge {manifest.min_reconforge} or newer",
            detail=f"running ReconForge {core_version}",
        )


def manifest_from_object(loaded: object, *, entry_name: str) -> PluginManifest:
    """Extract a manifest mapping from a plugin class or its defining module."""

    candidates: list[Mapping[str, object]] = []
    for attribute in ("plugin_manifest", "PLUGIN_MANIFEST", "manifest"):
        if hasattr(loaded, attribute):
            with contextlib.suppress(Exception):
                value = getattr(loaded, attribute)
                if isinstance(value, Mapping):
                    candidates.append(value)
    module_name = getattr(loaded, "__module__", None)
    if isinstance(module_name, str):
        module = sys.modules.get(module_name)
        if module is not None:
            for attribute in ("PLUGIN_MANIFEST", "MANIFEST", "plugin_manifest"):
                value = getattr(module, attribute, None)
                if isinstance(value, Mapping):
                    candidates.append(value)
    if not candidates:
        raise PluginError(
            f"plugin {entry_name} is missing manifest metadata",
            detail=(
                "define plugin_manifest/PLUGIN_MANIFEST with api_version, module_class, "
                "min_reconforge, permissions, and author"
            ),
        )
    return parse_manifest(candidates[0], path=f"plugin {entry_name} manifest")


def manifest_mapping_from_object(loaded: object) -> Mapping[str, Any] | None:
    """Return the raw manifest mapping when present (used for diagnostics)."""

    for attribute in ("plugin_manifest", "PLUGIN_MANIFEST", "manifest"):
        value = getattr(loaded, attribute, None)
        if isinstance(value, Mapping):
            return value
    return None


__all__ = [
    "ALLOWED_PERMISSIONS",
    "PLUGIN_API_VERSION",
    "PLUGIN_ENTRY_POINT_GROUP",
    "PluginManifest",
    "check_compatibility",
    "manifest_from_object",
    "manifest_mapping_from_object",
    "parse_manifest",
    "parse_version",
    "version_at_least",
]
