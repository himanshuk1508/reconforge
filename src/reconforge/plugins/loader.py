"""Plugin discovery, digest trust checks, and validated entry-point loading.

Plugins are disabled by default. Trust is decided from distribution metadata
before an entry point is imported: a config allowlist entry must match the
installed package name and its SHA-256 distribution digest, or the operator must
pass ``--allow-plugin <name>`` for the current run. Only trusted entry points are
imported and validated against the plugin API version and module contract.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import logging
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from reconforge import __version__
from reconforge.config.schema import PluginsConfig
from reconforge.core.errors import PluginError
from reconforge.modules.base import BaseModule
from reconforge.plugins.manifest import (
    PLUGIN_ENTRY_POINT_GROUP,
    PluginManifest,
    check_compatibility,
    manifest_from_object,
)

_LOGGER = logging.getLogger("reconforge.plugins")
_LOGGER_RE = re.compile(r"[^a-z0-9]+")
_ALLOWLIST_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]{0,127})\s*(?:@|=|:)\s*sha256:(?P<digest>[0-9a-fA-F]{64})$"
)
_MAX_FILES = 20_000
_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_DISTRIBUTION_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class AllowlistEntry:
    """One parsed ``<name>@sha256:<digest>`` trust entry."""

    name: str
    digest: str


@dataclass(frozen=True, slots=True)
class PluginRefusal:
    """A discovered or requested plugin that was not loaded."""

    name: str
    package: str | None
    digest: str | None
    reason: str
    requested: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "package": self.package,
            "digest": self.digest,
            "reason": self.reason,
            "requested": self.requested,
        }


@dataclass(frozen=True, slots=True)
class LoadedPlugin:
    """A trusted plugin that passed manifest, API, and contract checks."""

    name: str
    package: str | None
    digest: str | None
    manifest: PluginManifest
    module_class: type[BaseModule[Any]]
    entry_point: str
    reason: str

    def audit_detail(self) -> dict[str, object]:
        return {
            "name": self.name,
            "package": self.package,
            "digest": self.digest,
            "reason": self.reason,
            "entry_point": self.entry_point,
            "slug": self.module_class.slug,
            "api_version": self.manifest.api_version,
            "permissions": sorted(self.manifest.permissions),
            "author": self.manifest.author,
        }


@dataclass(frozen=True, slots=True)
class PluginLoadResult:
    """All trust and loading decisions made for one process."""

    enabled: bool
    loaded: tuple[LoadedPlugin, ...] = ()
    refused: tuple[PluginRefusal, ...] = ()
    requested: tuple[str, ...] = ()

    @property
    def modules(self) -> tuple[type[BaseModule[Any]], ...]:
        return tuple(plugin.module_class for plugin in self.loaded)

    @property
    def requested_failures(self) -> tuple[PluginRefusal, ...]:
        return tuple(refusal for refusal in self.refused if refusal.requested)

    def raise_for_requested(self) -> None:
        """Raise a clear error when an explicitly requested plugin failed."""

        failures = self.requested_failures
        if not failures:
            return
        names = ", ".join(refusal.name for refusal in failures)
        detail = "; ".join(f"{refusal.name}: {refusal.reason}" for refusal in failures)
        raise PluginError(f"requested plugin(s) could not be loaded: {names}", detail=detail)


def normalize_plugin_name(value: str) -> str:
    """Normalize distribution and entry-point names for comparison."""

    return _LOGGER_RE.sub("-", value.strip().lower()).strip("-")


def parse_allowlist(entries: Sequence[str]) -> tuple[AllowlistEntry, ...]:
    """Parse digest allowlist entries with actionable refusal messages."""

    parsed: list[AllowlistEntry] = []
    for raw in entries:
        if not isinstance(raw, str):
            raise PluginError("plugins.allowlist entries must be strings")
        candidate = raw.strip()
        match = _ALLOWLIST_RE.fullmatch(candidate)
        if match is None:
            raise PluginError(
                "invalid plugins.allowlist entry",
                detail=(f"expected '<package>@sha256:<64 hex characters>', got {candidate[:80]!r}"),
            )
        normalized = normalize_plugin_name(match.group("name"))
        if not normalized:
            raise PluginError("invalid plugins.allowlist entry: empty package name")
        parsed.append(AllowlistEntry(name=normalized, digest=match.group("digest").lower()))
    return tuple(parsed)


def distribution_digest(distribution: Any) -> str:
    """Hash the sorted installed files of a Python distribution."""

    try:
        files = distribution.files
    except Exception as exc:
        raise PluginError("cannot list installed distribution files", detail=str(exc)) from exc
    if not files:
        raise PluginError(
            "installed distribution does not expose a file list",
            detail="cannot compute a trust digest",
        )
    try:
        ordered = sorted(files, key=lambda item: str(item).replace("\\", "/"))
    except Exception as exc:
        raise PluginError("cannot sort distribution files", detail=str(exc)) from exc
    if len(ordered) > _MAX_FILES:
        raise PluginError(f"distribution exceeds the {_MAX_FILES}-file digest limit")

    digest = hashlib.sha256()
    hashed_files = 0
    total_bytes = 0
    for entry in ordered:
        relative = str(entry).replace("\\", "/")
        if relative.endswith(".pyc") or "/__pycache__/" in f"/{relative}":
            continue
        try:
            located = distribution.locate_file(entry)
        except Exception as exc:
            raise PluginError(
                f"cannot locate installed file for digest: {relative}",
                detail=str(exc),
            ) from exc
        path = Path(located)
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise PluginError(
                f"cannot stat installed file for digest: {relative}",
                detail=str(exc),
            ) from exc
        if size > _MAX_FILE_BYTES:
            raise PluginError(f"installed file exceeds the digest size limit: {relative}")
        total_bytes += size
        if total_bytes > _MAX_DISTRIBUTION_BYTES:
            raise PluginError("distribution exceeds the total digest size limit")
        digest.update(relative.encode("utf-8"))
        digest.update(b"\x00")
        read = 0
        try:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(min(65536, _MAX_FILE_BYTES + 1 - read))
                    if not chunk:
                        break
                    digest.update(chunk)
                    read += len(chunk)
                    if read > _MAX_FILE_BYTES:
                        raise PluginError(
                            f"installed file grew beyond the digest size limit: {relative}"
                        )
        except OSError as exc:
            raise PluginError(
                f"cannot read installed file for digest: {relative}",
                detail=str(exc),
            ) from exc
        digest.update(b"\x00")
        hashed_files += 1
    if hashed_files == 0:
        raise PluginError("installed distribution contains no hashable files")
    return digest.hexdigest()


def discover_entry_points() -> tuple[importlib.metadata.EntryPoint, ...]:
    """Return installed ``reconforge.modules`` entry points without importing them."""

    entry_points = importlib.metadata.entry_points()
    if hasattr(entry_points, "select"):
        selected = list(entry_points.select(group=PLUGIN_ENTRY_POINT_GROUP))
    elif isinstance(entry_points, Mapping):
        selected = list(entry_points.get(PLUGIN_ENTRY_POINT_GROUP, ()))
    else:  # pragma: no cover - compatibility with older importlib.metadata
        selected = [
            entry
            for entry in entry_points
            if getattr(entry, "group", None) == PLUGIN_ENTRY_POINT_GROUP
        ]
    return tuple(sorted(selected, key=lambda entry: getattr(entry, "name", "")))


def _distribution_of(entry_point: Any) -> Any:
    try:
        return getattr(entry_point, "dist", None)
    except Exception:
        return None


def _package_name(entry_point: Any) -> str | None:
    distribution = _distribution_of(entry_point)
    if distribution is None:
        return None
    try:
        name = getattr(distribution, "name", None)
    except Exception:
        return None
    if isinstance(name, str) and name.strip():
        return name.strip()
    return None


def _entry_point_name(entry_point: Any) -> str | None:
    try:
        name = getattr(entry_point, "name", None)
    except Exception:
        return None
    if isinstance(name, str) and name.strip():
        return name.strip()
    return None


def _matches_name(candidate: str, entry_name: str, package: str | None) -> bool:
    normalized = normalize_plugin_name(candidate)
    if not normalized:
        return False
    if normalized == normalize_plugin_name(entry_name):
        return True
    return package is not None and normalized == normalize_plugin_name(package)


def _resolve_module_class(
    loaded: Any,
    manifest: PluginManifest,
) -> type[BaseModule[Any]]:
    candidate: Any = loaded
    if isinstance(loaded, ModuleType):
        requested = manifest.module_class.split(".")[-1]
        candidate = getattr(loaded, requested, None)
    if not isinstance(candidate, type):
        raise PluginError(
            f"plugin module_class {manifest.module_class!r} is not a class",
        )
    try:
        is_module = issubclass(candidate, BaseModule)
    except TypeError:
        is_module = False
    if not is_module:
        raise PluginError(
            f"plugin module_class {manifest.module_class!r} must subclass BaseModule",
        )
    accepted = {
        candidate.__name__,
        candidate.__qualname__,
        f"{candidate.__module__}.{candidate.__name__}",
        f"{candidate.__module__}.{candidate.__qualname__}",
    }
    if manifest.module_class not in accepted:
        raise PluginError(
            f"plugin manifest module_class {manifest.module_class!r} does not match "
            f"loaded class {candidate.__qualname__}",
        )
    return candidate


def _load_trusted_entry_point(
    entry_point: Any,
    *,
    name: str,
    package: str | None,
    digest: str | None,
    reason: str,
    core_version: str,
    seen_slugs: set[str],
) -> LoadedPlugin:
    try:
        loaded = entry_point.load()
    except Exception as exc:
        raise PluginError(
            f"failed to import plugin {name}",
            detail=f"{type(exc).__name__}: {exc}",
        ) from exc

    manifest = manifest_from_object(loaded, entry_name=name)
    check_compatibility(manifest, core_version=core_version)
    module_class = _resolve_module_class(loaded, manifest)
    if module_class.requires_network and "network" not in manifest.permissions:
        raise PluginError(
            f"plugin {name} requires the 'network' permission",
            detail="declare it in the manifest permissions list",
        )
    problems = module_class.contract_errors()
    if problems:
        raise PluginError(
            f"plugin {name} violates the module contract",
            detail="; ".join(problems),
        )
    slug = module_class.slug
    if slug in seen_slugs:
        raise PluginError(f"duplicate module slug: {slug}")
    seen_slugs.add(slug)
    return LoadedPlugin(
        name=name,
        package=package,
        digest=digest,
        manifest=manifest,
        module_class=module_class,
        entry_point=str(getattr(entry_point, "value", "")),
        reason=reason,
    )


def load_plugins(
    config: PluginsConfig,
    *,
    allow: Sequence[str] = (),
    entry_points: Iterable[Any] | None = None,
    core_version: str = __version__,
    existing_slugs: Iterable[str] = (),
) -> PluginLoadResult:
    """Discover installed entry points and load only explicitly trusted plugins."""

    requested = tuple(
        dict.fromkeys(name.strip() for name in allow if isinstance(name, str) and name.strip())
    )
    if not config.enabled and not requested:
        return PluginLoadResult(enabled=False, requested=requested)

    config_entries = parse_allowlist(config.allowlist) if config.enabled else ()
    discovered = (
        discover_entry_points()
        if entry_points is None
        else tuple(sorted(entry_points, key=lambda entry: getattr(entry, "name", "")))
    )
    seen_slugs = set(existing_slugs)
    loaded: list[LoadedPlugin] = []
    refused: list[PluginRefusal] = []
    matched_requested: set[str] = set()

    for entry_point in discovered:
        entry_name = _entry_point_name(entry_point)
        if entry_name is None:
            refused.append(
                PluginRefusal(
                    name="<invalid-entry-point>",
                    package=None,
                    digest=None,
                    reason="entry point has no valid name",
                )
            )
            continue
        package = _package_name(entry_point)
        requested_here = any(
            _matches_name(candidate, entry_name, package) for candidate in requested
        )
        if requested_here:
            for candidate in requested:
                if _matches_name(candidate, entry_name, package):
                    matched_requested.add(normalize_plugin_name(candidate))

        digest: str | None = None
        digest_error: str | None = None
        distribution = _distribution_of(entry_point)
        if distribution is not None:
            try:
                digest = distribution_digest(distribution)
            except PluginError as exc:
                digest_error = str(exc)
        else:
            digest_error = "installed distribution metadata is unavailable"

        explicit_allowed = requested_here
        config_entry: AllowlistEntry | None = None
        if config.enabled:
            config_entry = next(
                (
                    entry
                    for entry in config_entries
                    if _matches_name(entry.name, entry_name, package)
                ),
                None,
            )

        trusted = False
        reason = ""
        if explicit_allowed:
            trusted = True
            reason = "allowed for this run by --allow-plugin"
        elif config_entry is not None:
            if digest is None:
                refused.append(
                    PluginRefusal(
                        name=entry_name,
                        package=package,
                        digest=digest,
                        reason=(
                            "cannot verify allowlisted digest: "
                            + (digest_error or "digest is unavailable")
                        ),
                        requested=requested_here,
                    )
                )
                continue
            if digest != config_entry.digest:
                refused.append(
                    PluginRefusal(
                        name=entry_name,
                        package=package,
                        digest=digest,
                        reason=(
                            f"digest mismatch for {package or entry_name}: "
                            f"allowlist expects {config_entry.digest}, installed is {digest}"
                        ),
                        requested=requested_here,
                    )
                )
                continue
            trusted = True
            reason = "allowed by plugins.allowlist digest"

        if not trusted:
            expected = (
                f"{package or entry_name}@sha256:{digest}"
                if digest is not None
                else f"{package or entry_name}@sha256:<digest>"
            )
            refused.append(
                PluginRefusal(
                    name=entry_name,
                    package=package,
                    digest=digest,
                    reason=(
                        "plugin is not trusted; add "
                        f"'{expected}' to plugins.allowlist or pass "
                        f"--allow-plugin {entry_name}"
                    ),
                    requested=requested_here,
                )
            )
            continue

        try:
            plugin = _load_trusted_entry_point(
                entry_point,
                name=entry_name,
                package=package,
                digest=digest,
                reason=reason,
                core_version=core_version,
                seen_slugs=seen_slugs,
            )
        except PluginError as exc:
            detail = f": {exc.detail}" if exc.detail else ""
            refused.append(
                PluginRefusal(
                    name=entry_name,
                    package=package,
                    digest=digest,
                    reason=f"{exc.message}{detail}",
                    requested=requested_here,
                )
            )
            continue
        loaded.append(plugin)
        _LOGGER.info(
            "plugin loaded",
            extra={
                "plugin": plugin.name,
                "package": plugin.package,
                "slug": plugin.module_class.slug,
                "digest": plugin.digest,
                "reason": plugin.reason,
            },
        )

    for candidate in requested:
        normalized = normalize_plugin_name(candidate)
        if normalized in matched_requested:
            continue
        refused.append(
            PluginRefusal(
                name=candidate,
                package=None,
                digest=None,
                reason=(
                    "plugin was not found among installed "
                    f"'{PLUGIN_ENTRY_POINT_GROUP}' entry points"
                ),
                requested=True,
            )
        )

    for refusal in refused:
        _LOGGER.warning(
            "plugin refused",
            extra={
                "plugin": refusal.name,
                "package": refusal.package,
                "digest": refusal.digest,
                "reason": refusal.reason,
                "requested": refusal.requested,
            },
        )
    return PluginLoadResult(
        enabled=True,
        loaded=tuple(loaded),
        refused=tuple(refused),
        requested=requested,
    )


__all__ = [
    "AllowlistEntry",
    "LoadedPlugin",
    "PluginLoadResult",
    "PluginRefusal",
    "discover_entry_points",
    "distribution_digest",
    "load_plugins",
    "normalize_plugin_name",
    "parse_allowlist",
]
