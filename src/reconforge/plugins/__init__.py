"""Trusted, opt-in plugin discovery for ReconForge modules."""

from reconforge.plugins.loader import (
    AllowlistEntry,
    LoadedPlugin,
    PluginLoadResult,
    PluginRefusal,
    discover_entry_points,
    distribution_digest,
    load_plugins,
    normalize_plugin_name,
    parse_allowlist,
)
from reconforge.plugins.manifest import (
    ALLOWED_PERMISSIONS,
    PLUGIN_API_VERSION,
    PLUGIN_ENTRY_POINT_GROUP,
    PluginManifest,
    check_compatibility,
    parse_manifest,
)

__all__ = [
    "ALLOWED_PERMISSIONS",
    "PLUGIN_API_VERSION",
    "PLUGIN_ENTRY_POINT_GROUP",
    "AllowlistEntry",
    "LoadedPlugin",
    "PluginLoadResult",
    "PluginManifest",
    "PluginRefusal",
    "check_compatibility",
    "discover_entry_points",
    "distribution_digest",
    "load_plugins",
    "normalize_plugin_name",
    "parse_allowlist",
    "parse_manifest",
]
