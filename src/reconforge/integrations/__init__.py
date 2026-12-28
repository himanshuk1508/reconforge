"""Optional external-tool integration services.

The package exposes the shared bounded subprocess runner and the adapters for
the optional reconnaissance binaries. Importers should prefer the narrow
:mod:`reconforge.integrations.tools` or
:mod:`reconforge.integrations.adapters` modules when possible.
"""

from reconforge.integrations.adapters import (
    ADAPTERS,
    AdapterResult,
    ToolAdapter,
    default_tool_runner,
    get_adapter,
    tool_specs,
)
from reconforge.integrations.tools import (
    ParsedOutput,
    ToolAvailability,
    ToolAvailabilityStatus,
    ToolRunner,
    ToolRunResult,
    ToolSpec,
    clear_detection_cache,
    parse_jsonl,
    parse_version,
)

__all__ = [
    "ADAPTERS",
    "AdapterResult",
    "ParsedOutput",
    "ToolAdapter",
    "ToolAvailability",
    "ToolAvailabilityStatus",
    "ToolRunResult",
    "ToolRunner",
    "ToolSpec",
    "clear_detection_cache",
    "default_tool_runner",
    "get_adapter",
    "parse_jsonl",
    "parse_version",
    "tool_specs",
]
