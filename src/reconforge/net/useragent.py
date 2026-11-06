"""User-Agent construction."""

from __future__ import annotations

from reconforge import __version__


def build_user_agent(override: str | None = None) -> str:
    if override:
        return override
    return f"ReconForge/{__version__} (authorized reconnaissance)"
