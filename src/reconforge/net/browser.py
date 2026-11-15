"""Optional headless browser interface for screenshots.

Playwright is an optional extra. This module defines a small protocol so the
screenshot module can degrade cleanly when no browser is configured: the scan
context carries a `browser` field that is `None` when the extra is absent.
"""

from __future__ import annotations

from typing import Protocol


class Browser(Protocol):
    """Minimal headless browser contract used by the screenshot module."""

    async def screenshot(
        self,
        url: str,
        *,
        timeout_s: float,
        width: int,
        height: int,
        wait_for_load: bool,
    ) -> bytes | None:
        """Render ``url`` and return a PNG, or ``None`` on failure."""
        ...

    async def close(self) -> None:
        """Close browser resources."""
        ...


class NoBrowser:
    """Sentinel that makes the screenshot module skip without importing Playwright."""

    async def screenshot(
        self,
        url: str,
        *,
        timeout_s: float,
        width: int,
        height: int,
        wait_for_load: bool,
    ) -> bytes | None:  # pragma: no cover - never called
        return None

    async def close(self) -> None:
        return None


__all__ = ["Browser", "NoBrowser"]
