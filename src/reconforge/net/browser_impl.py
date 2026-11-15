"""Build a Playwright-backed browser for the scan context, or a no-op.

The module is imported lazily by the scan command so the optional extra never
blocks a scan that does not use screenshots.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from reconforge.net.browser import Browser, NoBrowser

_logger = logging.getLogger("reconforge.browser")


class PlaywrightBrowser:
    """Headless browser backed by Playwright, with hard timeouts.

    A single page is reused across captures and guarded by a lock: Playwright
    page operations are not safe to interleave from concurrent coroutines.
    """

    def __init__(self, *, timeout_s: float = 8.0, width: int = 1280, height: int = 720) -> None:
        self._timeout_s = timeout_s
        self._width = width
        self._height = height
        self._manager: Any = None
        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None
        self._lock = asyncio.Lock()

    async def _ensure(self) -> bool:
        if self._browser is not None:
            return True
        try:
            from playwright.async_api import async_playwright  # type: ignore[import-not-found]
        except ImportError:
            _logger.debug("playwright is not installed; screenshots are disabled")
            return False
        try:
            self._manager = async_playwright()
            self._playwright = await self._manager.start()
            self._browser = await self._playwright.chromium.launch(headless=True)
            self._context = await self._browser.new_context(
                viewport={"width": self._width, "height": self._height}
            )
            self._context.set_default_timeout(self._timeout_s * 1000)
            self._context.set_default_navigation_timeout(self._timeout_s * 1000)
            self._page = await self._context.new_page()
            return True
        except Exception as exc:  # pragma: no cover - environment dependent
            _logger.warning("could not start playwright: %s", exc)
            await self._close()
            return False

    async def screenshot(
        self,
        url: str,
        *,
        timeout_s: float,
        width: int,
        height: int,
        wait_for_load: bool,
    ) -> bytes | None:
        async with self._lock:
            if not await self._ensure():
                return None
            try:
                await self._page.set_viewport_size({"width": width, "height": height})
                wait_until = "load" if wait_for_load else "domcontentloaded"
                await asyncio.wait_for(
                    self._page.goto(url, wait_until=wait_until),
                    timeout=timeout_s,
                )
                data: bytes = await self._page.screenshot(type="png")
                return data
            except Exception as exc:  # pragma: no cover - environment dependent
                _logger.debug("screenshot failed for %s: %s", url, exc)
                return None

    async def close(self) -> None:
        await self._close()

    async def _close(self) -> None:
        with contextlib.suppress(Exception):
            if self._page is not None:
                await self._page.close()
        with contextlib.suppress(Exception):
            if self._context is not None:
                await self._context.close()
        with contextlib.suppress(Exception):
            if self._browser is not None:
                await self._browser.close()
        with contextlib.suppress(Exception):
            if self._playwright is not None:
                await self._playwright.stop()
        self._manager = None
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None


def build_browser(
    *,
    enabled: bool,
    timeout_s: float = 8.0,
    width: int = 1280,
    height: int = 720,
) -> Browser:
    """Return a Playwright-backed browser or a no-op sentinel.

    The browser is created lazily; a missing optional extra never raises here.
    """

    if not enabled:
        return NoBrowser()
    return PlaywrightBrowser(timeout_s=timeout_s, width=width, height=height)


__all__ = ["PlaywrightBrowser", "build_browser"]
