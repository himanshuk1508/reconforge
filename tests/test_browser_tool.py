"""Optional Playwright adapter checks.

These tests are marked ``external_tool`` and skip unless the optional browser
extra and a Chromium binary are installed. The default suite never launches a
browser.
"""

from __future__ import annotations

import pytest

from reconforge.net.browser_impl import PlaywrightBrowser

pytestmark = pytest.mark.external_tool


async def test_playwright_browser_captures_png() -> None:
    pytest.importorskip("playwright.async_api")
    browser = PlaywrightBrowser(timeout_s=10.0)
    try:
        data = await browser.screenshot(
            "data:text/html,<h1>ReconForge</h1>",
            timeout_s=10.0,
            width=320,
            height=240,
            wait_for_load=True,
        )
    finally:
        await browser.close()

    if data is None:
        pytest.skip("Playwright browser binaries are not installed")

    assert data.startswith(b"\x89PNG\r\n\x1a\n")
