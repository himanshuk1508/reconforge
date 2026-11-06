"""Cooperative cancellation shared by the scheduler and modules."""

from __future__ import annotations

import asyncio

from reconforge.core.errors import ScanCancelled


class CancellationToken:
    """A sticky cancellation flag with a human-readable reason."""

    def __init__(self, reason: str = "cancelled by operator") -> None:
        self._event = asyncio.Event()
        self._reason = reason

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def cancel(self, reason: str | None = None) -> None:
        if not self._event.is_set():
            if reason:
                self._reason = reason
            self._event.set()

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise ScanCancelled(self._reason)

    async def wait(self) -> None:
        await self._event.wait()
        raise ScanCancelled(self._reason)
