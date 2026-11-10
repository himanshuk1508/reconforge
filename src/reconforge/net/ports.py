"""Bounded TCP connect probing for active reconnaissance.

The connector owns the only socket operation used by active modules. It accepts
already validated address literals, never resolves names itself, and classifies
connection failures as ordinary probe outcomes instead of module failures.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from dataclasses import dataclass
from enum import StrEnum


class TcpState(StrEnum):
    """Outcome of one TCP connect attempt."""

    OPEN = "open"
    CLOSED = "closed"
    TIMEOUT = "timeout"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class TcpProbe:
    """Result of connecting to one address and port."""

    address: str
    port: int
    state: TcpState
    elapsed_ms: float = 0.0
    error: str | None = None


class TcpConnector:
    """Open and immediately close a TCP connection to an address literal."""

    async def connect(self, address: str, port: int, *, timeout_s: float) -> TcpProbe:
        """Probe one address/port pair without sending application data."""

        try:
            normalized = str(ipaddress.ip_address(address.strip().strip("[]")))
        except ValueError as exc:
            raise ValueError(f"TCP probes require an IP literal: {address!r}") from exc
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("TCP probe port must be between 1 and 65535")
        if timeout_s <= 0:
            raise ValueError("TCP probe timeout must be positive")

        started = time.monotonic()
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(normalized, port),
                timeout=timeout_s,
            )
        except TimeoutError:
            return TcpProbe(normalized, port, TcpState.TIMEOUT, _elapsed_ms(started))
        except ConnectionRefusedError:
            return TcpProbe(normalized, port, TcpState.CLOSED, _elapsed_ms(started))
        except OSError as exc:
            return TcpProbe(
                normalized,
                port,
                TcpState.ERROR,
                _elapsed_ms(started),
                error=type(exc).__name__,
            )

        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass
        return TcpProbe(normalized, port, TcpState.OPEN, _elapsed_ms(started))


def _elapsed_ms(started: float) -> float:
    return round((time.monotonic() - started) * 1000.0, 3)


__all__ = ["TcpConnector", "TcpProbe", "TcpState"]
