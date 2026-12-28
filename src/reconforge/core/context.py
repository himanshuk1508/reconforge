"""Per-run execution context handed to every module."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Protocol

from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.integrations.tools import ToolRunner
from reconforge.models.assets import Asset
from reconforge.models.findings import Finding
from reconforge.net.browser import Browser, NoBrowser
from reconforge.net.client import ScopedHttpClient
from reconforge.net.dns import DnsQuery
from reconforge.net.ports import TcpConnector
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.net.tls import TlsInspector
from reconforge.providers.runtime import ProviderRuntime
from reconforge.scope.guard import ScopeGuard
from reconforge.scope.resolver import AddressResolver


class ResultSink(Protocol):
    """Streaming persistence interface for long-running modules."""

    def emit_asset(self, asset: Asset) -> None: ...

    def emit_finding(self, finding: Finding) -> None: ...


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    """Immutable bundle of services available during one scan."""

    config: AppConfig
    scope: ScopeGuard
    http: ScopedHttpClient
    resolver: AddressResolver
    cancel: CancellationToken
    logger: logging.Logger
    target: str | None = None
    dns: DnsQuery | None = None
    providers: ProviderRuntime | None = None
    limiter: HostRateLimiter | None = None
    sink: ResultSink | None = None
    tcp: TcpConnector = field(default_factory=TcpConnector)
    tls: TlsInspector = field(default_factory=TlsInspector)
    browser: Browser = field(default_factory=NoBrowser)
    tools: ToolRunner = field(default_factory=ToolRunner)
    known_assets: tuple[Asset, ...] = ()
    workspace: str | None = None
    scan_id: str | None = None

    @property
    def offline(self) -> bool:
        return self.config.offline

    def check_cancelled(self) -> None:
        self.cancel.raise_if_cancelled()
