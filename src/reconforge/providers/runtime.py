"""Shared services handed to provider adapters."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from reconforge.config.schema import ProviderConfig
from reconforge.providers.cache import ProviderCache
from reconforge.providers.http import ProviderHttpClient


@dataclass(frozen=True, slots=True)
class ProviderRuntime:
    """Transport, cache, and configuration available to every adapter."""

    http: ProviderHttpClient
    cache: ProviderCache
    settings: Mapping[str, ProviderConfig] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "settings", MappingProxyType(dict(self.settings)))

    def setting(self, name: str) -> ProviderConfig:
        return self.settings.get(name, ProviderConfig())

    def enabled(self, name: str) -> bool:
        return self.setting(name).enabled


__all__ = ["ProviderRuntime"]
