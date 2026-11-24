"""Shared services handed to provider adapters."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from reconforge.config.schema import ProviderConfig
from reconforge.config.secrets import Secret, SecretStore
from reconforge.providers.cache import ProviderCache
from reconforge.providers.http import ProviderHttpClient


@dataclass(frozen=True, slots=True)
class ProviderRuntime:
    """Transport, cache, credentials, and configuration shared by adapters.

    ``secrets`` is optional so read-only workflows and unit tests can construct a
    runtime without touching the environment. Adapters must treat a missing
    secret as "use the anonymous tier", never as an error.
    """

    http: ProviderHttpClient
    cache: ProviderCache
    settings: Mapping[str, ProviderConfig] = field(default_factory=dict)
    secrets: SecretStore | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "settings", MappingProxyType(dict(self.settings)))

    def setting(self, name: str) -> ProviderConfig:
        return self.settings.get(name, ProviderConfig())

    def enabled(self, name: str) -> bool:
        return self.setting(name).enabled

    def secret(self, name: str) -> Secret | None:
        """Return the optional credential for ``name`` without logging it."""

        if self.secrets is None:
            return None
        return self.secrets.get(name)


__all__ = ["ProviderRuntime"]
