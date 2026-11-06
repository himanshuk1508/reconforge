"""Standard module interface.

A module owns one reconnaissance technique. It declares its metadata and config
type, receives an ``ExecutionContext``, and returns a ``ModuleResult``. The engine
handles authorization, scheduling, persistence, and reporting.
"""

from __future__ import annotations

import dataclasses
import re
from abc import ABC, abstractmethod
from typing import ClassVar

from reconforge.core.context import ExecutionContext
from reconforge.models.enums import ModuleCategory
from reconforge.models.results import ModuleResult

_SLUG_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+$")


class BaseModule[ConfigT](ABC):
    """Base class for every built-in and third-party module."""

    name: ClassVar[str]
    slug: ClassVar[str]
    description: ClassVar[str]
    category: ClassVar[ModuleCategory]
    config_type: ClassVar[type[ConfigT]]

    requires_authorization: ClassVar[bool] = False
    requires_network: ClassVar[bool] = True
    dependencies: ClassVar[tuple[str, ...]] = ()
    critical: ClassVar[bool] = False

    @abstractmethod
    async def run(self, ctx: ExecutionContext, config: ConfigT) -> ModuleResult:
        """Perform the module's work and return the standardized envelope."""

    @classmethod
    def contract_errors(cls) -> tuple[str, ...]:
        """Return metadata problems that make the module unregistrable."""

        problems: list[str] = []
        for attribute in ("name", "slug", "description"):
            value = getattr(cls, attribute, None)
            if not isinstance(value, str) or not value.strip():
                problems.append(f"{cls.__name__}.{attribute} must be a non-empty string")

        slug = getattr(cls, "slug", None)
        if isinstance(slug, str) and slug and not _SLUG_RE.match(slug):
            problems.append(
                f"{cls.__name__}.slug must look like 'phase.technique' (lower-case, dots)"
            )

        if not isinstance(getattr(cls, "category", None), ModuleCategory):
            problems.append(f"{cls.__name__}.category must be a ModuleCategory")

        config_type = getattr(cls, "config_type", None)
        if not isinstance(config_type, type) or not dataclasses.is_dataclass(config_type):
            problems.append(f"{cls.__name__}.config_type must be a dataclass type")

        dependencies = getattr(cls, "dependencies", None)
        if not isinstance(dependencies, tuple) or not all(
            isinstance(dependency, str) for dependency in dependencies
        ):
            problems.append(f"{cls.__name__}.dependencies must be a tuple of strings")

        for flag in ("requires_authorization", "requires_network", "critical"):
            if not isinstance(getattr(cls, flag, None), bool):
                problems.append(f"{cls.__name__}.{flag} must be a boolean")

        return tuple(problems)
