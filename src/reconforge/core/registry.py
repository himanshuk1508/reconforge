"""Module registry with contract validation and duplicate protection."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from reconforge.core.errors import PluginError, ValidationError
from reconforge.models.enums import ModuleCategory
from reconforge.modules.base import BaseModule

ModuleClass = type[BaseModule[Any]]


class ModuleRegistry:
    """In-memory registry of validated module classes."""

    def __init__(self, modules: Iterable[ModuleClass] = ()) -> None:
        self._modules: dict[str, ModuleClass] = {}
        for module in modules:
            self.register(module)

    def register(self, module: ModuleClass) -> None:
        problems = module.contract_errors()
        if problems:
            raise ValidationError(
                f"invalid module {module.__name__}",
                detail="; ".join(problems),
            )
        if module.slug in self._modules:
            raise PluginError(f"duplicate module slug: {module.slug}")
        self._modules[module.slug] = module

    def get(self, slug: str) -> ModuleClass:
        try:
            return self._modules[slug]
        except KeyError as exc:
            raise ValidationError(f"unknown module: {slug}") from exc

    def all(self) -> tuple[ModuleClass, ...]:
        return tuple(self._modules[slug] for slug in sorted(self._modules))

    def by_category(self, category: ModuleCategory) -> tuple[ModuleClass, ...]:
        return tuple(module for module in self.all() if module.category is category)

    def __len__(self) -> int:
        return len(self._modules)

    def __contains__(self, slug: object) -> bool:
        return isinstance(slug, str) and slug in self._modules


def default_registry(extra_modules: Iterable[ModuleClass] = ()) -> ModuleRegistry:
    """Return a registry populated with built-ins plus trusted plugin modules.

    The import lives inside the function so importing ``core.registry`` never
    pulls in the module implementations, which keeps the dependency direction
    ``core -> modules`` one-way at import time. Plugin loading and trust checks
    happen before modules reach this function.
    """

    from reconforge.modules.builtins import BUILTIN_MODULES

    return ModuleRegistry((*BUILTIN_MODULES, *extra_modules))
