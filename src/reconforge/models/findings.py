"""Findings: observations about an asset, distinct from the asset itself."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from reconforge.models.enums import Confidence, Severity


@dataclass(frozen=True, slots=True)
class Finding:
    """A structured observation produced by a module.

    A finding describes *what it means*, not what exists. Exploitability is not
    implied by severity; evidence and confidence are required to interpret it.
    """

    module: str
    type: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    asset_key: str | None = None
    evidence: Mapping[str, object] = field(default_factory=dict)
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.module:
            raise ValueError("finding.module must not be empty")
        if not self.type:
            raise ValueError("finding.type must not be empty")
        if not self.title:
            raise ValueError("finding.title must not be empty")
        object.__setattr__(self, "evidence", MappingProxyType(dict(self.evidence)))

    @property
    def dedupe_key(self) -> str:
        canonical = json.dumps(
            {
                "module": self.module,
                "type": self.type,
                "asset": self.asset_key,
                "evidence": dict(self.evidence),
            },
            sort_keys=True,
            default=str,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode()).hexdigest()
