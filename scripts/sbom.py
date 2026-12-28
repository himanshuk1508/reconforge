#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 JSON SBOM for an installed package.

The SBOM describes the target distribution and its installed runtime
dependency closure using ``importlib.metadata``. Optional extra requirements
(markers containing ``extra``) are excluded, and conditional requirements are
listed only when the matching distribution is installed in this environment.
Generate release SBOMs from a clean environment that contains only the built
package and its runtime dependencies:

    python scripts/sbom.py --output dist/reconforge-1.0.0.cdx.json

The script needs only the Python standard library and reads installed
distribution metadata; it performs no network access.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib.metadata import Distribution, distributions
from pathlib import Path
from typing import Any
from urllib.parse import quote

CYCLONEDX_SPEC_VERSION = "1.5"
SBOM_TOOL_NAME = "reconforge-sbom"

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")
_EXTRA_MARKER_RE = re.compile(r"\bextra\b")


@dataclass(frozen=True, slots=True)
class ComponentSpec:
    """Installed distribution metadata needed for an SBOM component."""

    name: str
    version: str
    licenses: tuple[tuple[str, str], ...] = ()
    requires: tuple[str, ...] = ()


def normalize_name(name: str) -> str:
    """Return the PEP 503 normalized project name used for lookups."""

    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def parse_requirement_name(requirement: str) -> tuple[str, bool, bool] | None:
    """Extract ``(normalized_name, has_extra_marker, has_marker)`` from a requirement."""

    head, separator, marker = requirement.partition(";")
    match = _NAME_RE.match(head.strip())
    if match is None:
        return None
    has_marker = bool(separator and marker.strip())
    return normalize_name(match.group(0)), bool(_EXTRA_MARKER_RE.search(marker)), has_marker


def _license_entry(metadata: Any) -> tuple[tuple[str, str], ...]:
    expression = metadata.get("License-Expression")
    if isinstance(expression, str) and expression.strip():
        return (("expression", expression.strip()),)
    classifiers = metadata.get_all("Classifier") or []
    for classifier in classifiers:
        if isinstance(classifier, str) and classifier.startswith("License :: OSI Approved ::"):
            name = classifier.rsplit("::", 1)[-1].strip()
            if name:
                return (("name", name),)
    raw = metadata.get("License")
    if isinstance(raw, str):
        first_line = raw.strip().splitlines()[0].strip() if raw.strip() else ""
        if first_line and len(first_line) <= 120:
            return (("name", first_line),)
    return ()


def _component_from_distribution(dist: Distribution) -> ComponentSpec:
    name = dist.metadata.get("Name") or dist.name
    return ComponentSpec(
        name=str(name),
        version=str(dist.version),
        licenses=_license_entry(dist.metadata),
        requires=tuple(dist.requires or ()),
    )


def collect_installed() -> dict[str, ComponentSpec]:
    """Index every installed distribution by normalized project name."""

    installed: dict[str, ComponentSpec] = {}
    for dist in distributions():
        try:
            spec = _component_from_distribution(dist)
        except (KeyError, ValueError):
            continue
        installed.setdefault(normalize_name(spec.name), spec)
    return installed


def _purl(spec: ComponentSpec) -> str:
    return f"pkg:pypi/{normalize_name(spec.name)}@{quote(spec.version, safe='')}"


def _license_json(licenses: Sequence[tuple[str, str]]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for kind, value in licenses:
        if kind == "expression":
            entries.append({"expression": value})
        elif kind == "name":
            entries.append({"license": {"name": value}})
    return entries


def _component_json(spec: ComponentSpec, *, component_type: str) -> dict[str, Any]:
    ref = _purl(spec)
    payload: dict[str, Any] = {
        "type": component_type,
        "bom-ref": ref,
        "name": spec.name,
        "version": spec.version,
        "purl": ref,
    }
    licenses = _license_json(spec.licenses)
    if licenses:
        payload["licenses"] = licenses
    return payload


def _resolved_requirements(
    spec: ComponentSpec,
    installed: Mapping[str, ComponentSpec],
    warnings: list[str],
) -> list[tuple[str, ComponentSpec]]:
    resolved: dict[str, ComponentSpec] = {}
    for requirement in spec.requires:
        parsed = parse_requirement_name(requirement)
        if parsed is None:
            continue
        name, has_extra, has_marker = parsed
        if has_extra or name == normalize_name(spec.name):
            continue
        dependency = installed.get(name)
        if dependency is None:
            if not has_marker:
                warnings.append(f"{spec.name} requires {name}, which is not installed")
            continue
        resolved[name] = dependency
    return sorted(resolved.items())


def build_sbom(
    target: ComponentSpec,
    installed: Mapping[str, ComponentSpec],
    *,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """Build a deterministic CycloneDX 1.5 SBOM for ``target``'s runtime closure."""

    collected_warnings = warnings if warnings is not None else []
    target_ref = _purl(target)
    components: dict[str, ComponentSpec] = {}
    dependencies: dict[str, list[str]] = {}
    queue: deque[ComponentSpec] = deque([target])
    visited: set[str] = {normalize_name(target.name)}

    while queue:
        current = queue.popleft()
        current_ref = _purl(current)
        resolved = _resolved_requirements(current, installed, collected_warnings)
        dependency_refs: list[str] = []
        for name, dependency in resolved:
            dependency_ref = _purl(dependency)
            dependency_refs.append(dependency_ref)
            if name not in visited:
                visited.add(name)
                components[name] = dependency
                queue.append(dependency)
        dependencies[current_ref] = sorted(dependency_refs)

    ordered_components = [components[name] for name in sorted(components)]
    ordered_refs = [target_ref, *(_purl(spec) for spec in ordered_components)]
    seed = "|".join(
        [target_ref, *(f"{ref}:{','.join(dependencies.get(ref, []))}" for ref in ordered_refs)]
    )
    serial = uuid.uuid5(uuid.NAMESPACE_URL, seed)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": SBOM_TOOL_NAME,
                        "version": target.version,
                    }
                ]
            },
            "component": _component_json(target, component_type="application"),
        },
        "components": [
            _component_json(spec, component_type="library") for spec in ordered_components
        ],
        "dependencies": [
            {"ref": ref, "dependsOn": dependencies.get(ref, [])} for ref in ordered_refs
        ],
    }


def _write_output(payload: str, output: Path | None) -> None:
    if output is None:
        sys.stdout.write(payload)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload, encoding="utf-8")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--package",
        default="reconforge",
        help="installed distribution name to describe (default: reconforge)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="write the SBOM JSON to this path instead of stdout",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    installed = collect_installed()
    key = normalize_name(args.package)
    target = installed.get(key)
    if target is None:
        print(
            f"error: installed distribution not found: {args.package!r}; "
            "install the built wheel or package first",
            file=sys.stderr,
        )
        return 2
    warnings: list[str] = []
    sbom = build_sbom(target, installed, warnings=warnings)
    for message in warnings:
        print(f"warning: {message}", file=sys.stderr)
    payload = json.dumps(sbom, indent=2, sort_keys=True) + "\n"
    _write_output(payload, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
