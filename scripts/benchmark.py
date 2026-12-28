#!/usr/bin/env python3
"""Reproducible performance benchmarks for ReconForge workspaces.

Builds a temporary SQLite workspace filled with synthetic assets and findings at
the requested scale, then measures:

* bulk persistence of two scans;
* report building (read, redaction, assembly) and JSON/Markdown/HTML/CSV render;
* scan comparison building and JSON/Markdown render;
* in-memory scope matching throughput.

The benchmark performs no network I/O and sends no requests to any target. Run
it from a development install (``pip install -e ".[dev]"``) so the ``reconforge``
package is importable:

    python scripts/benchmark.py
    python scripts/benchmark.py --assets 1000 --findings 500 --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import sqlite3
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from reconforge import __version__
from reconforge.core.time import to_iso, utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import (
    AssetKind,
    Confidence,
    ModuleCategory,
    ScanStatus,
    Severity,
)
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.reporting import (
    COMPARISON_FORMATS,
    REPORT_FORMATS,
    ReportBuilder,
    ScanComparator,
    render_comparison,
    render_report,
)
from reconforge.scope.matcher import ScopeMatcher
from reconforge.scope.models import ScopeSpec
from reconforge.storage import AuditLog, ScanRecord, Storage, WorkspaceRecord

BENCHMARK_KIND = "reconforge.benchmark"
BENCHMARK_SCHEMA_VERSION = 1

_BASELINE_START = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
_BASELINE_FINISH = _BASELINE_START + timedelta(seconds=5)
_CURRENT_START = _BASELINE_FINISH + timedelta(hours=1)
_CURRENT_FINISH = _CURRENT_START + timedelta(seconds=5)
_REPORT_GENERATED = _CURRENT_FINISH + timedelta(minutes=5)

_SEVERITIES = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)
_CONFIDENCES = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)
_FINDING_TEMPLATES = (
    (
        "active.headers",
        "headers.missing",
        "Missing security header",
        "The HTTP response omits a baseline security header.",
    ),
    (
        "active.tls",
        "tls.weak_protocol",
        "Weak TLS protocol",
        "The TLS endpoint negotiated a deprecated protocol version.",
    ),
    (
        "fuzz.discovery",
        "discovery.path",
        "Discovered path",
        "A content discovery probe returned a distinct response.",
    ),
    (
        "active.tech",
        "tech.detected",
        "Detected technology",
        "Response fingerprints matched a known web technology.",
    ),
    (
        "vuln.cve",
        "cve.match",
        "Version matched CVE",
        "A versioned technology asset matched a published CVE record.",
    ),
)


def _scope_spec() -> ScopeSpec:
    return ScopeSpec.from_mapping(
        {
            "version": 1,
            "authorization": {"reference": "BENCHMARK-LOCAL", "confirmed": True},
            "allow": {
                "domains": ["example.com"],
                "ips": ["93.184.216.0/24"],
                "ports": [80, 443],
                "schemes": ["http", "https"],
                "methods": ["GET", "HEAD"],
            },
            "deny": {"domains": ["deny.example.com"]},
        }
    )


def _build_assets(count: int) -> tuple[Asset, ...]:
    """Create a deterministic mix of asset kinds with unique normalized values."""

    assets: list[Asset] = []
    for index in range(count):
        bucket = index % 10
        if index == 0:
            asset = Asset.create(
                AssetKind.DOMAIN,
                "example.com",
                attributes={"source": "benchmark"},
            )
        elif bucket < 4:
            asset = Asset.create(
                AssetKind.SUBDOMAIN,
                f"host-{index:05d}.example.com",
                attributes={"source": "benchmark"},
            )
        elif bucket < 7:
            asset = Asset.create(
                AssetKind.URL,
                f"https://web-{index:05d}.example.com/path/{index}",
                attributes={"source": "benchmark", "status": 200},
            )
        elif bucket == 7:
            asset = Asset.create(
                AssetKind.HOST,
                f"edge-{index:05d}.example.com",
                attributes={"source": "benchmark"},
            )
        elif bucket == 8:
            asset = Asset.create(
                AssetKind.ENDPOINT,
                f"GET https://api-{index:05d}.example.com/v1/items/{index}",
                attributes={"source": "benchmark", "method": "GET"},
            )
        else:
            asset = Asset.create(
                AssetKind.SERVICE,
                f"svc-{index:05d}.example.com:443/tcp",
                attributes={"source": "benchmark", "port": 443},
            )
        assets.append(asset)
    return tuple(assets)


def _build_findings(count: int, assets: tuple[Asset, ...]) -> tuple[Finding, ...]:
    """Create unique findings anchored to assets in the same synthetic inventory."""

    findings: list[Finding] = []
    for index in range(count):
        module, finding_type, title, description = _FINDING_TEMPLATES[
            index % len(_FINDING_TEMPLATES)
        ]
        asset = assets[index % len(assets)]
        findings.append(
            Finding(
                module=module,
                type=finding_type,
                title=f"{title} #{index:05d}",
                description=f"{description} Observed on {asset.normalized}.",
                severity=_SEVERITIES[index % len(_SEVERITIES)],
                confidence=_CONFIDENCES[index % len(_CONFIDENCES)],
                asset_key=asset.normalized,
                evidence={"index": index, "kind": asset.kind.value},
                references=("https://example.com/advisory",),
                tags=("benchmark",),
            )
        )
    return tuple(findings)


def _baseline_count(total: int) -> int:
    """Return a baseline size roughly 5% smaller than the workspace inventory."""

    if total <= 1:
        return total
    return max(1, total - max(1, total // 20))


def _scope_targets(count: int) -> list[tuple[str, str]]:
    targets: list[tuple[str, str]] = []
    for index in range(count):
        slot = index % 10
        if slot < 6:
            targets.append(("url", f"https://web-{index:06d}.example.com/path/{index}"))
        elif slot < 8:
            targets.append(("ip", f"93.184.216.{index % 254 + 1}"))
        elif slot == 8:
            targets.append(("url", f"https://deny-{index:06d}.deny.example.com/"))
        else:
            targets.append(("ip", f"203.0.113.{index % 254 + 1}"))
    return targets


def _benchmark_scope_matching(count: int) -> dict[str, Any]:
    matcher = ScopeMatcher(_scope_spec())
    targets = _scope_targets(count)
    allowed = 0
    denied = 0
    started = time.perf_counter()
    for kind, value in targets:
        decision = matcher.check_url(value) if kind == "url" else matcher.check_ip(value)
        if decision.allowed:
            allowed += 1
        else:
            denied += 1
    seconds = time.perf_counter() - started
    return {
        "checks": len(targets),
        "seconds": seconds,
        "checks_per_second": len(targets) / seconds if seconds > 0 else 0.0,
        "allowed": allowed,
        "denied": denied,
    }


def _render_report_formats(document: Any) -> dict[str, dict[str, float | int]]:
    results: dict[str, dict[str, float | int]] = {}
    for output_format in REPORT_FORMATS:
        started = time.perf_counter()
        rendered = render_report(document, output_format)
        seconds = time.perf_counter() - started
        results[output_format] = {
            "seconds": seconds,
            "bytes": len(rendered.encode("utf-8")),
        }
    return results


def _render_comparison_formats(document: Any) -> dict[str, dict[str, float | int]]:
    results: dict[str, dict[str, float | int]] = {}
    for output_format in COMPARISON_FORMATS:
        started = time.perf_counter()
        rendered = render_comparison(document, output_format)
        seconds = time.perf_counter() - started
        results[output_format] = {
            "seconds": seconds,
            "bytes": len(rendered.encode("utf-8")),
        }
    return results


async def _run_benchmark(
    *,
    assets_count: int,
    findings_count: int,
    scope_checks: int,
    page_size: int,
) -> dict[str, Any]:
    scope = _scope_spec()
    assets = _build_assets(assets_count)
    findings = _build_findings(findings_count, assets)
    baseline_assets = assets[: _baseline_count(assets_count)]
    baseline_findings = findings[: _baseline_count(findings_count)]

    with tempfile.TemporaryDirectory(prefix="reconforge-benchmark-") as tmp:
        state = Path(tmp) / "state"
        db_path = state / "reconforge.db"
        storage = Storage.open(db_path, audit_log=AuditLog(state / "audit.jsonl"))
        try:
            workspace = WorkspaceRecord(
                id="ws_benchmark",
                name="Benchmark Workspace",
                slug="benchmark-workspace",
                created_at=_BASELINE_START,
                updated_at=_CURRENT_FINISH,
                scope_json=scope.to_dict(),
                scope_digest=scope.digest,
                authorization_ref="BENCHMARK-LOCAL",
            )
            await storage.create_workspace(workspace)

            baseline_scan = ScanRecord(
                id="scan-baseline",
                workspace_id=workspace.id,
                command="scan",
                profile="benchmark",
                target="example.com",
                status=ScanStatus.RUNNING,
                started_at=_BASELINE_START,
                profile_json={"name": "benchmark"},
                scope_json=scope.to_dict(),
                scope_digest=scope.digest,
                authorization_ref=workspace.authorization_ref,
                tool_version=__version__,
            )
            await storage.create_scan(baseline_scan)
            baseline_result = ModuleResult.ok(
                module="benchmark.synthetic",
                category=ModuleCategory.PASSIVE,
                target="example.com",
                started_at=_BASELINE_START,
                finished_at=_BASELINE_FINISH,
                assets=baseline_assets,
                findings=baseline_findings,
                metrics={"assets": len(baseline_assets), "findings": len(baseline_findings)},
            )
            started = time.perf_counter()
            await storage.persist_module_result(
                workspace_id=workspace.id,
                scan_id=baseline_scan.id,
                result=baseline_result,
            )
            baseline_persist_seconds = time.perf_counter() - started
            await storage.finish_scan(
                baseline_scan.id, ScanStatus.COMPLETED, finished_at=_BASELINE_FINISH
            )

            current_scan = ScanRecord(
                id="scan-current",
                workspace_id=workspace.id,
                command="scan",
                profile="benchmark",
                target="example.com",
                status=ScanStatus.RUNNING,
                started_at=_CURRENT_START,
                profile_json={"name": "benchmark"},
                scope_json=scope.to_dict(),
                scope_digest=scope.digest,
                authorization_ref=workspace.authorization_ref,
                tool_version=__version__,
            )
            await storage.create_scan(current_scan)
            current_result = ModuleResult.ok(
                module="benchmark.synthetic",
                category=ModuleCategory.PASSIVE,
                target="example.com",
                started_at=_CURRENT_START,
                finished_at=_CURRENT_FINISH,
                assets=assets,
                findings=findings,
                metrics={"assets": len(assets), "findings": len(findings)},
            )
            started = time.perf_counter()
            await storage.persist_module_result(
                workspace_id=workspace.id,
                scan_id=current_scan.id,
                result=current_result,
            )
            current_persist_seconds = time.perf_counter() - started
            await storage.finish_scan(
                current_scan.id, ScanStatus.COMPLETED, finished_at=_CURRENT_FINISH
            )

            builder = ReportBuilder(storage, page_size=page_size)
            started = time.perf_counter()
            report = await builder.build(
                workspace,
                scope,
                scan_id=current_scan.id,
                generated_at=_REPORT_GENERATED,
            )
            report_build_seconds = time.perf_counter() - started
            report_render = _render_report_formats(report)

            comparator = ScanComparator(storage, page_size=page_size)
            started = time.perf_counter()
            comparison = await comparator.compare(
                workspace,
                baseline_id=baseline_scan.id,
                current_id=current_scan.id,
            )
            comparison_seconds = time.perf_counter() - started
            comparison_render = _render_comparison_formats(comparison)
        finally:
            storage.close()

        db_bytes = sum(path.stat().st_size for path in state.glob("reconforge.db*"))

    scope_results = _benchmark_scope_matching(scope_checks)
    persist_total = baseline_persist_seconds + current_persist_seconds
    persisted_assets = len(baseline_assets) + len(assets)
    persisted_findings = len(baseline_findings) + len(findings)

    return {
        "kind": BENCHMARK_KIND,
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "generated_at": to_iso(utc_now()),
        "environment": {
            "reconforge": __version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "sqlite": sqlite3.sqlite_version,
            "cpu_count": os.cpu_count(),
        },
        "parameters": {
            "assets": assets_count,
            "findings": findings_count,
            "scope_checks": scope_checks,
            "page_size": page_size,
            "baseline_assets": len(baseline_assets),
            "baseline_findings": len(baseline_findings),
        },
        "results": {
            "database": {"bytes": db_bytes},
            "storage_persist": {
                "baseline_seconds": baseline_persist_seconds,
                "current_seconds": current_persist_seconds,
                "total_seconds": persist_total,
                "assets_per_second": persisted_assets / persist_total if persist_total > 0 else 0.0,
                "findings_per_second": (
                    persisted_findings / persist_total if persist_total > 0 else 0.0
                ),
            },
            "report": {
                "build_seconds": report_build_seconds,
                "assets": report.summary.assets,
                "findings": report.summary.findings,
                "truncated_assets": report.assets.truncated,
                "truncated_findings": report.findings.truncated,
                "render": report_render,
            },
            "comparison": {
                "compare_seconds": comparison_seconds,
                "summary": comparison.summary.to_dict(),
                "render": comparison_render,
            },
            "scope_matching": scope_results,
        },
    }


def _format_text(result: dict[str, Any]) -> str:
    environment = result["environment"]
    parameters = result["parameters"]
    results = result["results"]
    persist = results["storage_persist"]
    report = results["report"]
    comparison = results["comparison"]
    scope = results["scope_matching"]
    summary = comparison["summary"]
    lines = [
        f"ReconForge benchmark ({environment['reconforge']}, "
        f"Python {environment['python']}, {environment['platform']})",
        f"Shape: {parameters['assets']} assets, {parameters['findings']} findings, "
        f"2 scans, page_size={parameters['page_size']}",
        f"Storage persist: baseline {persist['baseline_seconds']:.4f}s, "
        f"current {persist['current_seconds']:.4f}s, total {persist['total_seconds']:.4f}s "
        f"({persist['assets_per_second']:.0f} assets/s, "
        f"{persist['findings_per_second']:.0f} findings/s)",
        f"Report build: {report['build_seconds']:.4f}s "
        f"({report['assets']} assets, {report['findings']} findings, "
        f"truncated assets={report['truncated_assets']}, "
        f"findings={report['truncated_findings']})",
    ]
    for output_format, metrics in report["render"].items():
        lines.append(
            f"  report {output_format}: {metrics['seconds']:.4f}s, "
            f"{metrics['bytes'] / 1024:.1f} KiB"
        )
    lines.extend(
        [
            f"Comparison build: {comparison['compare_seconds']:.4f}s "
            f"(assets new={summary['assets']['new']}, "
            f"resolved={summary['assets']['resolved']}, "
            f"persistent={summary['assets']['persistent']}; "
            f"findings new={summary['findings']['new']}, "
            f"resolved={summary['findings']['resolved']}, "
            f"persistent={summary['findings']['persistent']})",
        ]
    )
    for output_format, metrics in comparison["render"].items():
        lines.append(
            f"  comparison {output_format}: {metrics['seconds']:.4f}s, "
            f"{metrics['bytes'] / 1024:.1f} KiB"
        )
    lines.extend(
        [
            f"Scope matching: {scope['checks']} checks in {scope['seconds']:.4f}s "
            f"({scope['checks_per_second']:.0f} checks/s, "
            f"allowed={scope['allowed']}, denied={scope['denied']})",
            f"Database: {results['database']['bytes'] / (1024 * 1024):.2f} MiB",
        ]
    )
    return "\n".join(lines)


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def _non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be at least 0")
    return parsed


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--assets",
        type=_positive_int,
        default=10_000,
        help="number of synthetic workspace assets (default: 10000)",
    )
    parser.add_argument(
        "--findings",
        type=_non_negative_int,
        default=5_000,
        help="number of synthetic workspace findings (default: 5000)",
    )
    parser.add_argument(
        "--scope-checks",
        type=_non_negative_int,
        default=20_000,
        help="number of in-memory scope matcher checks (default: 20000)",
    )
    parser.add_argument(
        "--page-size",
        type=_positive_int,
        default=500,
        help="storage pagination size for report and comparison reads (default: 500)",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    result = asyncio.run(
        _run_benchmark(
            assets_count=args.assets,
            findings_count=args.findings,
            scope_checks=args.scope_checks,
            page_size=args.page_size,
        )
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(_format_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
