"""Smoke tests for the reproducible benchmark script."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "benchmark.py"


def _run_benchmark(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{ROOT / 'src'}{os.pathsep}{existing}" if existing else str(ROOT / "src")
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        cwd=ROOT,
        env=env,
    )


def test_benchmark_json_smoke() -> None:
    completed = _run_benchmark(
        "--assets",
        "60",
        "--findings",
        "30",
        "--scope-checks",
        "200",
        "--json",
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["kind"] == "reconforge.benchmark"
    assert result["schema_version"] == 1
    assert result["parameters"]["assets"] == 60
    assert result["parameters"]["findings"] == 30
    assert result["parameters"]["scope_checks"] == 200

    results = result["results"]
    assert results["database"]["bytes"] > 0
    persist = results["storage_persist"]
    assert persist["total_seconds"] > 0
    assert persist["baseline_seconds"] > 0
    assert persist["current_seconds"] > 0
    assert persist["assets_per_second"] > 0
    assert persist["findings_per_second"] > 0

    report = results["report"]
    assert report["build_seconds"] > 0
    assert report["assets"] == 60
    assert report["findings"] == 30
    assert report["truncated_assets"] is False
    assert report["truncated_findings"] is False
    assert set(report["render"]) == {"json", "markdown", "html", "csv"}
    for metrics in report["render"].values():
        assert metrics["seconds"] > 0
        assert metrics["bytes"] > 0

    comparison = results["comparison"]
    assert comparison["compare_seconds"] > 0
    summary = comparison["summary"]
    baseline_assets = result["parameters"]["baseline_assets"]
    baseline_findings = result["parameters"]["baseline_findings"]
    assert summary["assets"]["new"] == 60 - baseline_assets
    assert summary["assets"]["resolved"] == 0
    assert summary["assets"]["persistent"] == baseline_assets
    assert summary["findings"]["new"] == 30 - baseline_findings
    assert summary["findings"]["persistent"] == baseline_findings
    assert set(comparison["render"]) == {"json", "markdown"}
    for metrics in comparison["render"].values():
        assert metrics["seconds"] > 0
        assert metrics["bytes"] > 0

    scope = results["scope_matching"]
    assert scope["checks"] == 200
    assert scope["allowed"] == 160
    assert scope["denied"] == 40
    assert scope["seconds"] > 0
    assert scope["checks_per_second"] > 0


def test_benchmark_text_output() -> None:
    completed = _run_benchmark("--assets", "12", "--findings", "6", "--scope-checks", "20")
    assert completed.returncode == 0, completed.stderr
    output = completed.stdout
    assert "ReconForge benchmark" in output
    assert "Storage persist:" in output
    assert "Report build:" in output
    assert "Comparison build:" in output
    assert "Scope matching: 20 checks" in output
