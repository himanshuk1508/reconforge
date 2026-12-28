"""Tests for release SBOM/checksum tooling and contributor/release metadata."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"


def _load_script_module(name: str) -> ModuleType:
    path = SCRIPTS / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"rf_script_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _run_script(*args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{ROOT / 'src'}{os.pathsep}{existing}" if existing else str(ROOT / "src")
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        [sys.executable, str(SCRIPTS / args[0]), *args[1:]],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        cwd=ROOT,
        env=env,
    )


def test_sbom_builds_deterministic_runtime_closure() -> None:
    sbom_module = _load_script_module("sbom")
    component_spec = sbom_module.ComponentSpec
    root = component_spec(
        name="Demo",
        version="2.0.0",
        licenses=(("expression", "Apache-2.0"),),
        requires=(
            "alpha-pkg>=1",
            'beta[x]>=1; extra == "dev"',
            'gamma>=1; python_version < "3.11"',
            "missing-dep>=1",
        ),
    )
    alpha = component_spec(
        name="Alpha_Pkg",
        version="1.2.3",
        licenses=(("name", "MIT License"),),
        requires=("core-dep>=2",),
    )
    core = component_spec(name="core-dep", version="2.5.0")
    installed = {sbom_module.normalize_name(spec.name): spec for spec in (root, alpha, core)}
    warnings: list[str] = []
    sbom = sbom_module.build_sbom(root, installed, warnings=warnings)
    assert warnings == ["Demo requires missing-dep, which is not installed"]

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert sbom["metadata"]["component"] == {
        "type": "application",
        "bom-ref": "pkg:pypi/demo@2.0.0",
        "name": "Demo",
        "version": "2.0.0",
        "purl": "pkg:pypi/demo@2.0.0",
        "licenses": [{"expression": "Apache-2.0"}],
    }
    assert [item["name"] for item in sbom["components"]] == ["Alpha_Pkg", "core-dep"]
    alpha_component = sbom["components"][0]
    assert alpha_component["purl"] == "pkg:pypi/alpha-pkg@1.2.3"
    assert alpha_component["licenses"] == [{"license": {"name": "MIT License"}}]
    dependencies = {item["ref"]: item["dependsOn"] for item in sbom["dependencies"]}
    assert dependencies == {
        "pkg:pypi/demo@2.0.0": ["pkg:pypi/alpha-pkg@1.2.3"],
        "pkg:pypi/alpha-pkg@1.2.3": ["pkg:pypi/core-dep@2.5.0"],
        "pkg:pypi/core-dep@2.5.0": [],
    }

    reordered = {sbom_module.normalize_name(spec.name): spec for spec in (core, alpha, root)}
    assert sbom_module.build_sbom(root, reordered, warnings=[]) == sbom


def test_sbom_cli_generates_valid_cyclonedx_for_installed_package(tmp_path: Path) -> None:
    output = tmp_path / "nested" / "reconforge.cdx.json"
    completed = _run_script("sbom.py", "--output", str(output))
    assert completed.returncode == 0, completed.stderr
    assert "warning:" not in completed.stderr
    sbom = json.loads(output.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", sbom["serialNumber"])
    component = sbom["metadata"]["component"]
    assert component["name"] == "reconforge"
    assert component["type"] == "application"
    assert component["purl"] == component["bom-ref"]

    components = {item["name"].lower(): item for item in sbom["components"]}
    for expected in (
        "beautifulsoup4",
        "dnspython",
        "httpx",
        "jinja2",
        "pyyaml",
        "rich",
        "tldextract",
        "typer",
    ):
        assert expected in components, expected
    for item in sbom["components"]:
        assert item["type"] == "library"
        assert item["purl"].startswith("pkg:pypi/")
        assert item["bom-ref"] == item["purl"]
    assert "pytest" not in components
    assert "playwright" not in components

    refs = {item["ref"] for item in sbom["dependencies"]}
    root_ref = component["bom-ref"]
    assert root_ref in refs
    for item in sbom["dependencies"]:
        for dependency_ref in item["dependsOn"]:
            assert dependency_ref in refs

    missing = _run_script("sbom.py", "--package", "reconforge-missing-distribution")
    assert missing.returncode == 2
    assert "not found" in missing.stderr


def test_checksums_cli_generates_and_verifies_manifest(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "reconforge-1.0.0-py3-none-any.whl"
    sdist = dist / "reconforge-1.0.0.tar.gz"
    wheel.write_bytes(b"wheel-bytes")
    sdist.write_bytes(b"sdist-bytes")
    (dist / "nested").mkdir()

    generated = _run_script("checksums.py", str(dist))
    assert generated.returncode == 0, generated.stderr
    manifest = dist / "SHA256SUMS"
    lines = manifest.read_text(encoding="utf-8").splitlines()
    assert lines == [
        f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}",
        f"{hashlib.sha256(sdist.read_bytes()).hexdigest()}  {sdist.name}",
    ]
    assert "manifest written" in generated.stdout

    verified = _run_script("checksums.py", str(dist), "--check")
    assert verified.returncode == 0, verified.stderr
    assert "checksums verified: 2 files" in verified.stdout

    sdist.write_bytes(b"tampered")
    failed = _run_script("checksums.py", str(dist), "--check")
    assert failed.returncode == 1
    assert "checksum mismatch" in failed.stderr
    assert "nested" not in manifest.read_text(encoding="utf-8")


def test_release_guides_and_github_templates_exist_and_are_consistent() -> None:
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    for token in ("AGENTS.md", "SECURITY.md", "ruff check", "mypy src", "pytest", "Conventional"):
        assert token in contributing, token

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "1.0.0" in changelog
    assert "Unreleased" in changelog
    for section in ("Added", "Changed", "Fixed", "Security"):
        assert f"### {section}" in changelog, section

    release = (ROOT / "docs" / "RELEASE.md").read_text(encoding="utf-8")
    for token in (
        "scripts/sbom.py",
        "scripts/checksums.py",
        "scripts/verify_install.sh",
        "git tag -s",
        "Pending",
        "sign-off",
    ):
        assert token in release, token

    security = (ROOT / "docs" / "SECURITY.md").read_text(encoding="utf-8")
    assert "SHA256SUMS" in security
    assert "scripts/sbom.py" in security
    third_party = (ROOT / "docs" / "THIRD_PARTY.md").read_text(encoding="utf-8")
    assert "CycloneDX" in third_party
    assert "scripts/sbom.py" in third_party
    github_security = (ROOT / ".github" / "SECURITY.md").read_text(encoding="utf-8")
    assert "docs/SECURITY.md" in github_security
    assert "public issue" in github_security.lower()
    assert "pending" in github_security.lower()

    pull_request = (ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")
    assert "- [ ]" in pull_request
    assert "ruff check" in pull_request
    assert "tests" in pull_request

    templates_dir = ROOT / ".github" / "ISSUE_TEMPLATE"
    bug = yaml.safe_load((templates_dir / "bug_report.yml").read_text(encoding="utf-8"))
    feature = yaml.safe_load((templates_dir / "feature_request.yml").read_text(encoding="utf-8"))
    config = yaml.safe_load((templates_dir / "config.yml").read_text(encoding="utf-8"))
    for template in (bug, feature):
        assert template["name"] and template["description"] and template["body"]
        field_types = {item["type"] for item in template["body"]}
        assert "markdown" in field_types
        assert any(item["type"] == "textarea" for item in template["body"])
        assert isinstance(config["blank_issues_enabled"], bool)
    assert "security" in bug["body"][0]["attributes"]["value"].lower()
