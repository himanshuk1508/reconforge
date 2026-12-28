# Release Checklist

This page is the release runbook and sign-off record for ReconForge 1.0.0. It
separates checks that were actually executed from items that remain pending
because they need distribution environments, repository hosting settings, or
maintainer signing credentials not available in the development environment.

Do not replace a **Pending** row with a verification claim unless the command
was run and its result recorded here.

## Release gates

Run from a Linux development environment (`pip install -e ".[dev]"`):

```bash
ruff check .
ruff format --check .
mypy src
pytest -q -m "not network and not external_tool"
python scripts/benchmark.py
```

Record the OS, Python version, test count, and any deselections in the sign-off
table below.

## Build and verify artifacts

Version sources are `pyproject.toml`, `src/reconforge/__init__.py`, and the man
page `packaging/man/reconforge.1`; they must all report `1.0.0` before building.

```bash
python -m pip install build
rm -rf dist build
python -m build
ls -l dist
```

Expected artifacts:

- `dist/reconforge-1.0.0-py3-none-any.whl`
- `dist/reconforge-1.0.0.tar.gz`

Verify clean installs from the built artifacts in fresh environments. Run both
the wheel and the source distribution through the install script (the script
supports `venv`, `pipx`, or `both`; set `PYTHON` to a Python 3.12+ interpreter
when the system `python3` is older or newer than required):

```bash
PYTHON=/path/to/python3.12 \
  PACKAGE_SPEC=dist/reconforge-1.0.0-py3-none-any.whl \
  scripts/verify_install.sh both
PYTHON=/path/to/python3.12 \
  PACKAGE_SPEC=dist/reconforge-1.0.0.tar.gz \
  scripts/verify_install.sh both
```

Record results in [INSTALL_VERIFICATION.md](INSTALL_VERIFICATION.md). The
script verifies `version`, `doctor --no-tools`, bundled package data, workspace
creation, and JSON/HTML report generation in isolated directories.

## SBOM and checksums

Generate the SBOM from a clean virtual environment that has only the built
wheel and its runtime dependencies installed, so the runtime closure is exact
and optional extras are absent:

```bash
SBOM_VENV="$(mktemp -d)"
python3.12 -m venv "$SBOM_VENV/venv"
"$SBOM_VENV/venv/bin/python" -m pip install --no-input \
  dist/reconforge-1.0.0-py3-none-any.whl
"$SBOM_VENV/venv/bin/python" scripts/sbom.py \
  --package reconforge \
  --output dist/reconforge-1.0.0.cdx.json
rm -rf "$SBOM_VENV"
```

`scripts/sbom.py` reads installed `importlib.metadata` and writes a CycloneDX
1.5 JSON document. Its stderr must contain no missing-dependency warnings for a
clean runtime environment. The SBOM includes the `reconforge` application
component and its resolved runtime dependency closure; dev and browser extras
are excluded.

Generate and verify the checksum manifest over all release artifacts:

```bash
python scripts/checksums.py dist
python scripts/checksums.py dist --check
(cd dist && sha256sum -c SHA256SUMS)
```

The manifest is written as `dist/SHA256SUMS` in GNU `sha256sum` format. It
covers the wheel, source distribution, SBOM, and any other regular files in
`dist/`.

## Signed tag

Signing requires a maintainer-controlled GPG or SSH signing key configured in
git and the final release commit on the intended branch:

```bash
git tag -s v1.0.0 -m "ReconForge 1.0.0"
git verify-tag v1.0.0
git push origin main v1.0.0
```

The tag and hosting push are maintainer actions; they are intentionally not
performed from the development environment used to prepare this tree.

## Private security reporting channel

Before publishing a release, the repository owner must:

1. Enable private vulnerability reporting / security advisories on the hosting
   platform.
2. Publish the advisory URL or private contact in [SECURITY.md](SECURITY.md) and
   [`.github/SECURITY.md`](../.github/SECURITY.md).
3. Optionally add a `contact_links` entry to
   `.github/ISSUE_TEMPLATE/config.yml` pointing at the enabled advisory page.

Until these steps are completed, both security documents state that the
channel is pending and that reports must be coordinated privately with the
repository owner rather than opened as public issues.

## Verification and sign-off matrix

| Area | Evidence / command | Status |
| --- | --- | --- |
| Public API freeze and migration notes | [API.md](API.md), [MIGRATION.md](MIGRATION.md), `tests/test_public_api.py` | Verified |
| CLI, configuration, module catalogue, plugin docs | [CLI.md](CLI.md), [CONFIGURATION.md](CONFIGURATION.md), [MODULES.md](MODULES.md), [PLUGINS.md](PLUGINS.md) | Verified |
| Worked lab walkthrough | [LAB_WALKTHROUGH.md](LAB_WALKTHROUGH.md), `examples/lab/`, `tests/test_lab_examples.py`; executed on WSL Ubuntu Python 3.12.16 | Verified |
| Security review (scope, subprocess, report output) | [SECURITY_REVIEW.md](SECURITY_REVIEW.md); SR-01..SR-04 fixed with regression tests | Verified; residual risks documented |
| Performance benchmarks | [PERFORMANCE.md](PERFORMANCE.md), `scripts/benchmark.py`, `tests/test_benchmark.py`; WSL Ubuntu Python 3.12.16 (benchmark runtime reported pre-release version string `0.1.0`; same public code paths) | Verified |
| Clean-install verification script | `scripts/verify_install.sh`, [INSTALL_VERIFICATION.md](INSTALL_VERIFICATION.md); pre-release checkout on Ubuntu WSL | Verified |
| Final release gates | WSL Ubuntu 26.04.1, CPython `3.12.16`: `ruff check .`, `ruff format --check .` (214 files), `mypy src` (139 files), `pytest -q -m "not network and not external_tool"` -> `950 passed, 1 deselected` | Verified |
| Final `1.0.0` version bump and documentation | `pyproject.toml` (`1.0.0`, classifier `Development Status :: 5 - Production/Stable`), `src/reconforge/__init__.py` fallback, `packaging/man/reconforge.1`, plugin example, CLI doc example, README/AGENTS/ROADMAP; clean installs report `ReconForge 1.0.0` | Verified |
| Wheel and source distribution build | `python -m build` (build `1.6.1`, setuptools `84.2.1`): `dist/reconforge-1.0.0-py3-none-any.whl` and `dist/reconforge-1.0.0.tar.gz`; wheel metadata reports `Version: 1.0.0` and Production/Stable classifier; sdist inspected to include docs, scripts, examples/lab, tests, and man page | Verified |
| Ubuntu install verification (venv and pipx) | [INSTALL_VERIFICATION.md](INSTALL_VERIFICATION.md); pre-release checkout plus final `1.0.0` wheel and sdist, each `scripts/verify_install.sh both` -> `installation verification passed (both)` with pipx `1.22.0`, CPython `3.12.16` | Verified |
| Final release artifact install verification | `PACKAGE_SPEC=dist/reconforge-1.0.0-py3-none-any.whl` and `PACKAGE_SPEC=dist/reconforge-1.0.0.tar.gz` via `scripts/verify_install.sh both`; clean venv and isolated pipx checks passed for both (`ReconForge 1.0.0`, `doctor --no-tools`, package data, workspace and report smoke checks) | Verified on Ubuntu WSL; see [INSTALL_VERIFICATION.md](INSTALL_VERIFICATION.md) |
| SBOM generation for release artifacts | Clean runtime-only venv with the `1.0.0` wheel and dependencies; `scripts/sbom.py --package reconforge --output dist/reconforge-1.0.0.cdx.json` wrote CycloneDX `1.5` JSON (`reconforge@1.0.0` application plus 30 runtime components; no missing-dependency stderr warnings) | Verified |
| Checksum manifest for release artifacts | `scripts/checksums.py dist` wrote 3 entries (wheel, SBOM, sdist); `scripts/checksums.py dist --check` verified 3 files; `(cd dist && sha256sum -c SHA256SUMS)` reported `OK` for all three | Verified |
| Changelog and contribution guide | [CHANGELOG.md](../CHANGELOG.md), [CONTRIBUTING.md](../CONTRIBUTING.md) | Verified |
| Issue templates and PR template | `.github/ISSUE_TEMPLATE/`, `.github/PULL_REQUEST_TEMPLATE.md` | Verified |
| Kali install verification (venv and pipx) | Not available in development environment | **Pending** |
| Debian install verification (venv and pipx) | Not available in development environment | **Pending** |
| Parrot OS install verification (venv and pipx) | Not available in development environment | **Pending** |
| Private security-reporting channel enabled | Hosting repository settings and published advisory URL | **Pending** (no hosting remote/settings in development environment) |
| Signed release tag `v1.0.0` | `git tag -s v1.0.0`, `git verify-tag v1.0.0` | **Pending** (maintainer signing key and hosting remote required) |
| Release checklist sign-off | Maintainer review of this table and all evidence | **Pending** |

> Artifact, SBOM, and checksum evidence above was produced from the `1.0.0`
> release-preparation tree. Because `docs/` and the release scripts are included
> in the source distribution, rerun `python -m build`, regenerate the SBOM and
> `SHA256SUMS`, and rerun `scripts/verify_install.sh both` for the wheel and
> source distribution after any final package-content commit before creating the
> signed tag. Artifact byte sizes and digests therefore belong to the generated
> `dist/` outputs, not to this document.

## Maintainer sign-off

Release manager: ____________________  Date: ____________

The maintainer signing this release confirms that all **Pending** rows have
either been completed with recorded evidence or explicitly accepted as release
caveats, and that the signed tag is created only after the final artifact,
SBOM, and checksum steps pass.
