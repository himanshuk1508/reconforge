# Linux Installation Verification

Phase 10 of [ROADMAP.md](ROADMAP.md) calls for installation verification on
Kali, Ubuntu, Debian, and Parrot using both a clean virtual environment and
`pipx`. The shared procedure is automated by
[`scripts/verify_install.sh`](../scripts/verify_install.sh).

This page records only checks that were actually run. Distribution rows that
were not executed remain marked **pending** rather than being assumed.

## What the script checks

Run from a checkout (or point `PACKAGE_SPEC` at a built wheel or source archive):

```bash
scripts/verify_install.sh both
```

The script:

1. Creates a fresh temporary directory and installs ReconForge into a brand-new
   virtual environment with `python -m pip install`.
2. Installs ReconForge into an isolated `pipx` home (`PIPX_HOME`,
   `PIPX_BIN_DIR`, `PIPX_MAN_DIR` under the temporary directory).
3. For each install, using isolated data/state/cache/config directories:
   - runs `reconforge version` and `reconforge --json version`, checking the
     JSON version matches package metadata (`importlib.metadata`);
   - runs `reconforge doctor --no-tools` and requires exit code `0`;
   - checks bundled package data is present (SQLite migrations, HTML report
     template, and the bundled wordlist);
   - creates a workspace from a temporary scope file, generates an HTML report
     file, and streams a JSON report, validating the `reconforge.report`
     schema envelope.
4. Removes the temporary directory on exit (`KEEP_WORKDIR=1` keeps it for
   inspection).

It does not require external reconnaissance tools, does not contact any scan
target, and does not modify your normal ReconForge workspaces. Network access
is used only to build the package and download Python dependencies from the
configured package index.

Useful environment variables:

| Variable | Purpose |
| --- | --- |
| `PYTHON` | Python 3.12+ interpreter for `python -m venv` (default `python3`). |
| `PACKAGE_SPEC` | Path or pip spec to install. Defaults to this checkout; set to a built wheel or sdist to verify release artifacts. |
| `KEEP_WORKDIR=1` | Keep the temporary directory after the run. |

Modes: `venv`, `pipx`, or `both` (default). Run `scripts/verify_install.sh
--help` for the usage summary.

## Verification matrix

Record the date, exact distribution version, Python version, and command output
when a row is verified. Do not change a pending row without running the script
on that distribution.

| Distribution | Environment tested | Clean venv | pipx | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| Ubuntu | Ubuntu 26.04.1 LTS on WSL2 (kernel `6.18.58.1-microsoft-standard-WSL2`), CPython `3.12.16` (uv-managed), pip `26.2.2`, pipx `1.22.0` | Pass | Pass | **Verified 2026-12-28** | Pre-release checkout and final `1.0.0` wheel and sdist: `scripts/verify_install.sh both` -> `installation verification passed (both)` |
| Kali Linux | Not available in the development environment | Not run | Not run | **Pending** | Run the procedure below on Kali and record the result. |
| Debian | Not available in the development environment | Not run | Not run | **Pending** | Run the procedure below on Debian and record the result. |
| Parrot OS | Not available in the development environment | Not run | Not run | **Pending** | Run the procedure below on Parrot OS and record the result. |

Notes on the Ubuntu row:

- The development environment exposes WSL2 Ubuntu only; Docker was unavailable,
  so native or container verification on Kali, Debian, and Parrot could not be
  performed here.
- System `python3` in that environment is `3.14.4`; the verification was run
  with `PYTHON` pointed at a CPython `3.12.16` interpreter (the project minimum
  is 3.12). The resulting clean venv and pipx installation used Python 3.12.16.
- A pre-release run verified the checkout earlier on 2026-12-28. The final
  `1.0.0` artifacts were then built and verified separately; see the evidence
  below. Because the source distribution includes documentation and release
  scripts, rebuild and rerun the check after any final package-content change
  before tagging (see [RELEASE.md](RELEASE.md)).

### Final 1.0.0 artifact evidence (2026-12-28)

Built from the release-preparation tree with `python -m build` (build `1.6.1`,
setuptools `84.2.1`) under CPython `3.12.16` on Ubuntu 26.04.1 LTS WSL2:

- `dist/reconforge-1.0.0-py3-none-any.whl` (363,629 bytes) — wheel metadata
  reports `Version: 1.0.0`, `License-Expression: Apache-2.0`, and classifier
  `Development Status :: 5 - Production/Stable`.
- `dist/reconforge-1.0.0.tar.gz` (568,085 bytes) — sdist includes the release
  docs, scripts, lab examples, tests, man page, and `1.0.0` version metadata.

Commands run from the repository root with `pipx 1.22.0` available on `PATH` and
`PYTHON` set to the uv-managed CPython `3.12.16` interpreter:

```bash
PACKAGE_SPEC=/mnt/e/ReconForge/dist/reconforge-1.0.0-py3-none-any.whl \
  scripts/verify_install.sh both
# -> venv: ReconForge 1.0.0 ... [venv] ok
# -> pipx: ReconForge 1.0.0 ... [pipx] ok
# -> installation verification passed (both)

PACKAGE_SPEC=/mnt/e/ReconForge/dist/reconforge-1.0.0.tar.gz \
  scripts/verify_install.sh both
# -> venv: ReconForge 1.0.0 ... [venv] ok
# -> pipx: ReconForge 1.0.0 ... [pipx] ok
# -> installation verification passed (both)
```

Both artifacts passed clean virtual-environment and isolated-pipx checks,
including `version`, `--json version` against installed metadata,
`doctor --no-tools`, bundled migrations/template/wordlist, workspace creation,
and HTML/JSON report generation.

## Procedure for each distribution

### Debian-derived distributions (Ubuntu, Kali, Debian, Parrot)

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip pipx
python3 --version
```

The interpreter must be Python 3.12 or newer. If the distribution's default
`python3` is older than 3.12, install a supported Python 3.12+ interpreter
(for example from the distribution's backports or a tool such as `uv`) and pass
it explicitly:

```bash
PYTHON=/path/to/python3.12 scripts/verify_install.sh both
```

Then run the verification from the repository root:

```bash
scripts/verify_install.sh both
```

To verify built release artifacts instead of the checkout:

```bash
PACKAGE_SPEC=dist/reconforge-1.0.0-py3-none-any.whl scripts/verify_install.sh both
```

Record the distribution name/version, kernel or container image, Python version,
environment (bare metal, VM, WSL2, or container), date, and the final output
line in the matrix above. If a step fails, record the failing command and
output and fix the cause before marking the row verified.

## Related checks

- [PACKAGING.md](PACKAGING.md) covers wheel/sdist builds, man page, shell
  completions, and optional tool prerequisites.
- [RELEASE.md](RELEASE.md) is the release checklist that tracks the remaining
  distribution verification and sign-off items.
