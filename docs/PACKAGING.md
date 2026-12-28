# Packaging, Installation, and Distribution Notes

ReconForge targets Linux with Python 3.12 or newer. This document describes
local installation, optional external-tool packages, and installation of the
bundled man page and shell completions.

## Supported platforms

- Linux (primary and tested target), Python 3.12+.
- macOS may work for development, but POSIX process-group and path behaviour is
  verified on Linux.
- Windows is not a supported runtime target.

## Install from a checkout

Create an isolated virtual environment or use `pipx`:

```bash
python3 -m venv ~/.local/share/reconforge/venv
~/.local/share/reconforge/venv/bin/pip install --upgrade pip
~/.local/share/reconforge/venv/bin/pip install .
```

Then expose the entry point, for example:

```bash
ln -s ~/.local/share/reconforge/venv/bin/reconforge ~/.local/bin/reconforge
reconforge doctor --tools
```

Editable development install:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q -m "not network and not external_tool"
```

The optional browser extra is only needed for `active.screenshots`:

```bash
.venv/bin/pip install -e ".[browser]"
.venv/bin/playwright install chromium
```

## Verify an installation

[`scripts/verify_install.sh`](../scripts/verify_install.sh) installs the package
into a fresh virtual environment and into an isolated `pipx` home, then runs
offline smoke checks (`version`, `doctor --no-tools`, bundled package data,
workspace creation, and HTML/JSON report generation):

```bash
scripts/verify_install.sh both
```

Set `PYTHON=/path/to/python3.12` if `python3` is older than 3.12, and set
`PACKAGE_SPEC=dist/reconforge-1.0.0-py3-none-any.whl` to verify built artifacts.
The script needs network access to download runtime dependencies. Recorded
distribution results and pending per-distro checks are tracked in
[INSTALL_VERIFICATION.md](INSTALL_VERIFICATION.md).

## Build a wheel and source distribution

```bash
python3 -m pip install build
python3 -m build
python3 -m pip install dist/reconforge-*.whl
PACKAGE_SPEC=dist/reconforge-1.0.0-py3-none-any.whl scripts/verify_install.sh both
```

SBOM generation and checksum manifests for release artifacts are described in
[RELEASE.md](RELEASE.md).

The source distribution includes documentation and the files under
`packaging/` (man page and shell completions). The wheel contains the Python
package and its package data (storage migrations, report templates, bundled
data, and wordlists). External tools are never bundled.

## Distro prerequisites and notes

Python runtime dependencies are installed from PyPI wheels or distribution
packages. A C compiler and Python headers are only required when a dependency
must be built from source.

### Debian / Ubuntu

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip pipx
# Optional build prerequisites when wheels are unavailable:
sudo apt-get install -y build-essential python3-dev
```

Debian and Ubuntu packages for optional tools are often older than the minimum
versions ReconForge accepts. Prefer upstream release binaries when
`reconforge doctor --tools` reports `unsupported`.

Kali Linux and Parrot OS are Debian-derived and use the same `apt-get` package
names for Python, venv, pip, and pipx. Confirm that the distribution provides
Python 3.12 or newer before installing; see
[INSTALL_VERIFICATION.md](INSTALL_VERIFICATION.md) for the verification matrix
and current pending status on those distributions.

### Fedora / RHEL-family

```bash
sudo dnf install -y python3 python3-pip python3-devel pipx gcc
```

### Arch Linux

```bash
sudo pacman -S --needed python python-pip python-virtualenv pipx base-devel
```

### Optional external tools

Install only the tools you need. They are optional accelerators and are never
downloaded or installed by ReconForge:

| Tool | Typical package or upstream |
| --- | --- |
| Subfinder | upstream Go release binary |
| Amass | upstream release binary or `go install` |
| HTTPX | ProjectDiscovery release binary |
| Nmap | `nmap` package from the distribution |
| Naabu | ProjectDiscovery release binary |
| FFUF | `ffuf` package or upstream release binary |
| Nuclei | ProjectDiscovery release binary; templates are operator-supplied |

Run `reconforge doctor --tools` for the detected path, version, minimum required
version, status, and capabilities. Missing tools are informational and never
make the native pipeline fail. Review `docs/THIRD_PARTY.md` before installing
Nmap (NPSL) or third-party Nuclei templates.

## Man page

The roff source lives at `packaging/man/reconforge.1`. Install it for the
current user:

```bash
mkdir -p ~/.local/share/man/man1
install -m 0644 packaging/man/reconforge.1 ~/.local/share/man/man1/reconforge.1
man reconforge
```

System-wide installation (as root):

```bash
install -m 0644 packaging/man/reconforge.1 /usr/local/share/man/man1/reconforge.1
mandb
```

## Shell completions

Static completion definitions live under `packaging/completions/`:

- `reconforge.bash` for Bash.
- `reconforge.zsh` for Zsh.
- `reconforge.fish` for Fish.

Install for the current user:

```bash
# Bash
mkdir -p ~/.local/share/bash-completion/completions
install -m 0644 packaging/completions/reconforge.bash \
  ~/.local/share/bash-completion/completions/reconforge

# Zsh (ensure this directory is in your fpath)
mkdir -p ~/.zfunc
install -m 0644 packaging/completions/reconforge.zsh ~/.zfunc/_reconforge

# Fish
mkdir -p ~/.config/fish/completions
install -m 0644 packaging/completions/reconforge.fish \
  ~/.config/fish/completions/reconforge.fish
```

For system-wide packages, install the files to the distribution's standard
completion directories (for example
`/usr/share/bash-completion/completions/reconforge`,
`/usr/share/zsh/site-functions/_reconforge`, and
`/usr/share/fish/vendor_completions.d/reconforge.fish`).

## Plugins

Plugins are installed separately as ordinary Python distributions exposing a
`reconforge.modules` entry point. ReconForge does not install or update them.
See [PLUGINS.md](PLUGINS.md) for trust, digest allowlisting, and audit details.
