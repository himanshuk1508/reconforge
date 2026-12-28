# Worked Lab Walkthrough

This walkthrough runs the whole 1.0 workflow against a loopback-only HTTP lab
that ships in the repository under [`examples/lab/`](../examples/lab/). It needs
no internet access, no external tools, and no API keys. Everything is written
to a temporary directory you remove at the end.

The files used here are:

| Path | Purpose |
| --- | --- |
| `examples/lab/server.py` | Dependency-free HTTP server bound to `127.0.0.1:8080`; serves a small site and an optional `/admin` path. |
| `examples/lab/scope.yml` | Lab scope: `127.0.0.1/32`, port `8080`, `http`, `GET`/`HEAD`/`OPTIONS`, private-address mode explicitly enabled. |
| `examples/lab/profile.yml` | `lab-walkthrough` profile selecting bounded active and discovery modules. |
| `examples/lab/config.yml` | Fast local HTTP/rate settings and `tools.enabled: false`. |
| `examples/lab/paths.txt` | Two-word operator wordlist (`admin`, `missing`). |

## Before you start

You need a Linux environment with Python 3.12+ and ReconForge installed (see
[PACKAGING.md](PACKAGING.md)). Run the commands from the repository root so the
example paths resolve. The walkthrough was verified on WSL Ubuntu with Python
3.12.16 against a local server; the server binds only to loopback.

Create isolated data/state/cache directories and point ReconForge at the example
configuration. This keeps your normal workspaces untouched.

```bash
export RF_LAB="$(mktemp -d)"
export RECONFORGE_CONFIG="$PWD/examples/lab/config.yml"
export RECONFORGE_DATA_DIR="$RF_LAB/data"
export XDG_STATE_HOME="$RF_LAB/state"
export XDG_CACHE_HOME="$RF_LAB/cache"
```

Check the environment and resolved paths:

```bash
reconforge doctor --no-tools
reconforge config paths
```

`doctor --no-tools` should report `ok` for Python, platform, SQLite,
dependencies, configuration, and directories. `config paths` should show the
database under `$RF_LAB/data`.

## 1. Start the lab target (terminal 1)

Start a baseline server with `/admin` returning `404`:

```bash
python examples/lab/server.py --port 8080
```

The server prints `lab server listening on http://127.0.0.1:8080/ (admin=False)`
and stays in the foreground. Leave it running for the first scan.

## 2. Create and select a workspace (terminal 2)

```bash
reconforge workspace create "Local Lab" \
  --scope examples/lab/scope.yml \
  --authorization-ref LAB-001
reconforge workspace show local-lab
```

Expected: `created workspace local-lab`, `selected workspace: local-lab`, and a
workspace whose scope digest, authorization reference, and allowed IP/port are
shown by `show`. The scope file sets `authorization.confirmed: true` and the
target is the loopback address, which is only allowed because the same scope
file explicitly enables `limits.allow_private_addresses: true` and lists
`127.0.0.1/32`.

The profile path is passed as an absolute path below because relative profile
paths resolve against the configuration directory. (The bundled config file is
explicit via `RECONFORGE_CONFIG`, so use `$PWD` for repository files.)

## 3. Run the first bounded scan

```bash
reconforge --json scan 127.0.0.1 \
  --profile "$PWD/examples/lab/profile.yml" \
  --authorized > "$RF_LAB/scan1.json"
```

The JSON envelope has `"ok": true` and a scan summary. The verified run
completed in under a second with these modules:

| Module | Result in the baseline run |
| --- | --- |
| `active.ports` | 1 open service asset (`127.0.0.1:8080/tcp`). |
| `active.services` | Identified port `8080` as HTTP; one `HEAD` succeeded. |
| `active.http` | One `GET` recorded the home page, status, headers, and title. |
| `active.crawl` | Followed `/about` and read `robots.txt`/`sitemap.xml` within bounds. |
| `active.headers` | Analysed the stored headers; reported missing security headers and version disclosure (`nginx/1.24.0`). |
| `active.methods` | Sent one scope-allowed `OPTIONS` per URL and recorded `Allow`. |
| `active.tech` | Matched `Nginx` and `PHP` from the server headers. |
| `fuzz.discovery` | Probed `admin` and `missing` with baseline calibration; both were `404`, so no hit. |

Extract the scan id for the next step:

```bash
SCAN1="$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["scan"]["scan_id"])' "$RF_LAB/scan1.json")"
printf '%s\n' "$SCAN1"
```

A scope denial can be checked at any time. Target addresses outside the allowed
network are refused before any module sends a packet:

```bash
reconforge --json scan 192.0.2.10 --module passive.dns; echo "exit=$?"
```

Expected: JSON error `scope.denied` with `not_in_allowlist`, exit code `3`.

## 4. Generate reports from stored state

Reports read the workspace database; they never run modules or send traffic.

```bash
reconforge --json report generate --format json
reconforge report generate --format markdown --output - | head -60
reconforge report generate --format html
```

The first command writes a timestamped JSON report under
`<workspace>/reports/` and prints `{"ok": true, "report": {...}}`. The Markdown
command streams the rendered report to stdout without writing a report row. The
HTML file is self-contained and includes a restrictive Content Security Policy
meta tag. Reports redact secret-shaped values and sensitive query parameters
from stored data before rendering.

## 5. Introduce a change and run a second scan (terminal 1)

Stop the baseline server with `Ctrl+C`, restart it with the admin path enabled:

```bash
python examples/lab/server.py --port 8080 --admin
```

Run a second scan into the same workspace:

```bash
reconforge --json scan 127.0.0.1 \
  --profile "$PWD/examples/lab/profile.yml" \
  --authorized > "$RF_LAB/scan2.json"
SCAN2="$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["scan"]["scan_id"])' "$RF_LAB/scan2.json")"
printf '%s\n' "$SCAN2"
```

This scan finds one more asset (`http://127.0.0.1:8080/admin`); the workspace
inventory grows to 6 assets and 15 findings (from 5 assets and 13 findings in
the baseline run). Crawl still stays within the same scope and limits.

## 6. Compare the two scans

```bash
reconforge --json report compare --baseline "$SCAN1" --current "$SCAN2"
```

The comparison has `kind: "reconforge.comparison"`, `schema_version: 1`, and no
`generated_at`, so identical inputs produce identical output. In the verified
run the asset summary was `new: 1` (`http://127.0.0.1:8080/admin`),
`persistent: 5`, `resolved: 0`. Asset deltas are exact per-scan observations from
`asset_sources`.

Finding deltas are explicitly a heuristic based on each finding's
`first_seen`/`last_seen` interval and the scan windows, as recorded in the
comparison's `methodology` and `limitations`. Do not read finding deltas as an
exact per-scan snapshot.

## 7. Clean up

Stop the lab server (`Ctrl+C`), then remove the temporary tree and unset the
environment overrides:

```bash
rm -rf "$RF_LAB"
unset RF_LAB RECONFORGE_CONFIG RECONFORGE_DATA_DIR XDG_STATE_HOME XDG_CACHE_HOME
```

## What this demonstrates

- Scope enforcement is exercised end to end: loopback is denied unless the scope
  file explicitly allows private addresses and the matching CIDR; an
  out-of-scope target exits with code `3`.
- Authorization requires both `authorization.confirmed: true` in the scope file
  and `--authorized` on the CLI for active modules.
- The active modules share state through stored assets and the sequential
  dependency order (`active.ports` → `active.services` → `active.http` → header,
  technology, method, crawl, and discovery modules).
- Reports and comparisons are generated from stored SQLite state and are
  versioned, redacted, and deterministic where documented.
- The loopback server is an example fixture for local practice only. For a real
  engagement, create a workspace from your written authorization and scope file
  and follow [WORKSPACES.md](WORKSPACES.md) and [SECURITY.md](SECURITY.md).
