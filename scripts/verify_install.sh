#!/usr/bin/env bash
# Verify a clean ReconForge install from this checkout using a fresh virtual
# environment and pipx. Runs offline smoke checks in an isolated data tree.
#
# Usage:
#   scripts/verify_install.sh [venv|pipx|both]
#
# Environment:
#   PYTHON       Python 3.12+ interpreter used for the clean venv (default: python3)
#   PACKAGE_SPEC Path or pip spec to install (default: this checkout root)
#   KEEP_WORKDIR Set to 1 to keep the temporary directory for inspection.
#
# Network access is needed only to build the package and download runtime
# dependencies from the configured package index.

set -euo pipefail

MODE="${1:-both}"
case "$MODE" in
  venv|pipx|both) ;;
  -h|--help)
    sed -n '2,16p' "$0"
    exit 0
    ;;
  *)
    echo "usage: $0 [venv|pipx|both]" >&2
    exit 2
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON="${PYTHON:-python3}"
PACKAGE_SPEC="${PACKAGE_SPEC:-$ROOT}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/reconforge-install.XXXXXX")"
KEEP_WORKDIR="${KEEP_WORKDIR:-0}"

cleanup() {
  if [ "$KEEP_WORKDIR" = "1" ]; then
    echo "kept work directory: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

SCOPE="$WORK/scope.yml"
cat >"$SCOPE" <<'YAML'
version: 1
authorization:
  confirmed: true
  reference: "INSTALL-CHECK"
allow:
  domains: [example.com]
YAML

check_binary() {
  local label="$1"
  local bin="$2"
  local py="$3"
  local home="$WORK/check-$label"
  mkdir -p "$home"

  echo "[$label] installed version"
  "$bin" version

  echo "[$label] doctor --no-tools"
  RECONFORGE_DATA_DIR="$home/data" \
    XDG_STATE_HOME="$home/state" \
    XDG_CACHE_HOME="$home/cache" \
    XDG_CONFIG_HOME="$home/config" \
    "$bin" doctor --no-tools >/dev/null

  echo "[$label] JSON version and package data"
  RECONFORGE_DATA_DIR="$home/data" \
    XDG_STATE_HOME="$home/state" \
    XDG_CACHE_HOME="$home/cache" \
    XDG_CONFIG_HOME="$home/config" \
    "$bin" --json version >"$home/version.json"
  "$py" - "$home/version.json" <<'PY'
import json
import sys
from importlib.metadata import version
from importlib.resources import files

import reconforge

payload = json.load(open(sys.argv[1], encoding="utf-8"))
assert payload["name"] == "reconforge", payload
assert payload["version"] == version("reconforge"), payload
assert reconforge.__version__ == version("reconforge")
root = files("reconforge")
for rel in (
    "storage/migrations/0001_init.sql",
    "storage/migrations/0002_reporting.sql",
    "reporting/templates/report.html.j2",
    "wordlists/paths.txt",
):
    assert (root / rel).is_file(), f"missing package data: {rel}"
PY

  echo "[$label] workspace and report smoke checks"
  env \
    RECONFORGE_DATA_DIR="$home/data" \
    XDG_STATE_HOME="$home/state" \
    XDG_CACHE_HOME="$home/cache" \
    XDG_CONFIG_HOME="$home/config" \
    "$bin" --json workspace create "Install Check" \
      --scope "$SCOPE" --authorization-ref "INSTALL-$label" >"$home/workspace.json"
  "$py" - "$home/workspace.json" <<'PY'
import json
import sys

payload = json.load(open(sys.argv[1], encoding="utf-8"))
assert payload["ok"] is True, payload
PY
  env \
    RECONFORGE_DATA_DIR="$home/data" \
    XDG_STATE_HOME="$home/state" \
    XDG_CACHE_HOME="$home/cache" \
    XDG_CONFIG_HOME="$home/config" \
    "$bin" report generate --format html --output "$home/report.html"
  test -s "$home/report.html"
  env \
    RECONFORGE_DATA_DIR="$home/data" \
    XDG_STATE_HOME="$home/state" \
    XDG_CACHE_HOME="$home/cache" \
    XDG_CONFIG_HOME="$home/config" \
    "$bin" report generate --format json --output - >"$home/report.json"
  "$py" - "$home/report.json" <<'PY'
import json
import sys

payload = json.load(open(sys.argv[1], encoding="utf-8"))
assert payload["kind"] == "reconforge.report", payload
assert payload["schema_version"] == 1, payload
PY
  echo "[$label] ok"
}

install_venv() {
  echo "== clean virtual environment =="
  "$PYTHON" -m venv "$WORK/venv"
  "$WORK/venv/bin/python" -m pip install --disable-pip-version-check --no-input "$PACKAGE_SPEC"
  check_binary venv "$WORK/venv/bin/reconforge" "$WORK/venv/bin/python"
}

install_pipx() {
  echo "== pipx isolated install =="
  if ! command -v pipx >/dev/null 2>&1; then
    echo "error: pipx was not found on PATH" >&2
    echo "install pipx (for example: sudo apt-get install -y pipx) and re-run" >&2
    return 1
  fi
  PIPX_HOME="$WORK/pipx-home" \
    PIPX_BIN_DIR="$WORK/pipx-bin" \
    PIPX_MAN_DIR="$WORK/pipx-man" \
    XDG_DATA_HOME="$WORK/xdg-data" \
    pipx install "$PACKAGE_SPEC"
  PIPX_HOME="$WORK/pipx-home" \
    PIPX_BIN_DIR="$WORK/pipx-bin" \
    PIPX_MAN_DIR="$WORK/pipx-man" \
    XDG_DATA_HOME="$WORK/xdg-data" \
    pipx list
  check_binary pipx "$WORK/pipx-bin/reconforge" \
    "$WORK/pipx-home/venvs/reconforge/bin/python"
}

if [ "$MODE" = "venv" ] || [ "$MODE" = "both" ]; then
  install_venv
fi
if [ "$MODE" = "pipx" ] || [ "$MODE" = "both" ]; then
  install_pipx
fi
echo "installation verification passed ($MODE)"
