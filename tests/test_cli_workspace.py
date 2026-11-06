"""End-to-end tests for the workspace command group."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

from reconforge.cli.main import app

runner = CliRunner()


def _env(tmp_path: Path) -> dict[str, str]:
    return {
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "config"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
    }


def _scope_file(tmp_path: Path, *, domain: str = "example.com", confirmed: bool = True) -> Path:
    path = tmp_path / "scope.yml"
    path.write_text(
        "version: 1\n"
        "authorization:\n"
        "  reference: TICKET-1\n"
        f"  confirmed: {'true' if confirmed else 'false'}\n"
        "allow:\n"
        f"  domains: [{domain}]\n"
        "  methods: [GET, HEAD]\n",
        encoding="utf-8",
    )
    return path


def _workspace_file(tmp_path: Path, slug: str) -> Path:
    return tmp_path / "data" / "reconforge" / "workspaces" / slug / "workspace.yml"


def test_create_list_show_and_current(tmp_path: Path) -> None:
    env = _env(tmp_path)
    scope = _scope_file(tmp_path)

    created = runner.invoke(
        app,
        ["--json", "workspace", "create", "Acme Lab", "--scope", str(scope)],
        env=env,
    )
    assert created.exit_code == 0
    payload = json.loads(created.stdout)
    workspace = payload["workspace"]
    assert workspace["slug"] == "acme-lab"
    assert workspace["name"] == "Acme Lab"
    assert workspace["authorization_ref"] == "TICKET-1"
    assert workspace["scope"]["allow"]["domains"][0]["domain"] == "example.com"

    listed = runner.invoke(app, ["--json", "workspace", "list"], env=env)
    assert listed.exit_code == 0
    payload = json.loads(listed.stdout)
    assert payload["current"] == "acme-lab"
    assert [item["slug"] for item in payload["workspaces"]] == ["acme-lab"]

    shown = runner.invoke(app, ["--json", "workspace", "show"], env=env)
    assert shown.exit_code == 0
    assert json.loads(shown.stdout)["workspace"]["slug"] == "acme-lab"

    current = runner.invoke(app, ["--json", "workspace", "current"], env=env)
    assert current.exit_code == 0
    assert json.loads(current.stdout)["workspace"]["slug"] == "acme-lab"


def test_create_without_use_requires_selection(tmp_path: Path) -> None:
    env = _env(tmp_path)
    scope = _scope_file(tmp_path)

    created = runner.invoke(
        app,
        [
            "--json",
            "workspace",
            "create",
            "Quiet Lab",
            "--scope",
            str(scope),
            "--no-use",
        ],
        env=env,
    )
    assert created.exit_code == 0

    missing = runner.invoke(app, ["--json", "workspace", "current"], env=env)
    assert missing.exit_code == 1
    payload = json.loads(missing.stderr)
    assert payload["error"]["code"] == "workspace.not_found"

    selected = runner.invoke(
        app,
        ["--json", "workspace", "use", "quiet-lab"],
        env=env,
    )
    assert selected.exit_code == 0
    assert json.loads(selected.stdout)["workspace"]["slug"] == "quiet-lab"

    current = runner.invoke(app, ["--json", "workspace", "current"], env=env)
    assert json.loads(current.stdout)["workspace"]["slug"] == "quiet-lab"


def test_update_scope_is_audited_and_visible(tmp_path: Path) -> None:
    env = _env(tmp_path)
    runner.invoke(
        app,
        ["workspace", "create", "Acme", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )
    new_scope = tmp_path / "new-scope.yml"
    new_scope.write_text(
        "version: 1\n"
        "authorization:\n"
        "  reference: TICKET-2\n"
        "  confirmed: true\n"
        "allow:\n"
        "  domains: [example.org]\n",
        encoding="utf-8",
    )

    updated = runner.invoke(
        app,
        [
            "--json",
            "workspace",
            "update",
            "acme",
            "--scope",
            str(new_scope),
            "--authorization-ref",
            "TICKET-9",
        ],
        env=env,
    )

    assert updated.exit_code == 0
    workspace = json.loads(updated.stdout)["workspace"]
    assert workspace["authorization_ref"] == "TICKET-9"
    assert workspace["scope"]["allow"]["domains"][0]["domain"] == "example.org"

    shown = runner.invoke(app, ["--json", "workspace", "show", "acme"], env=env)
    assert json.loads(shown.stdout)["workspace"]["scope_digest"] == workspace["scope_digest"]


def test_remove_clears_current_and_deletes_files(tmp_path: Path) -> None:
    env = _env(tmp_path)
    runner.invoke(
        app,
        ["workspace", "create", "Acme", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )
    workspace_dir = tmp_path / "data" / "reconforge" / "workspaces" / "acme"
    assert workspace_dir.is_dir()

    removed = runner.invoke(app, ["--json", "workspace", "remove", "acme"], env=env)
    assert removed.exit_code == 0
    assert json.loads(removed.stdout)["purged"] is True
    assert not workspace_dir.exists()

    listed = runner.invoke(app, ["--json", "workspace", "list"], env=env)
    payload = json.loads(listed.stdout)
    assert payload["current"] is None
    assert payload["workspaces"] == []


def test_remove_keep_files(tmp_path: Path) -> None:
    env = _env(tmp_path)
    runner.invoke(
        app,
        ["workspace", "create", "Acme", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )
    workspace_dir = tmp_path / "data" / "reconforge" / "workspaces" / "acme"

    removed = runner.invoke(
        app,
        ["--json", "workspace", "remove", "acme", "--keep-files"],
        env=env,
    )
    assert removed.exit_code == 0
    assert json.loads(removed.stdout)["purged"] is False
    assert workspace_dir.is_dir()


def test_text_output_for_create_and_list(tmp_path: Path) -> None:
    env = _env(tmp_path)
    created = runner.invoke(
        app,
        ["workspace", "create", "Acme Lab", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )
    assert created.exit_code == 0
    assert "created workspace" in created.stdout
    assert "acme-lab" in created.stdout

    listed = runner.invoke(app, ["workspace", "list"], env=env)
    assert listed.exit_code == 0
    assert "Workspaces" in listed.stdout
    assert "Acme Lab" in listed.stdout

    current = runner.invoke(app, ["workspace", "current"], env=env)
    assert current.exit_code == 0
    assert "current workspace: acme-lab" in current.stdout

    shown = runner.invoke(app, ["workspace", "show", "acme-lab"], env=env)
    assert shown.exit_code == 0
    assert "Acme Lab" in shown.stdout
    assert "scope digest" in shown.stdout

    removed = runner.invoke(app, ["workspace", "remove", "acme-lab"], env=env)
    assert removed.exit_code == 0
    assert "workspace files were deleted" in removed.stdout

    empty = runner.invoke(app, ["workspace", "list"], env=env)
    assert empty.exit_code == 0
    assert "no workspaces yet" in empty.stdout


def test_show_missing_workspace_reports_not_found(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["--json", "workspace", "show", "missing"],
        env=_env(tmp_path),
    )
    assert result.exit_code == 1
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "workspace.not_found"


def test_invalid_scope_file_is_a_usage_error(tmp_path: Path) -> None:
    env = _env(tmp_path)
    bad = tmp_path / "bad-scope.yml"
    bad.write_text("allow: {}\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["--json", "workspace", "create", "Bad", "--scope", str(bad)],
        env=env,
    )

    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "input.invalid"


def test_workspace_config_is_merged_for_current_workspace(tmp_path: Path) -> None:
    env = _env(tmp_path)
    runner.invoke(
        app,
        ["workspace", "create", "Acme", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )

    document_path = _workspace_file(tmp_path, "acme")
    document = yaml.safe_load(document_path.read_text(encoding="utf-8"))
    document["config"] = {"profile": "lab-workspace", "http": {"timeout_s": 3.5}}
    document_path.write_text(yaml.safe_dump(document), encoding="utf-8")

    result = runner.invoke(app, ["--json", "config", "validate"], env=env)
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["profile"] == "lab-workspace"
    assert "workspace" in payload["sources"]

    shown = runner.invoke(app, ["--json", "config", "show"], env=env)
    assert json.loads(shown.stdout)["http"]["timeout_s"] == 3.5


def test_explicit_workspace_flag_overrides_current(tmp_path: Path) -> None:
    env = _env(tmp_path)
    runner.invoke(
        app,
        ["workspace", "create", "First", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )
    runner.invoke(
        app,
        ["workspace", "create", "Second", "--scope", str(_scope_file(tmp_path)), "--no-use"],
        env=env,
    )

    document_path = _workspace_file(tmp_path, "second")
    document = yaml.safe_load(document_path.read_text(encoding="utf-8"))
    document["config"] = {"profile": "second-profile"}
    document_path.write_text(yaml.safe_dump(document), encoding="utf-8")

    current_result = runner.invoke(app, ["--json", "config", "validate"], env=env)
    assert json.loads(current_result.stdout)["profile"] == "safe"

    explicit = runner.invoke(
        app,
        ["--workspace", "second", "--json", "config", "validate"],
        env=env,
    )
    assert explicit.exit_code == 0
    assert json.loads(explicit.stdout)["profile"] == "second-profile"


def test_explicit_missing_workspace_is_rejected(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["--workspace", "missing", "--json", "config", "validate"],
        env=_env(tmp_path),
    )
    assert result.exit_code == 1
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "workspace.not_found"


def test_workspace_config_cannot_move_storage(tmp_path: Path) -> None:
    env = _env(tmp_path)
    runner.invoke(
        app,
        ["workspace", "create", "Acme", "--scope", str(_scope_file(tmp_path))],
        env=env,
    )

    document_path = _workspace_file(tmp_path, "acme")
    document = yaml.safe_load(document_path.read_text(encoding="utf-8"))
    document["config"] = {"storage": {"data_dir": str(tmp_path / "elsewhere")}}
    document_path.write_text(yaml.safe_dump(document), encoding="utf-8")

    result = runner.invoke(app, ["--json", "config", "validate"], env=env)
    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "config.invalid"
    assert "storage paths" in payload["error"]["message"]
