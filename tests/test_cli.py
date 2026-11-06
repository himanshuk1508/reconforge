"""End-to-end tests for the Typer command-line surface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reconforge import __version__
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


def test_version_text_output() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "ReconForge" in result.stdout
    assert __version__ in result.stdout
    assert "Python" in result.stdout


def test_version_json_output() -> None:
    result = runner.invoke(app, ["--json", "version"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["name"] == "reconforge"
    assert payload["version"] == __version__
    assert "python" in payload
    assert "platform" in payload
    assert "executable" in payload


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage:" in result.stdout
    assert "config" in result.stdout


def test_config_validate_json(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yml"
    config_file.write_text("profile: lab\nhttp:\n  timeout_s: 4\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["--config", str(config_file), "--json", "config", "validate"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    assert payload["profile"] == "lab"
    assert payload["offline"] is False
    assert str(config_file) in payload["sources"]


def test_config_validate_text_output(tmp_path: Path) -> None:
    result = runner.invoke(app, ["config", "validate"], env=_env(tmp_path))
    assert result.exit_code == 0
    assert "configuration valid" in result.stdout
    assert "profile: safe" in result.stdout


def test_config_show_json_is_redacted(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yml"
    config_file.write_text(
        "profile: lab\n"
        "http:\n"
        "  timeout_s: 2.5\n"
        "providers:\n"
        "  shodan:\n"
        "    token_env: SHODAN_TOKEN\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--config", str(config_file), "--json", "config", "show"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["profile"] == "lab"
    assert payload["http"]["timeout_s"] == 2.5
    assert payload["providers"]["shodan"]["token_env"] == "***"


def test_config_show_yaml_and_format_validation(tmp_path: Path) -> None:
    yaml_result = runner.invoke(
        app,
        ["config", "show", "--format", "yaml"],
        env=_env(tmp_path),
    )
    assert yaml_result.exit_code == 0
    assert "profile: safe" in yaml_result.stdout

    invalid = runner.invoke(
        app,
        ["config", "show", "--format", "toml"],
        env=_env(tmp_path),
    )
    assert invalid.exit_code == 2
    assert "format must be 'yaml' or 'json'" in invalid.stderr


def test_config_paths_json(tmp_path: Path) -> None:
    env = _env(tmp_path)
    result = runner.invoke(app, ["--json", "config", "paths"], env=env)
    assert result.exit_code == 0
    payload = json.loads(result.stdout)

    assert payload["config_dir"] == str(tmp_path / "config" / "reconforge")
    assert payload["config_file"] == str(tmp_path / "config" / "reconforge" / "config.yml")
    assert payload["data_dir"] == str(tmp_path / "data" / "reconforge")
    assert payload["database"] == str(tmp_path / "data" / "reconforge" / "reconforge.db")
    assert payload["cache_dir"] == str(tmp_path / "cache" / "reconforge")
    assert payload["log_dir"] == str(tmp_path / "state" / "reconforge" / "logs")


def test_config_paths_text_output(tmp_path: Path) -> None:
    result = runner.invoke(app, ["config", "paths"], env=_env(tmp_path))
    assert result.exit_code == 0
    assert "Paths" in result.stdout
    assert "config dir" in result.stdout
    assert "reconforge" in result.stdout


def test_cli_applies_logging_configuration(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "reconforge.log"
    config_file = tmp_path / "config.yml"
    config_file.write_text(
        f"logging:\n  level: WARNING\n  json_logs: true\n  log_file: {log_file}\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["--config", str(config_file), "config", "validate"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 0
    assert log_file.exists()


def test_invalid_configuration_exits_with_usage_code(tmp_path: Path) -> None:
    config_file = tmp_path / "bad.yml"
    config_file.write_text("http:\n  unknown_key: true\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["--config", str(config_file), "config", "validate"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 2
    assert "unknown configuration key" in result.stderr
    assert "error:" in result.stderr


def test_invalid_configuration_json_error(tmp_path: Path) -> None:
    config_file = tmp_path / "bad.yml"
    config_file.write_text("http: nope\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["--config", str(config_file), "--json", "config", "validate"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["ok"] is False
    assert payload["error"]["code"] == "config.invalid"
    assert "must be a mapping" in payload["error"]["message"]


def test_missing_explicit_configuration_file(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yml"
    result = runner.invoke(
        app,
        ["--config", str(missing), "config", "validate"],
        env=_env(tmp_path),
    )
    assert result.exit_code == 2
    assert "does not exist" in result.stderr


def test_doctor_json_reports_healthy_environment(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["--json", "doctor", "--no-tools"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    checks = {check["name"]: check for check in payload["checks"]}
    assert checks["python"]["status"] == "ok"
    assert checks["sqlite"]["status"] == "ok"
    assert checks["dependencies"]["status"] == "ok"
    assert checks["configuration"]["status"] == "ok"
    assert checks["directories"]["status"] == "ok"
    assert "external tools" not in checks
    assert "network" not in checks


def test_doctor_with_invalid_configuration_fails(tmp_path: Path) -> None:
    config_file = tmp_path / "bad.yml"
    config_file.write_text("logging:\n  level: TRACE\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["--config", str(config_file), "--json", "doctor", "--no-tools"],
        env=_env(tmp_path),
    )

    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["ok"] is False
    checks = {check["name"]: check for check in payload["checks"]}
    assert checks["configuration"]["status"] == "fail"
    assert checks["directories"]["status"] == "warn"


def test_doctor_text_output(tmp_path: Path) -> None:
    result = runner.invoke(app, ["doctor", "--no-tools"], env=_env(tmp_path))
    assert result.exit_code == 0
    assert "ReconForge doctor" in result.stdout
    assert "ok" in result.stdout


def test_doctor_network_probe_is_opt_in(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["--json", "doctor", "--no-tools"],
        env=_env(tmp_path),
    )
    payload = json.loads(result.stdout)
    assert "network" not in {check["name"] for check in payload["checks"]}


@pytest.mark.parametrize(
    "args",
    [
        ["config", "validate"],
        ["config", "paths"],
        ["config", "show"],
        ["doctor", "--no-tools"],
    ],
)
def test_commands_have_help_text(args: list[str]) -> None:
    result = runner.invoke(app, [*args, "--help"])
    assert result.exit_code == 0
    assert "Usage:" in result.stdout
