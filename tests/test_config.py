"""Strict typed configuration schema, defaults, loading, and paths."""

from __future__ import annotations

from pathlib import Path

import pytest

from reconforge.config.defaults import (
    DEFAULT_CONFIG,
    ENV_OVERRIDES,
    PATH_ENV_VARS,
    env_overrides,
    parse_bool,
)
from reconforge.config.loader import (
    AppPaths,
    build_paths,
    deep_merge,
    load_config,
    read_workspace_config,
    workspace_config_file,
)
from reconforge.config.schema import (
    AppConfig,
    HttpConfig,
    LoggingConfig,
    PluginsConfig,
    ProviderConfig,
    RateLimitConfig,
    StorageConfig,
    ToolsConfig,
)
from reconforge.core.errors import ConfigError


def test_defaults_are_safe_and_complete() -> None:
    config = DEFAULT_CONFIG
    assert config.version == 1
    assert config.profile == "safe"
    assert config.offline is False
    assert config.http.verify_tls is True
    assert config.http.retries == 2
    assert config.plugins.enabled is False
    assert config.browser.enabled is False
    assert config.providers == {}
    assert config.to_dict()["http"]["verify_tls"] is True


def test_app_config_round_trips_through_mapping() -> None:
    config = AppConfig.from_mapping(
        {
            "profile": "lab",
            "offline": True,
            "http": {"timeout_s": 3.5, "user_agent": "test-agent"},
            "rate_limit": {"global_rps": 4, "per_host_rps": 0.5, "burst": 3},
            "storage": {"data_dir": "reconforge-data", "db_name": "lab.sqlite"},
            "logging": {"level": "debug", "json_logs": True},
            "tools": {"enabled": False, "timeout_s": 60},
            "plugins": {"enabled": True, "allowlist": ["example.plugin"]},
            "browser": {"enabled": True, "timeout_s": 4, "width": 800, "height": 600},
            "providers": {"shodan": {"token_env": "SHODAN_TOKEN", "timeout_s": 5}},
        }
    )
    assert config.profile == "lab"
    assert config.offline is True
    assert config.http.timeout_s == 3.5
    assert config.logging.level == "DEBUG"
    assert config.plugins.allowlist == ("example.plugin",)
    assert config.browser.enabled is True
    assert config.browser.width == 800
    assert isinstance(config.providers["shodan"], ProviderConfig)
    assert config.providers["shodan"].token_env == "SHODAN_TOKEN"
    assert AppConfig.from_mapping(config.to_dict()) == config


@pytest.mark.parametrize(
    "payload",
    [
        {"unknown": True},
        {"http": {"unknown": True}},
        {"http": {"timeout_s": 0}},
        {"http": {"timeout_s": "fast"}},
        {"http": {"max_response_bytes": 1}},
        {"http": {"retries": 99}},
        {"http": {"verify_tls": "perhaps"}},
        {"rate_limit": {"global_rps": 0}},
        {"storage": {"db_name": "../escape.db"}},
        {"storage": {"db_name": "data.txt"}},
        {"logging": {"level": "TRACE"}},
        {"logging": {"json_logs": 1}},
        {"tools": {"timeout_s": 0}},
        {"plugins": {"allowlist": "not-a-list"}},
        {"browser": {"timeout_s": 0}},
        {"browser": {"width": 0}},
        {"browser": {"enabled": 2}},
        {"providers": {"Bad Name": {}}},
        {"providers": {"shodan": {"token_env": "lower-case"}}},
        {"version": 2},
        {"profile": "Not Valid"},
    ],
)
def test_invalid_configuration_is_rejected(payload: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        AppConfig.from_mapping(payload)


def test_non_mapping_config_is_rejected() -> None:
    with pytest.raises(ConfigError):
        AppConfig.from_mapping(["not", "a", "mapping"])


def test_section_defaults_accept_none() -> None:
    assert HttpConfig.from_mapping(None) == HttpConfig()
    assert RateLimitConfig.from_mapping(None) == RateLimitConfig()
    assert StorageConfig.from_mapping(None) == StorageConfig()
    assert LoggingConfig.from_mapping(None) == LoggingConfig()
    assert ToolsConfig.from_mapping(None) == ToolsConfig()
    assert PluginsConfig.from_mapping(None) == PluginsConfig()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("true", True),
        ("TRUE", True),
        ("1", True),
        ("yes", True),
        ("on", True),
        ("false", False),
        ("0", False),
        ("no", False),
        ("off", False),
    ],
)
def test_parse_bool(raw: str, expected: bool) -> None:
    assert parse_bool("TEST_BOOL", raw) is expected


def test_parse_bool_rejects_unknown_values() -> None:
    with pytest.raises(ConfigError):
        parse_bool("TEST_BOOL", "maybe")


def test_env_overrides_are_typed_and_nested() -> None:
    overrides = env_overrides(
        {
            "RECONFORGE_PROFILE": "lab",
            "RECONFORGE_OFFLINE": "yes",
            "RECONFORGE_HTTP_TIMEOUT_S": "7.5",
            "RECONFORGE_HTTP_RETRIES": "4",
            "RECONFORGE_GLOBAL_RPS": "3",
            "RECONFORGE_DB_NAME": "custom.db",
            "RECONFORGE_STORAGE_RETENTION_DAYS": "14",
            "RECONFORGE_LOG_LEVEL": "debug",
            "RECONFORGE_PLUGINS_ENABLED": "true",
            "RECONFORGE_BROWSER_ENABLED": "yes",
            "RECONFORGE_BROWSER_WIDTH": "1024",
            "RECONFORGE_CONFIG": "/ignored/config.yml",
            "RECONFORGE_DATA_DIR": "/ignored/data",
            "RECONFORGE_UNKNOWN": "value",
            "RECONFORGE_HTTP_TIMEOUT_S_EMPTY": " ",
        }
    )
    assert overrides == {
        "profile": "lab",
        "offline": True,
        "http": {"timeout_s": 7.5, "retries": 4},
        "rate_limit": {"global_rps": 3.0},
        "storage": {"db_name": "custom.db", "retention_days": 14},
        "logging": {"level": "debug"},
        "plugins": {"enabled": True},
        "browser": {"enabled": True, "width": 1024},
    }
    assert "RECONFORGE_CONFIG" in PATH_ENV_VARS
    assert "RECONFORGE_DATA_DIR" in PATH_ENV_VARS
    assert "RECONFORGE_PROFILE" in ENV_OVERRIDES


def test_env_overrides_ignore_empty_and_reject_bad_values() -> None:
    assert env_overrides({"RECONFORGE_HTTP_TIMEOUT_S": "  "}) == {}
    with pytest.raises(ConfigError):
        env_overrides({"RECONFORGE_HTTP_TIMEOUT_S": "soon"})
    with pytest.raises(ConfigError):
        env_overrides({"RECONFORGE_PLUGINS_ENABLED": "maybe"})


def test_storage_retention_days_validation_and_round_trip() -> None:
    config = AppConfig.from_mapping({"storage": {"retention_days": 30}})
    assert config.storage.retention_days == 30
    assert config.to_dict()["storage"]["retention_days"] == 30

    assert (
        AppConfig.from_mapping({"storage": {"retention_days": None}}).storage.retention_days is None
    )
    for invalid in (0, -1, 3651, True, "30", 2.5):
        with pytest.raises(ConfigError):
            AppConfig.from_mapping({"storage": {"retention_days": invalid}})


def test_deep_merge_does_not_mutate_inputs() -> None:
    base = {"a": {"b": 1, "c": 2}, "d": 3}
    override = {"a": {"c": 4}, "e": 5}
    merged = deep_merge(base, override)
    assert merged == {"a": {"b": 1, "c": 4}, "d": 3, "e": 5}
    assert base == {"a": {"b": 1, "c": 2}, "d": 3}
    assert override == {"a": {"c": 4}, "e": 5}


def test_build_paths_uses_xdg_and_environment(tmp_path: Path) -> None:
    env = {
        "HOME": str(tmp_path / "home"),
        "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "XDG_STATE_HOME": str(tmp_path / "state"),
    }
    config = AppConfig.from_mapping({"storage": {"data_dir": str(tmp_path / "custom-data")}})
    paths = build_paths(config, env)

    assert paths.config_dir == tmp_path / "cfg" / "reconforge"
    assert paths.config_file == paths.config_dir / "config.yml"
    assert paths.data_dir == tmp_path / "custom-data"
    assert paths.db_path == paths.data_dir / "reconforge.db"
    assert paths.cache_dir == tmp_path / "cache" / "reconforge"
    assert paths.state_dir == tmp_path / "state" / "reconforge"
    assert paths.log_dir == paths.state_dir / "logs"

    env_with_overrides = {
        **env,
        "RECONFORGE_CONFIG": str(tmp_path / "explicit.yml"),
        "RECONFORGE_DATA_DIR": str(tmp_path / "env-data"),
    }
    overridden = build_paths(config, env_with_overrides)
    assert overridden.config_file == tmp_path / "explicit.yml"
    assert overridden.data_dir == tmp_path / "env-data"
    assert overridden.db_path == overridden.data_dir / "reconforge.db"


def test_build_paths_falls_back_to_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    paths = build_paths(AppConfig(), {})
    assert paths.config_dir == tmp_path / "home" / ".config" / "reconforge"
    assert paths.data_dir == tmp_path / "home" / ".local" / "share" / "reconforge"
    assert paths.cache_dir == tmp_path / "home" / ".cache" / "reconforge"
    assert paths.state_dir == tmp_path / "home" / ".local" / "state" / "reconforge"


def test_ensure_directories_creates_private_directories(tmp_path: Path) -> None:
    paths = AppPaths(
        config_dir=tmp_path / "config",
        config_file=tmp_path / "config" / "config.yml",
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "reconforge.db",
        cache_dir=tmp_path / "cache",
        state_dir=tmp_path / "state",
        log_dir=tmp_path / "state" / "logs",
    )
    paths.ensure_directories()
    for directory in (
        paths.config_dir,
        paths.data_dir,
        paths.cache_dir,
        paths.state_dir,
        paths.log_dir,
    ):
        assert directory.is_dir()


def test_load_config_precedence(tmp_path: Path) -> None:
    config_file = tmp_path / "config.yml"
    config_file.write_text("profile: safe\nhttp:\n  timeout_s: 5\n  retries: 1\n", encoding="utf-8")
    env = {
        "RECONFORGE_CONFIG": str(config_file),
        "RECONFORGE_PROFILE": "lab",
        "RECONFORGE_HTTP_TIMEOUT_S": "7",
        "XDG_DATA_HOME": str(tmp_path / "data"),
    }
    loaded = load_config(
        env=env,
        cli_overrides={"http": {"timeout_s": 9}, "profile": None, "offline": True},
    )

    assert loaded.config.profile == "lab"
    assert loaded.config.http.timeout_s == 9.0
    assert loaded.config.http.retries == 1
    assert loaded.config.offline is True
    assert loaded.sources == ("defaults", str(config_file), "environment", "cli")
    assert loaded.paths.data_dir == tmp_path / "data" / "reconforge"


def test_load_config_without_file_uses_defaults(tmp_path: Path) -> None:
    loaded = load_config(env={"XDG_CONFIG_HOME": str(tmp_path / "cfg")})
    assert loaded.config == AppConfig()
    assert loaded.sources == ("defaults",)
    assert loaded.paths.config_file == tmp_path / "cfg" / "reconforge" / "config.yml"


def test_load_config_rejects_missing_explicit_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yml", env={})


def test_load_config_rejects_invalid_yaml_and_non_mapping(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.yml"
    invalid.write_text("http: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(invalid, env={})

    listing = tmp_path / "list.yml"
    listing.write_text("- one\n- two\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(listing, env={})


def test_load_config_treats_empty_file_as_defaults(tmp_path: Path) -> None:
    empty = tmp_path / "empty.yml"
    empty.write_text("", encoding="utf-8")
    loaded = load_config(empty, env={})
    assert loaded.config == AppConfig()
    assert loaded.sources == ("defaults", str(empty))


def test_workspace_config_layer_sits_below_environment_and_cli() -> None:
    workspace = {"profile": "workspace-profile", "http": {"timeout_s": 4.0}}

    loaded = load_config(env={}, workspace_config=workspace)
    assert loaded.config.profile == "workspace-profile"
    assert loaded.config.http.timeout_s == 4.0
    assert loaded.sources == ("defaults", "workspace")

    with_env = load_config(env={"RECONFORGE_PROFILE": "env-profile"}, workspace_config=workspace)
    assert with_env.config.profile == "env-profile"
    assert with_env.sources == ("defaults", "workspace", "environment")

    with_cli = load_config(
        env={"RECONFORGE_PROFILE": "env-profile"},
        workspace_config=workspace,
        cli_overrides={"profile": "cli-profile"},
    )
    assert with_cli.config.profile == "cli-profile"
    assert with_cli.sources == ("defaults", "workspace", "environment", "cli")


def test_read_workspace_config_returns_config_block(tmp_path: Path) -> None:
    path = tmp_path / "workspace.yml"
    path.write_text(
        "version: 1\n"
        "name: Acme\n"
        "config:\n"
        "  profile: lab\n"
        "  providers:\n"
        "    shodan:\n"
        "      token_env: SHODAN_TOKEN\n",
        encoding="utf-8",
    )

    config = read_workspace_config(path)
    assert config["profile"] == "lab"
    assert config["providers"]["shodan"]["token_env"] == "SHODAN_TOKEN"


def test_read_workspace_config_validates_shape(tmp_path: Path) -> None:
    wrong_version = tmp_path / "v2.yml"
    wrong_version.write_text("version: 2\nconfig: {}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unsupported workspace document version"):
        read_workspace_config(wrong_version)

    not_mapping = tmp_path / "bad.yml"
    not_mapping.write_text("version: 1\nconfig: [one]\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="workspace config must be a mapping"):
        read_workspace_config(not_mapping)

    empty = tmp_path / "empty.yml"
    empty.write_text("version: 1\n", encoding="utf-8")
    assert read_workspace_config(empty) == {}


def test_workspace_config_file_location(tmp_path: Path) -> None:
    paths = build_paths(AppConfig(), {"XDG_DATA_HOME": str(tmp_path / "data")})
    assert workspace_config_file(paths, "acme") == (
        tmp_path / "data" / "reconforge" / "workspaces" / "acme" / "workspace.yml"
    )
