"""Smoke checks for bundled packaging documentation and completion assets."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_man_page_documents_commands_and_packaging_assets_exist() -> None:
    man = ROOT / "packaging" / "man" / "reconforge.1"
    text = man.read_text(encoding="utf-8")
    normalized = text.replace("\\-", "-")
    assert ".TH RECONFORGE 1" in text
    for command in ("version", "doctor", "config", "workspace", "scan", "report"):
        assert f".B {command}" in normalized
    for option in ("--json", "--offline", "--authorized", "--allow-plugin", "--confirm"):
        assert option in normalized
    assert (ROOT / "docs" / "PLUGINS.md").is_file()
    assert (ROOT / "docs" / "PACKAGING.md").is_file()
    assert (ROOT / "MANIFEST.in").is_file()


def test_shell_completions_cover_top_level_surface() -> None:
    completions = ROOT / "packaging" / "completions"
    files = {
        "bash": completions / "reconforge.bash",
        "zsh": completions / "reconforge.zsh",
        "fish": completions / "reconforge.fish",
    }
    for shell, path in files.items():
        assert path.is_file(), shell
        text = path.read_text(encoding="utf-8")
        assert text.strip(), shell
        for token in ("scan", "workspace", "report", "doctor"):
            assert token in text, (shell, token)
    assert files["bash"].read_text(encoding="utf-8").startswith("# bash completion")
    assert files["zsh"].read_text(encoding="utf-8").startswith("#compdef reconforge")
    assert "complete -c reconforge" in files["fish"].read_text(encoding="utf-8")


def test_bash_completion_has_valid_syntax() -> None:
    bash = shutil.which("bash")
    if bash is None:
        return
    script = ROOT / "packaging" / "completions" / "reconforge.bash"
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [bash, "-n", str(script)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
