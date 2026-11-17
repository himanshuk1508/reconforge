"""Fuzzing and content-discovery tests: candidate safety and soft-404 filtering."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.fuzz._shared import (
    classify_backup,
    expand_candidates,
    normalize_extensions,
    normalize_path,
    normalize_suffixes,
)
from reconforge.modules.fuzz.backups import (
    BackupConfig,
    FuzzBackupsModule,
    backup_candidates,
)
from reconforge.modules.fuzz.discovery import DiscoveryConfig, FuzzDiscoveryModule
from reconforge.net.client import HttpResult, ScopedHttpClient
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope


class FakeHttp:
    """Returns configured responses for exact URLs, or a default response."""

    def __init__(
        self,
        routes: dict[str, tuple[int, bytes]] | None = None,
        default: tuple[int, bytes] = (200, b"page not found"),
        *,
        fail_all: bool = False,
    ) -> None:
        self.routes = routes or {}
        self.default = default
        self.fail_all = fail_all
        self.calls: list[tuple[str, str, int | None]] = []

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        max_redirects: int | None = None,
    ) -> HttpResult:
        self.calls.append((method, url, max_redirects))
        if self.fail_all:
            raise NetworkError("simulated failure")
        status_code, body = self.routes.get(url, self.default)
        return HttpResult(
            url=url,
            status_code=status_code,
            headers={"content-type": "text/html"},
            content=body,
        )


def _context(
    http: FakeHttp,
    *,
    target: str = "example.com",
    known_assets: tuple[Asset, ...] = (),
    methods: tuple[str, ...] = ("GET",),
) -> ExecutionContext:
    guard, resolver = make_guard(
        make_scope(domains=("example.com",), methods=methods),
        {"example.com": ["93.184.216.34"]},
    )
    return ExecutionContext(
        config=AppConfig(rate_limit=RateLimitConfig(global_rps=1000, per_host_rps=1000, burst=50)),
        scope=guard,
        http=cast(ScopedHttpClient, http),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.fuzz"),
        target=target,
        known_assets=known_assets,
    )


def _wordlist(tmp_path: Path, *words: str) -> str:
    path = tmp_path / "paths.txt"
    path.write_text("\n".join(words) + "\n", encoding="utf-8")
    return str(path)


async def test_discovery_filters_soft_404_and_reports_real_hit(tmp_path: Path) -> None:
    http = FakeHttp(
        routes={"https://example.com/admin": (200, b"<h1>Admin dashboard</h1>")},
        default=(200, b"<h1>Page not found</h1>"),
    )
    seed = Asset.create(AssetKind.URL, "https://example.com/")

    result = await FuzzDiscoveryModule().run(
        _context(http, known_assets=(seed,)),
        DiscoveryConfig(
            wordlist=_wordlist(tmp_path, "admin", "login"),
            include_bundled=False,
            max_candidates=2,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert [asset.value for asset in result.assets] == ["https://example.com/admin"]
    assert result.assets[0].attributes["status_code"] == 200
    assert result.assets[0].attributes["soft_404"] is False
    assert result.metrics["discovered"] == 1
    assert result.metrics["soft_404"] == 1
    assert result.metrics["baseline_requests"] == 2
    assert any("soft-404" in note for note in result.notes)


async def test_discovery_reports_forbidden_and_counts_not_found(tmp_path: Path) -> None:
    http = FakeHttp(
        routes={"https://example.com/admin": (403, b"forbidden")},
        default=(404, b"not found"),
    )
    seed = Asset.create(AssetKind.URL, "https://example.com/")

    result = await FuzzDiscoveryModule().run(
        _context(http, known_assets=(seed,)),
        DiscoveryConfig(
            wordlist=_wordlist(tmp_path, "admin", "login"),
            include_bundled=False,
            max_candidates=2,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert [asset.value for asset in result.assets] == ["https://example.com/admin"]
    assert result.assets[0].attributes["status_code"] == 403
    assert result.metrics["not_found"] == 1
    assert result.metrics["soft_404"] == 0


async def test_discovery_seeds_from_url_asset_directory(tmp_path: Path) -> None:
    http = FakeHttp(
        routes={"https://example.com/app/admin": (200, b"<h1>Admin</h1>")},
        default=(404, b"not found"),
    )
    seed = Asset.create(AssetKind.URL, "https://example.com/app/page")

    result = await FuzzDiscoveryModule().run(
        _context(http, known_assets=(seed,)),
        DiscoveryConfig(
            wordlist=_wordlist(tmp_path, "admin"),
            include_bundled=False,
            max_candidates=1,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert [asset.value for asset in result.assets] == ["https://example.com/app/admin"]
    assert result.metrics["discovered"] == 1


async def test_discovery_falls_back_to_target_root_without_assets(tmp_path: Path) -> None:
    http = FakeHttp(
        routes={"https://example.com/admin": (200, b"<h1>Admin</h1>")},
        default=(404, b"not found"),
    )

    result = await FuzzDiscoveryModule().run(
        _context(http),
        DiscoveryConfig(
            wordlist=_wordlist(tmp_path, "admin"),
            include_bundled=False,
            max_candidates=1,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert [asset.value for asset in result.assets] == ["https://example.com/admin"]
    assert any("fuzzing the target root" in note for note in result.notes)


async def test_discovery_requires_get_in_scope(tmp_path: Path) -> None:
    result = await FuzzDiscoveryModule().run(
        _context(FakeHttp(), methods=("HEAD",)),
        DiscoveryConfig(wordlist=_wordlist(tmp_path, "admin"), include_bundled=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "GET" in (result.notes[0] if result.notes else "")


async def test_discovery_skips_when_no_baseline_is_available(tmp_path: Path) -> None:
    result = await FuzzDiscoveryModule().run(
        _context(FakeHttp(fail_all=True)),
        DiscoveryConfig(
            wordlist=_wordlist(tmp_path, "admin"),
            include_bundled=False,
            baseline_samples=2,
            max_seeds=1,
        ),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


async def test_discovery_marks_truncated_candidate_generation(tmp_path: Path) -> None:
    http = FakeHttp(default=(404, b"not found"))

    result = await FuzzDiscoveryModule().run(
        _context(http),
        DiscoveryConfig(
            wordlist=_wordlist(tmp_path, "admin"),
            include_bundled=False,
            extensions=("php", "bak"),
            max_candidates=2,
            max_seeds=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.metrics["candidates"] == 2
    assert result.metrics["truncated"] == 1.0
    assert any("configured limit" in note for note in result.notes)


async def test_backup_discovery_finds_sibling_and_root_names(tmp_path: Path) -> None:
    http = FakeHttp(
        routes={
            "https://example.com/app/index.php.bak": (200, b"PK\x03\x04zipdata"),
            "https://example.com/archive.zip": (200, b"PK\x03\x04zipdata2"),
        },
        default=(200, b"<h1>Page not found</h1>"),
    )
    source = Asset.create(AssetKind.URL, "https://example.com/app/index.php")

    result = await FuzzBackupsModule().run(
        _context(http, known_assets=(source,)),
        BackupConfig(
            wordlist=_wordlist(tmp_path, "archive.zip"),
            include_bundled=False,
            suffixes=(".bak",),
            max_candidates=10,
            max_sources=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert {asset.value for asset in result.assets} == {
        "https://example.com/app/index.php.bak",
        "https://example.com/archive.zip",
    }
    by_url = {asset.value: asset for asset in result.assets}
    assert by_url["https://example.com/app/index.php.bak"].attributes["content_kind"] == "zip"
    assert (
        by_url["https://example.com/app/index.php.bak"].attributes["candidate"] == "index.php.bak"
    )
    assert result.metrics["discovered"] == 2
    assert result.metrics["soft_404"] >= 1
    assert any("in-scope URL asset" in note for note in result.notes)


async def test_backup_discovery_falls_back_to_target_root(tmp_path: Path) -> None:
    http = FakeHttp(
        routes={"https://example.com/backup.zip": (200, b"PK\x03\x04zipdata")},
        default=(404, b"not found"),
    )

    result = await FuzzBackupsModule().run(
        _context(http),
        BackupConfig(
            wordlist=_wordlist(tmp_path, "backup.zip"),
            include_bundled=False,
            max_candidates=5,
            max_sources=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert [asset.value for asset in result.assets] == ["https://example.com/backup.zip"]
    assert any("target root" in note for note in result.notes)


async def test_backup_discovery_requires_get_in_scope(tmp_path: Path) -> None:
    result = await FuzzBackupsModule().run(
        _context(FakeHttp(), methods=("HEAD",)),
        BackupConfig(wordlist=_wordlist(tmp_path, "backup.zip"), include_bundled=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "GET" in (result.notes[0] if result.notes else "")


async def test_backup_discovery_skips_without_a_baseline(tmp_path: Path) -> None:
    result = await FuzzBackupsModule().run(
        _context(FakeHttp(fail_all=True)),
        BackupConfig(
            wordlist=_wordlist(tmp_path, "backup.zip"),
            include_bundled=False,
            baseline_samples=2,
            max_sources=1,
        ),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert "baseline" in (result.notes[0] if result.notes else "")


async def test_backup_discovery_marks_truncated_generation(tmp_path: Path) -> None:
    http = FakeHttp(default=(404, b"not found"))
    source = Asset.create(AssetKind.URL, "https://example.com/app/index.php")

    result = await FuzzBackupsModule().run(
        _context(http, known_assets=(source,)),
        BackupConfig(
            wordlist=_wordlist(tmp_path, "archive.zip"),
            include_bundled=False,
            suffixes=(".bak", ".old"),
            max_candidates=2,
            max_sources=1,
            baseline_samples=2,
            concurrency=1,
        ),
    )

    assert result.metrics["candidates"] == 2
    assert result.metrics["truncated"] == 1.0
    assert any("configured limit" in note for note in result.notes)


def test_backup_candidate_generation_is_bounded_and_deduplicated() -> None:
    sources = ("https://example.com/app/index.php",)
    words = ("backup.zip",)
    suffixes = (".bak", "~")

    candidates, truncated = backup_candidates(sources, words, suffixes, 20)

    assert candidates == (
        ("https://example.com/app/", "index.php.bak"),
        ("https://example.com/app/", "index.bak"),
        ("https://example.com/app/", "index.php~"),
        ("https://example.com/app/", "index~"),
        ("https://example.com/", "backup.zip"),
        ("https://example.com/app/", "backup.zip"),
    )
    assert truncated is False
    assert backup_candidates(sources, words, suffixes, 1) == (
        (("https://example.com/app/", "index.php.bak"),),
        True,
    )


def test_backup_suffix_normalization() -> None:
    assert normalize_suffixes(["bak", ".BAK", "~", ".tar.gz"]) == (".bak", "~", ".tar.gz")
    with pytest.raises(ValueError, match="invalid suffix"):
        normalize_suffixes(["bad/suffix"])
    with pytest.raises(ValueError, match="at most 12"):
        normalize_suffixes([f"s{index}" for index in range(13)])


def test_backup_content_classification() -> None:
    assert classify_backup(b"PK\x03\x04zip", "application/octet-stream") == "zip"
    assert classify_backup(b"\x1f\x8bgzip", "application/octet-stream") == "gzip"
    assert classify_backup(b"\x00" * 257 + b"ustar\x00", "application/octet-stream") == "tar"
    assert classify_backup(b"<?php echo 1;", "text/plain") == "php"
    assert classify_backup(b"CREATE TABLE users (id int);", "text/plain") == "sql"
    assert classify_backup(b"APP_KEY=abc\nDB_HOST=db", "text/plain") == "env"
    assert classify_backup(b"<html><body>hi</body></html>", "text/html") == "html"
    assert classify_backup(b"\x00\x01\x02", "application/octet-stream") == "binary"


def test_backup_config_bounds() -> None:
    assert BackupConfig(suffixes=("bak", "~")).suffixes == (".bak", "~")
    with pytest.raises(ValueError, match="either"):
        BackupConfig(include_bundled=False)
    with pytest.raises(ValueError, match="max_candidates"):
        BackupConfig(max_candidates=0)
    with pytest.raises(ValueError, match="max_sources"):
        BackupConfig(max_sources=0)
    with pytest.raises(ValueError, match="concurrency"):
        BackupConfig(concurrency=0)
    with pytest.raises(ValueError, match="baseline_samples"):
        BackupConfig(baseline_samples=1)
    with pytest.raises(ValueError, match="similarity_threshold"):
        BackupConfig(similarity_threshold=0.4)
    with pytest.raises(ValueError, match="max_redirects"):
        BackupConfig(max_redirects=6)
    with pytest.raises(ValueError, match="max_body_bytes"):
        BackupConfig(max_body_bytes=1024)


def test_path_normalization_rejects_unsafe_entries() -> None:
    assert normalize_path("/admin/login/") == "admin/login"
    assert normalize_path("a//b") == "a/b"
    assert normalize_path("../etc/passwd") is None
    assert normalize_path("bad path") is None
    assert normalize_path("x?y") is None
    assert normalize_path("#comment") is None
    assert normalize_path("") is None


def test_candidate_expansion_applies_extensions_and_caps() -> None:
    assert expand_candidates(("admin",), ("php", "bak"), 10) == (
        ("admin", "admin.php", "admin.bak"),
        False,
    )
    assert expand_candidates(("admin",), ("php",), 2) == (("admin", "admin.php"), False)
    assert expand_candidates(("admin",), ("php", "bak"), 1) == (("admin",), True)


def test_extension_normalization() -> None:
    assert normalize_extensions([".PHP", "php", "bak"]) == ("php", "bak")
    with pytest.raises(ValueError, match="invalid extension"):
        normalize_extensions(["bad ext"])
    with pytest.raises(ValueError, match="at most 10"):
        normalize_extensions([f"e{index}" for index in range(11)])


def test_discovery_config_bounds(tmp_path: Path) -> None:
    assert DiscoveryConfig(extensions=(".PHP", "php")).extensions == ("php",)
    with pytest.raises(ValueError, match="either"):
        DiscoveryConfig(include_bundled=False)
    with pytest.raises(ValueError, match="max_candidates"):
        DiscoveryConfig(max_candidates=0)
    with pytest.raises(ValueError, match="max_seeds"):
        DiscoveryConfig(max_seeds=0)
    with pytest.raises(ValueError, match="concurrency"):
        DiscoveryConfig(concurrency=0)
    with pytest.raises(ValueError, match="baseline_samples"):
        DiscoveryConfig(baseline_samples=1)
    with pytest.raises(ValueError, match="similarity_threshold"):
        DiscoveryConfig(similarity_threshold=0.4)
    with pytest.raises(ValueError, match="max_redirects"):
        DiscoveryConfig(max_redirects=6)
    with pytest.raises(ValueError, match="max_body_bytes"):
        DiscoveryConfig(max_body_bytes=1024)
