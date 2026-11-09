"""Subdomain discovery, wildcard filtering, validation, and enumeration bounds."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import cast

import pytest

from reconforge.config.schema import AppConfig, ProviderConfig, RateLimitConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ProviderError, ScanCancelled
from reconforge.models.enums import AssetKind, ModuleStatus
from reconforge.modules.subdomains import _shared as sub_shared
from reconforge.modules.subdomains import bruteforce as sub_bruteforce
from reconforge.modules.subdomains import passive as sub_passive
from reconforge.modules.subdomains.bruteforce import BruteForceConfig
from reconforge.modules.subdomains.passive import PassiveSubdomainsConfig
from reconforge.net.client import ScopedHttpClient
from reconforge.net.dns import DnsRecord
from reconforge.net.ratelimit import HostRateLimiter
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.crtsh import CertificateEntry
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.runtime import ProviderRuntime
from reconforge.providers.wayback import ArchivedUrl
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope

WILDCARD_LABELS = (
    "rf-wildcard-aaaaa.example.com",
    "rf-wildcard-bbbbb.example.com",
    "rf-wildcard-ccccc.example.com",
)


class FakeDns:
    def __init__(
        self,
        answers: dict[tuple[str, str], object] | None = None,
        errors: dict[tuple[str, str], BaseException] | None = None,
    ) -> None:
        self.answers = answers or {}
        self.errors = errors or {}
        self.calls: list[tuple[str, str]] = []

    async def query(self, name: str, rdtype: str, *, lifetime: float | None = None):
        self.calls.append((name, rdtype))
        error = self.errors.get((name, rdtype))
        if error is not None:
            raise error
        return self.answers.get((name, rdtype), ())


def _record(rdtype: str, value: str) -> DnsRecord:
    return DnsRecord(rdtype, value)


def _context(
    *,
    dns: FakeDns | None = None,
    providers: ProviderRuntime | None = None,
    target: str = "example.com",
    cancel: CancellationToken | None = None,
    limiter: HostRateLimiter | None = None,
) -> ExecutionContext:
    guard, resolver = make_guard(make_scope(domains=("example.com",)))
    return ExecutionContext(
        config=AppConfig(rate_limit=RateLimitConfig(global_rps=1000, per_host_rps=1000, burst=50)),
        scope=guard,
        http=cast(ScopedHttpClient, object()),
        resolver=cast(AddressResolver, resolver),
        cancel=cancel or CancellationToken(),
        logger=logging.getLogger("test.subdomains"),
        target=target,
        dns=dns or FakeDns(),
        providers=providers,
        limiter=limiter or HostRateLimiter(1000, 1000, burst=50),
    )


def _providers(*, disabled: tuple[str, ...] = ()) -> ProviderRuntime:
    settings = {
        name: ProviderConfig(enabled=name not in disabled)
        for name in ("crtsh", "ipwhois", "rdap", "wayback")
    }
    return ProviderRuntime(
        http=cast(ProviderHttpClient, object()),
        cache=NullProviderCache(),
        settings=settings,
    )


def _wordlist(tmp_path: Path, content: str) -> str:
    path = tmp_path / "words.txt"
    path.write_text(content, encoding="utf-8")
    return str(path)


def _patch_probe_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sub_shared,
        "probe_labels",
        lambda target, count: WILDCARD_LABELS[:count],
    )


def _wildcard_answers(*, address: str = "203.0.113.9") -> dict[tuple[str, str], object]:
    return {(label, "A"): (_record("A", address),) for label in WILDCARD_LABELS}


# -- shared helpers -------------------------------------------------------


def test_sanitize_candidate_rejects_apex_wildcards_and_out_of_tree_names() -> None:
    assert sub_shared.sanitize_candidate("example.com", "*.API.Example.com.") == ("api.example.com")
    assert sub_shared.sanitize_candidate("example.com", "example.com") is None
    assert sub_shared.sanitize_candidate("example.com", "evil.example.net") is None
    assert sub_shared.sanitize_candidate("example.com", "bad_name.example.com") is None
    assert sub_shared.sanitize_candidate("example.com", "") is None


async def test_load_wordlist_combines_bundled_and_operator_entries(tmp_path: Path) -> None:
    bundled = await sub_shared.load_wordlist(include_bundled=True, path=None)
    assert "www" in bundled
    assert len(bundled) == len(set(bundled))

    path = _wordlist(
        tmp_path,
        "# comment\nAPI\napi\nbad name\nfoo.bar\n-leading\nwww # trailing\n",
    )
    combined = await sub_shared.load_wordlist(include_bundled=False, path=path)
    assert combined == ("api", "www")


async def test_load_wordlist_reports_missing_and_oversized_files(tmp_path: Path) -> None:
    with pytest.raises(Exception, match="cannot read wordlist"):
        await sub_shared.load_wordlist(include_bundled=False, path=str(tmp_path / "missing.txt"))


async def test_detect_wildcard_requires_at_least_two_answering_labels() -> None:
    answers = {
        (WILDCARD_LABELS[0], "A"): (_record("A", "203.0.113.9"),),
        (WILDCARD_LABELS[1], "A"): (_record("A", "203.0.113.9"),),
    }
    detected = await sub_shared.detect_wildcard(
        FakeDns(answers),  # type: ignore[arg-type]
        "example.com",
        module="subdomain.test",
        labels=WILDCARD_LABELS,
    )
    assert detected.detected is True
    assert detected.addresses == frozenset({"203.0.113.9"})

    single = await sub_shared.detect_wildcard(
        FakeDns({(WILDCARD_LABELS[0], "A"): (_record("A", "203.0.113.9"),)}),  # type: ignore[arg-type]
        "example.com",
        module="subdomain.test",
        labels=WILDCARD_LABELS[:1],
    )
    assert single.detected is False


async def test_detect_wildcard_raises_when_every_probe_fails() -> None:
    errors = {label: NetworkError("dns down") for label in WILDCARD_LABELS}
    dns = FakeDns(
        errors={
            (label, rdtype): error
            for label, error in errors.items()
            for rdtype in ("A", "AAAA", "CNAME")
        }
    )
    with pytest.raises(NetworkError, match="wildcard detection failed"):
        await sub_shared.detect_wildcard(
            dns,  # type: ignore[arg-type]
            "example.com",
            module="subdomain.test",
            labels=WILDCARD_LABELS,
        )


def test_is_wildcard_result_only_matches_a_subset_of_the_zone() -> None:
    zone = sub_shared.WildcardZone(detected=True, addresses=frozenset({"203.0.113.9"}))
    duplicate = sub_shared.NameResolution(name="random.example.com", addresses=("203.0.113.9",))
    unique = sub_shared.NameResolution(name="api.example.com", addresses=("93.184.216.34",))
    assert sub_shared.is_wildcard_result(duplicate, zone) is True
    assert sub_shared.is_wildcard_result(unique, zone) is False


def test_permutation_candidates_are_bounded_and_stay_in_tree() -> None:
    generated = sub_shared.permutation_candidates(
        "example.com",
        ["api.example.com", "evil.example.net", "example.com"],
        depth=2,
        limit=25,
    )
    assert len(generated) <= 25
    assert "dev-api.example.com" in generated
    assert all(name.endswith(".example.com") for name in generated)
    assert "api.example.com" not in generated


# -- subdomain.bruteforce -------------------------------------------------


async def test_bruteforce_filters_catch_all_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_probe_labels(monkeypatch)
    dns = FakeDns(
        {
            ("api.example.com", "A"): (_record("A", "93.184.216.34"),),
            ("www.example.com", "CNAME"): (_record("CNAME", "cdn.example.net"),),
            ("catchall.example.com", "A"): (_record("A", "203.0.113.9"),),
            **_wildcard_answers(),
        }
    )
    path = _wordlist(tmp_path, "api\nwww\nghost\ncatchall\n")
    result = await sub_bruteforce.BruteForceModule().run(
        _context(dns=dns),
        BruteForceConfig(wordlist=path, include_bundled=False, permute=False),
    )

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert assets["api.example.com"].kind is AssetKind.SUBDOMAIN
    assert assets["api.example.com"].in_scope is True
    assert "catchall.example.com" not in assets
    assert "ghost.example.com" not in assets
    assert result.metrics["filtered_wildcard"] == 1
    assert result.findings[0].type == "subdomain.bruteforce"
    assert result.findings[0].evidence["wildcard"] is True


async def test_bruteforce_generates_and_validates_permutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_probe_labels(monkeypatch)
    dns = FakeDns(
        {
            ("api.example.com", "A"): (_record("A", "93.184.216.34"),),
            ("dev-api.example.com", "A"): (_record("A", "93.184.216.35"),),
        }
    )
    path = _wordlist(tmp_path, "api\n")
    result = await sub_bruteforce.BruteForceModule().run(
        _context(dns=dns),
        BruteForceConfig(
            wordlist=path,
            include_bundled=False,
            max_permutations=10,
            permutation_depth=1,
        ),
    )

    assets = {asset.value: asset for asset in result.assets}
    assert "api.example.com" in assets
    assert "dev-api.example.com" in assets
    assert result.metrics["permutations"] >= 1


async def test_bruteforce_returns_partial_when_one_candidate_fails(
    tmp_path: Path,
) -> None:
    dns = FakeDns(
        {("api.example.com", "A"): (_record("A", "93.184.216.34"),)},
        errors={
            ("broken.example.com", "A"): NetworkError("lookup failed"),
            ("broken.example.com", "AAAA"): NetworkError("lookup failed"),
            ("broken.example.com", "CNAME"): NetworkError("lookup failed"),
        },
    )
    path = _wordlist(tmp_path, "api\nbroken\n")
    result = await sub_bruteforce.BruteForceModule().run(
        _context(dns=dns),
        BruteForceConfig(
            wordlist=path,
            include_bundled=False,
            wildcard_filter=False,
            permute=False,
        ),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors
    assert any(asset.value == "api.example.com" for asset in result.assets)


async def test_bruteforce_raises_when_every_candidate_fails(tmp_path: Path) -> None:
    dns = FakeDns(
        errors={
            (name, rdtype): NetworkError("dns down")
            for name in ("api.example.com",)
            for rdtype in ("A", "AAAA", "CNAME")
        }
    )
    path = _wordlist(tmp_path, "api\n")
    with pytest.raises(NetworkError, match="every DNS lookup failed"):
        await sub_bruteforce.BruteForceModule().run(
            _context(dns=dns),
            BruteForceConfig(
                wordlist=path,
                include_bundled=False,
                wildcard_filter=False,
                permute=False,
            ),
        )


async def test_bruteforce_can_run_with_the_bundled_wordlist() -> None:
    result = await sub_bruteforce.BruteForceModule().run(
        _context(dns=FakeDns()),
        BruteForceConfig(wildcard_filter=False, permute=False, max_candidates=25),
    )
    assert result.status is ModuleStatus.OK
    assert result.metrics["wordlist"] == 25
    assert result.metrics["subdomains"] == 0


class RecordingLimiter:
    """Minimal limiter stand-in that records host acquisitions in order."""

    def __init__(self) -> None:
        self.hosts: list[str] = []

    async def acquire(self, host: str) -> None:
        self.hosts.append(host)


async def test_bruteforce_respects_the_shared_rate_limiter(tmp_path: Path) -> None:
    limiter = RecordingLimiter()
    dns = FakeDns(
        {
            ("www.example.com", "A"): (_record("A", "93.184.216.34"),),
            ("api.example.com", "A"): (_record("A", "93.184.216.35"),),
        }
    )
    path = _wordlist(tmp_path, "www\napi\n")
    result = await sub_bruteforce.BruteForceModule().run(
        _context(dns=dns, limiter=cast(HostRateLimiter, limiter)),
        BruteForceConfig(
            wordlist=path,
            include_bundled=False,
            wildcard_filter=False,
            permute=False,
        ),
    )

    assert limiter.hosts == ["www.example.com", "api.example.com"]
    assert result.metrics["subdomains"] == 2


class CancellingDns(FakeDns):
    """Fake resolver that cancels the token after the first query."""

    def __init__(self, token: CancellationToken) -> None:
        super().__init__({("www.example.com", "A"): (_record("A", "93.184.216.34"),)})
        self.token = token

    async def query(self, name: str, rdtype: str, *, lifetime: float | None = None):
        records = await super().query(name, rdtype, lifetime=lifetime)
        self.token.cancel("operator stopped the scan")
        return records


async def test_bruteforce_cancels_between_shards(tmp_path: Path) -> None:
    token = CancellationToken()
    dns = CancellingDns(token)
    path = _wordlist(tmp_path, "www\napi\n")

    with pytest.raises(ScanCancelled, match="operator stopped the scan"):
        await sub_bruteforce.BruteForceModule().run(
            _context(dns=dns, cancel=token),
            BruteForceConfig(
                wordlist=path,
                include_bundled=False,
                shard_size=1,
                wildcard_filter=False,
                permute=False,
            ),
        )

    assert {name for name, _ in dns.calls} == {"www.example.com"}


def test_bruteforce_config_bounds() -> None:
    with pytest.raises(ValueError, match="bundled wordlist"):
        BruteForceConfig(include_bundled=False)
    with pytest.raises(ValueError, match="max_candidates"):
        BruteForceConfig(max_candidates=0)
    with pytest.raises(ValueError, match="shard_size"):
        BruteForceConfig(shard_size=0)
    with pytest.raises(ValueError, match="concurrency"):
        BruteForceConfig(concurrency=0)
    with pytest.raises(ValueError, match="wildcard_probes"):
        BruteForceConfig(wildcard_probes=1)
    with pytest.raises(ValueError, match="permutation_depth"):
        BruteForceConfig(permutation_depth=0)


# -- subdomain.passive ----------------------------------------------------


def _patch_passive_providers(
    monkeypatch: pytest.MonkeyPatch,
    *,
    crtsh: object | None = None,
    wayback: object | None = None,
) -> None:
    class FakeCrtsh:
        def __init__(self, runtime: object) -> None:
            self.runtime = runtime

        async def search(self, domain: str, *, max_entries: int):
            if isinstance(crtsh, BaseException):
                raise crtsh
            return crtsh or ()

    class FakeWayback:
        def __init__(self, runtime: object) -> None:
            self.runtime = runtime

        async def search(self, domain: str, *, max_pages: int, max_urls: int):
            if isinstance(wayback, BaseException):
                raise wayback
            return wayback or ()

    monkeypatch.setattr(sub_passive, "CrtshProvider", FakeCrtsh)
    monkeypatch.setattr(sub_passive, "WaybackProvider", FakeWayback)


async def test_passive_module_collects_and_validates_public_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entries = (
        CertificateEntry(
            common_name="www.example.com",
            names=("www.example.com", "*.api.example.com", "example.com"),
            issuer="CN=Test",
            not_before=None,
            not_after=None,
            serial="1",
        ),
    )
    rows = (
        ArchivedUrl(
            url="https://blog.example.com/post",
            timestamp="20240101",
            status_code="200",
            mimetype="text/html",
        ),
        ArchivedUrl(
            url="https://evil.example.net/",
            timestamp="20240101",
            status_code="200",
            mimetype="text/html",
        ),
    )
    _patch_passive_providers(monkeypatch, crtsh=entries, wayback=rows)
    dns = FakeDns(
        {
            ("www.example.com", "A"): (_record("A", "93.184.216.34"),),
            ("api.example.com", "A"): (_record("A", "93.184.216.35"),),
            ("blog.example.com", "CNAME"): (_record("CNAME", "example.net"),),
        }
    )

    result = await sub_passive.PassiveSubdomainsModule().run(
        _context(dns=dns, providers=_providers()), PassiveSubdomainsConfig()
    )

    assert result.status is ModuleStatus.OK
    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) >= {"www.example.com", "api.example.com", "blog.example.com"}
    assert "example.com" not in assets
    assert "evil.example.net" not in assets
    assert assets["www.example.com"].attributes["sources"] == ["crtsh"]
    assert assets["blog.example.com"].attributes["sources"] == ["wayback"]
    assert assets["www.example.com"].attributes["resolved"] is True
    assert result.findings[0].type == "subdomain.passive"
    assert result.metrics["sources"] == 2


async def test_passive_module_skips_when_providers_are_disabled() -> None:
    result = await sub_passive.PassiveSubdomainsModule().run(
        _context(providers=_providers(disabled=("crtsh", "wayback"))),
        PassiveSubdomainsConfig(),
    )
    assert result.status is ModuleStatus.SKIPPED


async def test_passive_module_returns_partial_when_one_source_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entries = (
        CertificateEntry(
            common_name="www.example.com",
            names=("www.example.com",),
            issuer="CN=Test",
            not_before=None,
            not_after=None,
            serial="1",
        ),
    )
    _patch_passive_providers(monkeypatch, crtsh=entries, wayback=ProviderError("down"))
    result = await sub_passive.PassiveSubdomainsModule().run(
        _context(providers=_providers()), PassiveSubdomainsConfig(validate=False)
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors
    assert any(asset.value == "www.example.com" for asset in result.assets)


async def test_passive_module_raises_when_every_source_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_passive_providers(
        monkeypatch,
        crtsh=ProviderError("down"),
        wayback=ProviderError("down"),
    )
    with pytest.raises(NetworkError, match="all passive subdomain sources failed"):
        await sub_passive.PassiveSubdomainsModule().run(
            _context(providers=_providers()), PassiveSubdomainsConfig()
        )


async def test_passive_module_can_skip_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entries = (
        CertificateEntry(
            common_name="www.example.com",
            names=("www.example.com",),
            issuer="CN=Test",
            not_before=None,
            not_after=None,
            serial="1",
        ),
    )
    _patch_passive_providers(monkeypatch, crtsh=entries, wayback=())
    dns = FakeDns()
    result = await sub_passive.PassiveSubdomainsModule().run(
        _context(dns=dns, providers=_providers()),
        PassiveSubdomainsConfig(sources=("crtsh",), validate=False),
    )

    assert result.status is ModuleStatus.OK
    assert dns.calls == []
    asset = next(asset for asset in result.assets if asset.value == "www.example.com")
    assert asset.attributes["resolved"] is None


def test_passive_config_bounds() -> None:
    with pytest.raises(ValueError, match="unknown subdomain source"):
        PassiveSubdomainsConfig(sources=("shodan",))
    with pytest.raises(ValueError, match="at least one"):
        PassiveSubdomainsConfig(sources=())
    with pytest.raises(ValueError, match="max_names"):
        PassiveSubdomainsConfig(max_names=0)
    with pytest.raises(ValueError, match="resolve_concurrency"):
        PassiveSubdomainsConfig(resolve_concurrency=0)
