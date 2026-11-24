"""The ``vuln.cve`` module: NVD lookups and conservative technology correlation."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import ClassVar, cast

import pytest

from reconforge.config.schema import AppConfig, ProviderConfig
from reconforge.config.secrets import SecretStore
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError, ProviderRateLimited
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleStatus, Severity
from reconforge.modules.vuln import cve as cve_module
from reconforge.modules.vuln.cve import VulnCveConfig, VulnCveModule
from reconforge.net.client import ScopedHttpClient
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.http import ProviderHttpClient
from reconforge.providers.nvd import CveRecord, NvdSearchResult, parse_nvd_response
from reconforge.providers.runtime import ProviderRuntime
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope

FIXTURES = Path(__file__).parent / "fixtures" / "vuln"


def _fixture(name: str) -> object:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _search_records() -> tuple[CveRecord, ...]:
    return parse_nvd_response(_fixture("nvd_search.json"), max_results=10).cves


def _log4j() -> CveRecord:
    return parse_nvd_response(_fixture("nvd_cve.json"), max_results=10).cves[0]


def _context(
    *,
    assets: tuple[Asset, ...] = (),
    providers: ProviderRuntime | None = None,
) -> ExecutionContext:
    guard, resolver = make_guard(make_scope(domains=("example.com",)))
    return ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=cast(ScopedHttpClient, object()),
        resolver=cast(AddressResolver, resolver),
        cancel=CancellationToken(),
        logger=logging.getLogger("test.vuln.cve"),
        target="example.com",
        providers=providers,
        known_assets=assets,
    )


def _providers(
    *,
    disabled: bool = False,
    secrets: SecretStore | None = None,
) -> ProviderRuntime:
    return ProviderRuntime(
        http=cast(ProviderHttpClient, object()),
        cache=NullProviderCache(),
        settings={"nvd": ProviderConfig(enabled=not disabled)},
        secrets=secrets,
    )


def _technology(name: str, versions: list[str]) -> Asset:
    return Asset.create(
        AssetKind.TECHNOLOGY,
        name,
        attributes={"versions": versions, "source": "active.tech"},
    )


class FakeProvider:
    """Deterministic stand-in for the NVD adapter."""

    calls: ClassVar[list[tuple[object, ...]]] = []
    error: BaseException | None = None
    records: tuple[CveRecord, ...] = ()
    total: int = 0
    by_id: dict[str, CveRecord] | None = None

    def __init__(self, runtime: ProviderRuntime) -> None:
        self.runtime = runtime

    async def lookup_cve(self, cve_id: str) -> CveRecord | None:
        type(self).calls.append(("lookup", cve_id))
        if type(self).error is not None:
            raise type(self).error
        return (type(self).by_id or {}).get(cve_id)

    async def search_cpe(self, cpe: str, *, max_results: int = 50) -> NvdSearchResult:
        type(self).calls.append(("cpe", cpe, max_results))
        if type(self).error is not None:
            raise type(self).error
        return NvdSearchResult(total_results=type(self).total, cves=type(self).records)


@pytest.fixture
def fake_provider(monkeypatch: pytest.MonkeyPatch) -> type[FakeProvider]:
    FakeProvider.calls = []
    FakeProvider.error = None
    FakeProvider.records = ()
    FakeProvider.total = 0
    FakeProvider.by_id = {}
    monkeypatch.setattr(cve_module, "NvdProvider", FakeProvider)
    return FakeProvider


async def test_cve_module_correlates_versioned_technologies(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.records = _search_records()
    fake_provider.total = len(fake_provider.records)
    context = _context(
        assets=(_technology("Apache HTTP Server", ["2.4.49"]),),
        providers=_providers(),
    )

    result = await VulnCveModule().run(context, VulnCveConfig())

    assert result.status is ModuleStatus.OK
    assert fake_provider.calls == [
        ("cpe", "cpe:2.3:a:apache:http_server:2.4.49", 10),
    ]
    findings = {finding.evidence["cve_id"]: finding for finding in result.findings}
    assert set(findings) == {
        "CVE-2021-41773",
        "CVE-2021-42013",
        "CVE-2021-41524",
    }
    assert findings["CVE-2021-41773"].severity is Severity.HIGH
    assert findings["CVE-2021-41773"].confidence is Confidence.MEDIUM
    assert findings["CVE-2021-42013"].severity is Severity.CRITICAL
    assert findings["CVE-2021-42013"].confidence is Confidence.MEDIUM
    assert findings["CVE-2021-41524"].severity is Severity.MEDIUM
    assert findings["CVE-2021-41773"].evidence["match"] == {
        "type": "exact",
        "technologies": ["Apache HTTP Server"],
        "versions": ["2.4.49"],
        "cpes": ["cpe:2.3:a:apache:http_server:2.4.49"],
        "explicit": False,
    }
    assert findings["CVE-2021-41773"].evidence["cisa_kev"] is True
    assert "cisa-kev" in findings["CVE-2021-41773"].tags
    assert findings["CVE-2021-42013"].evidence["match"]["type"] == "range"

    assets = {asset.value: asset for asset in result.assets}
    assert set(assets) == {
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-41524",
    }
    assert all(asset.kind is AssetKind.URL for asset in assets.values())
    assert all(asset.in_scope is False for asset in assets.values())
    assert result.metrics["reported"] == 3
    assert result.metrics["rejected"] == 1
    assert result.metrics["kev"] == 1
    assert any("CISA KEV" in note for note in result.notes)
    assert any("anonymous requests" in note for note in result.notes)


async def test_cve_module_reports_explicit_identifiers_conservatively(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.by_id = {"CVE-2021-44228": _log4j()}

    result = await VulnCveModule().run(
        _context(providers=_providers()),
        VulnCveConfig(cve_ids=("cve-2021-44228",)),
    )

    assert result.status is ModuleStatus.OK
    assert fake_provider.calls == [("lookup", "CVE-2021-44228")]
    finding = result.findings[0]
    assert finding.evidence["cve_id"] == "CVE-2021-44228"
    assert finding.evidence["match"]["type"] == "explicit"
    assert finding.evidence["match"]["explicit"] is True
    assert finding.confidence is Confidence.LOW
    assert finding.severity is Severity.CRITICAL
    assert "explicit" in finding.tags
    assert finding.references[0] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert finding.evidence["cwe_ids"] == ["CWE-502", "CWE-400"]
    assert finding.evidence["cisa"] == {
        "exploit_add": "2021-12-10",
        "action_due": "2021-12-24",
        "required_action": "Apply updates per vendor instructions.",
        "vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability",
    }


async def test_cve_module_reports_explicit_cpes(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.records = _search_records()
    fake_provider.total = len(fake_provider.records)

    result = await VulnCveModule().run(
        _context(providers=_providers()),
        VulnCveConfig(cpes=("cpe:2.3:a:apache:http_server:2.4.49",)),
    )

    assert result.status is ModuleStatus.OK
    assert fake_provider.calls == [
        ("cpe", "cpe:2.3:a:apache:http_server:2.4.49", 10),
    ]
    finding = next(
        finding for finding in result.findings if finding.evidence["cve_id"] == "CVE-2021-41773"
    )
    assert finding.evidence["match"]["type"] == "exact"
    assert finding.evidence["match"]["explicit"] is True


async def test_cve_module_can_include_rejected_records(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.records = _search_records()
    fake_provider.total = len(fake_provider.records)

    result = await VulnCveModule().run(
        _context(
            assets=(_technology("Apache HTTP Server", ["2.4.49"]),),
            providers=_providers(),
        ),
        VulnCveConfig(include_rejected=True),
    )

    rejected = next(
        finding for finding in result.findings if finding.evidence["cve_id"] == "CVE-2021-77777"
    )
    assert rejected.severity is Severity.INFO
    assert result.metrics["rejected"] == 0


async def test_cve_module_skips_without_identifiers_or_versioned_technologies(
    fake_provider: type[FakeProvider],
) -> None:
    result = await VulnCveModule().run(
        _context(
            assets=(
                _technology("Apache HTTP Server", []),
                _technology("Cloudflare", ["1.0"]),
            ),
            providers=_providers(),
        ),
        VulnCveConfig(),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert fake_provider.calls == []


async def test_cve_module_skips_when_technology_matching_is_disabled(
    fake_provider: type[FakeProvider],
) -> None:
    result = await VulnCveModule().run(
        _context(
            assets=(_technology("Apache HTTP Server", ["2.4.49"]),),
            providers=_providers(),
        ),
        VulnCveConfig(match_technologies=False),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert fake_provider.calls == []


async def test_cve_module_skips_when_the_provider_is_disabled(
    fake_provider: type[FakeProvider],
) -> None:
    result = await VulnCveModule().run(
        _context(providers=_providers(disabled=True)),
        VulnCveConfig(cve_ids=("CVE-2021-44228",)),
    )

    assert result.status is ModuleStatus.SKIPPED
    assert fake_provider.calls == []


async def test_cve_module_returns_partial_on_a_rate_limit(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.error = ProviderRateLimited("slow down")

    result = await VulnCveModule().run(
        _context(providers=_providers()),
        VulnCveConfig(cve_ids=("CVE-2021-44228",)),
    )

    assert result.status is ModuleStatus.PARTIAL
    assert result.errors[0].code == "provider.rate_limited"
    assert any("token_env" in note for note in result.notes)


async def test_cve_module_fails_when_every_request_fails(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.error = ProviderError("broken")

    result = await VulnCveModule().run(
        _context(providers=_providers()),
        VulnCveConfig(cve_ids=("CVE-2021-44228",)),
    )

    assert result.status is ModuleStatus.ERROR
    assert result.errors[0].code == "provider.error"


async def test_cve_module_notes_missing_identifiers_and_unmapped_technologies(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.by_id = {}
    context = _context(
        assets=(
            _technology("Apache HTTP Server", ["2.4.49"]),
            _technology("Cloudflare", ["1.0"]),
        ),
        providers=_providers(),
    )

    result = await VulnCveModule().run(
        context,
        VulnCveConfig(cve_ids=("CVE-2021-44228",)),
    )

    assert result.status is ModuleStatus.OK
    assert any("not found" in note for note in result.notes)
    assert any("no curated CPE mapping" in note for note in result.notes)


async def test_cve_module_uses_an_api_key_without_adding_it_to_output(
    fake_provider: type[FakeProvider],
) -> None:
    fake_provider.by_id = {"CVE-2021-44228": _log4j()}
    configured = AppConfig.from_mapping({"providers": {"nvd": {"token_env": "NVD_API_KEY"}}})
    secrets = SecretStore(configured, env={"NVD_API_KEY": "fake-key"})

    result = await VulnCveModule().run(
        _context(providers=_providers(secrets=secrets)),
        VulnCveConfig(cve_ids=("CVE-2021-44228",)),
    )

    assert result.status is ModuleStatus.OK
    assert not any("anonymous requests" in note for note in result.notes)
    assert "fake-key" not in json.dumps(
        {
            "notes": list(result.notes),
            "findings": [
                {
                    "title": finding.title,
                    "evidence": dict(finding.evidence),
                    "references": list(finding.references),
                }
                for finding in result.findings
            ],
        }
    )


def test_cve_config_bounds_and_normalization() -> None:
    config = VulnCveConfig(
        cve_ids=["cve-2021-44228", "CVE-2021-44228"],
        cpes=["cpe:2.3:a:apache:http_server"],
    )
    assert config.cve_ids == ("CVE-2021-44228",)
    assert config.cpes == ("cpe:2.3:a:apache:http_server",)

    with pytest.raises(ValueError, match="cve_ids"):
        VulnCveConfig(cve_ids="CVE-2021-44228")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid CVE"):
        VulnCveConfig(cve_ids=("CVE-2021",))
    with pytest.raises(ValueError, match="at most"):
        VulnCveConfig(cve_ids=tuple(f"CVE-2021-{index:04d}" for index in range(51)))
    with pytest.raises(ValueError, match="cpes"):
        VulnCveConfig(cpes="cpe:2.3:a:apache:http_server")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid CPE"):
        VulnCveConfig(cpes=("apache:http_server",))
    with pytest.raises(ValueError, match="max_technologies"):
        VulnCveConfig(max_technologies=0)
    with pytest.raises(ValueError, match="max_technologies"):
        VulnCveConfig(max_technologies=51)
    with pytest.raises(ValueError, match="max_versions_per_technology"):
        VulnCveConfig(max_versions_per_technology=0)
    with pytest.raises(ValueError, match="max_versions_per_technology"):
        VulnCveConfig(max_versions_per_technology=6)
    with pytest.raises(ValueError, match="max_cpes"):
        VulnCveConfig(max_cpes=0)
    with pytest.raises(ValueError, match="max_cpes"):
        VulnCveConfig(max_cpes=101)
    with pytest.raises(ValueError, match="max_cves_per_technology"):
        VulnCveConfig(max_cves_per_technology=0)
    with pytest.raises(ValueError, match="max_cves_per_technology"):
        VulnCveConfig(max_cves_per_technology=51)
    with pytest.raises(ValueError, match="max_cves"):
        VulnCveConfig(max_cves=0)
    with pytest.raises(ValueError, match="max_cves"):
        VulnCveConfig(max_cves=201)
    with pytest.raises(ValueError, match="match_technologies"):
        VulnCveConfig(match_technologies="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="include_rejected"):
        VulnCveConfig(include_rejected="yes")  # type: ignore[arg-type]
