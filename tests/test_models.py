"""Asset normalization, identity, findings, and result envelopes."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import MappingProxyType

import pytest

from reconforge.core.errors import ValidationError
from reconforge.models.assets import (
    Asset,
    is_public_suffix,
    normalize_asn,
    normalize_asset_value,
    normalize_domain,
    normalize_email,
    normalize_endpoint,
    normalize_fingerprint,
    normalize_host,
    normalize_ip,
    normalize_netblock,
    normalize_service,
    normalize_text,
    normalize_url,
    registrable_domain,
)
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, ModuleStatus, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("  sub.example.com  ", "sub.example.com"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_normalize_domain_accepts_valid_names(raw: str, expected: str) -> None:
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", " ", "bad host", "example..com", "http://example.com", "a/b", "-bad.example", "a" * 64],
)
def test_normalize_domain_rejects_invalid_names(raw: str) -> None:
    with pytest.raises(ValidationError):
        normalize_domain(raw)


def test_normalize_host_handles_names_and_addresses() -> None:
    assert normalize_host("Example.COM.") == "example.com"
    assert normalize_host("127.0.0.1") == "127.0.0.1"
    assert normalize_host("[::1]") == "::1"
    with pytest.raises(ValidationError):
        normalize_host("999.1.1.1")
    with pytest.raises(ValidationError):
        normalize_host("not a host")


def test_normalize_ip_and_netblock() -> None:
    assert normalize_ip(" 192.0.2.1 ") == "192.0.2.1"
    with pytest.raises(ValidationError):
        normalize_ip("example.com")
    assert normalize_netblock("192.0.2.9/24") == "192.0.2.0/24"
    with pytest.raises(ValidationError):
        normalize_netblock("192.0.2.0/99")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTP://Example.COM:80/a?b=1#frag", "http://example.com/a?b=1"),
        ("https://example.com:443", "https://example.com/"),
        ("https://example.com:8443/x", "https://example.com:8443/x"),
        ("http://[::1]:8080/", "http://[::1]:8080/"),
    ],
)
def test_normalize_url_canonicalizes(raw: str, expected: str) -> None:
    assert normalize_url(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "ftp://example.com/",
        "example.com",
        "https://user:password@example.com/",
        "https://example.com:99999/",
        "https:///missing-host",
    ],
)
def test_normalize_url_rejects_invalid_input(raw: str) -> None:
    with pytest.raises(ValidationError):
        normalize_url(raw)


def test_misc_normalizers() -> None:
    assert normalize_email(" User@Example.COM ") == "user@example.com"
    assert normalize_asn("as13335") == "AS13335"
    assert normalize_text("  Hello   WORLD ") == "hello world"
    assert normalize_fingerprint("AA:" * 19 + "BB") == "aa" * 19 + "bb"
    assert normalize_endpoint("get https://Example.com/a") == "GET https://example.com/a"
    assert normalize_service("Example.com:443/tcp") == "example.com:443/tcp"

    for raw in ("", "user@", "@example.com", "a b@example.com"):
        with pytest.raises(ValidationError):
            normalize_email(raw)
    for raw in ("ASX", "AS-1", ""):
        with pytest.raises(ValidationError):
            normalize_asn(raw)
    with pytest.raises(ValidationError):
        normalize_fingerprint("not-hex")
    with pytest.raises(ValidationError):
        normalize_endpoint("GET")
    with pytest.raises(ValidationError):
        normalize_service("example.com:0/tcp")
    with pytest.raises(ValidationError):
        normalize_service("example.com:443/sctp")


def test_normalize_asset_value_dispatches_by_kind() -> None:
    assert normalize_asset_value(AssetKind.DOMAIN, "Example.COM") == "example.com"
    assert normalize_asset_value(AssetKind.IP, "192.0.2.1") == "192.0.2.1"
    assert normalize_asset_value(AssetKind.URL, "HTTPS://Example.com/") == "https://example.com/"


def test_registrable_domain_and_public_suffix() -> None:
    assert registrable_domain("www.example.com") == "example.com"
    assert registrable_domain("192.0.2.1") == "192.0.2.1"
    assert is_public_suffix("com") is True
    assert is_public_suffix("example.com") is False


def test_asset_create_normalizes_and_has_a_stable_key() -> None:
    asset = Asset.create(
        AssetKind.DOMAIN,
        "Example.COM.",
        attributes={"source": "test"},
    )
    assert asset.normalized == "example.com"
    assert asset.dedupe_key == Asset.create(AssetKind.DOMAIN, "example.com").dedupe_key
    assert asset.dedupe_key != Asset.create(AssetKind.SUBDOMAIN, "example.com").dedupe_key
    assert isinstance(asset.attributes, MappingProxyType)
    with pytest.raises(TypeError):
        asset.attributes["source"] = "other"  # type: ignore[index]
    with pytest.raises(ValidationError):
        Asset(kind=AssetKind.DOMAIN, value="x", normalized="")


def test_finding_dedupe_key_is_canonical() -> None:
    first = Finding(
        module="recon.dns",
        type="dns.record",
        title="A record",
        description="An A record exists",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key="example.com",
        evidence={"b": 2, "a": 1},
    )
    second = Finding(
        module="recon.dns",
        type="dns.record",
        title="A record",
        description="An A record exists",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        asset_key="example.com",
        evidence={"a": 1, "b": 2},
    )
    assert first.dedupe_key == second.dedupe_key
    assert (
        first.dedupe_key
        != Finding(
            module="recon.dns",
            type="dns.record",
            title="A record",
            description="An A record exists",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            asset_key="other.example",
        ).dedupe_key
    )


@pytest.mark.parametrize("field_name", ["module", "type", "title"])
def test_finding_requires_identity_fields(field_name: str) -> None:
    payload = {
        "module": "recon.dns",
        "type": "dns.record",
        "title": "A record",
        "description": "An A record exists",
        "severity": Severity.INFO,
        "confidence": Confidence.HIGH,
    }
    payload[field_name] = ""
    with pytest.raises(ValueError):
        Finding(**payload)  # type: ignore[arg-type]


def _timestamps() -> tuple[datetime, datetime]:
    start = datetime(2024, 1, 1, tzinfo=UTC)
    return start, start + timedelta(seconds=2)


def test_module_result_helpers_and_validation() -> None:
    start, finish = _timestamps()
    asset = Asset.create(AssetKind.DOMAIN, "example.com")
    result = ModuleResult.ok(
        module="recon.dns",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=start,
        finished_at=finish,
        assets=(asset,),
        metrics={"requests": 1},
    )
    assert result.status is ModuleStatus.OK
    assert result.duration_s == 2.0
    assert isinstance(result.metrics, MappingProxyType)
    with pytest.raises(TypeError):
        result.metrics["requests"] = 2  # type: ignore[index]

    skipped = ModuleResult.skipped(
        module="recon.dns",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=start,
        note="offline",
    )
    assert skipped.status is ModuleStatus.SKIPPED
    assert skipped.finished_at == start

    error = ModuleError(code="dns.timeout", message="lookup timed out", retryable=True)
    failed = ModuleResult.failed(
        module="recon.dns",
        category=ModuleCategory.PASSIVE,
        target="example.com",
        started_at=start,
        finished_at=finish,
        errors=(error,),
    )
    assert failed.status is ModuleStatus.ERROR
    assert isinstance(error.context, MappingProxyType)

    with pytest.raises(ValueError):
        ModuleResult(
            module="recon.dns",
            category=ModuleCategory.PASSIVE,
            target="example.com",
            status=ModuleStatus.OK,
            started_at=datetime(2024, 1, 1, tzinfo=UTC).replace(tzinfo=None),
            finished_at=finish,
        )
    with pytest.raises(ValueError):
        ModuleResult(
            module="recon.dns",
            category=ModuleCategory.PASSIVE,
            target="example.com",
            status=ModuleStatus.OK,
            started_at=finish,
            finished_at=start,
        )
    with pytest.raises(ValueError):
        ModuleResult.failed(
            module="recon.dns",
            category=ModuleCategory.PASSIVE,
            target="example.com",
            started_at=start,
            finished_at=finish,
            errors=(),
        )
    with pytest.raises(ValueError):
        ModuleError(code="", message="x")
    with pytest.raises(ValueError):
        ModuleError(code="x", message="")
