"""Unit tests for the osint.buckets cloud indicator module."""

from __future__ import annotations

import logging
from typing import cast

from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.models.enums import AssetKind, Confidence, ModuleStatus, Severity
from reconforge.modules.osint.buckets import (
    BucketIntelConfig,
    BucketIntelModule,
    candidate_bucket_names,
)
from reconforge.providers.cache import NullProviderCache
from reconforge.providers.http import ProviderHttpClient, ProviderProbe
from reconforge.providers.runtime import ProviderRuntime
from tests.support import make_guard, make_scope


class FakeProviderHttp:
    def __init__(self, responses: dict[str, tuple[int, bytes, str]]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    async def probe_url(
        self,
        url: str,
        *,
        allowed_hosts: frozenset[str],
        timeout_s: float,
        max_bytes: int,
    ) -> ProviderProbe:
        self.calls.append((url, tuple(sorted(allowed_hosts))))
        status, body, content_type = self.responses[url]
        return ProviderProbe(status, {"content-type": content_type}, body)


def _context(*, providers: ProviderRuntime | None = None) -> ExecutionContext:
    guard, _resolver = make_guard(make_scope(domains=("example.com",)))
    return ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=None,  # type: ignore[arg-type]
        resolver=None,  # type: ignore[arg-type]
        cancel=CancellationToken(),
        logger=logging.getLogger("test.osint.buckets"),
        target="example.com",
        providers=providers,
    )


def test_candidate_names_are_bounded_and_deterministic() -> None:
    names = candidate_bucket_names("example.com", max_candidates=6)
    assert names[:3] == ("example", "example-com", "example-assets")
    assert len(names) == 6
    assert len(set(names)) == len(names)


def test_candidate_names_accept_extra_names() -> None:
    names = candidate_bucket_names("example.com", extra_names=("my-bucket",), max_candidates=100)
    assert "my-bucket" in names


def test_config_rejects_unknown_provider() -> None:
    try:
        BucketIntelConfig(providers=("unknown",))
    except ValueError as exc:
        assert "unsupported" in str(exc)
    else:  # pragma: no cover - the assertion above must fail
        raise AssertionError("unknown provider was accepted")


async def test_buckets_generates_candidates_without_network() -> None:
    module = BucketIntelModule()
    result = await module.run(
        _context(),
        BucketIntelConfig(providers=("aws",), max_candidates=2),
    )

    assert result.status is ModuleStatus.OK
    assert len(result.assets) == 2
    assert all(asset.kind is AssetKind.CLOUD_RESOURCE for asset in result.assets)
    assert all(asset.in_scope is False for asset in result.assets)
    assert all(finding.type == "osint.bucket_candidate" for finding in result.findings)
    assert all(finding.severity is Severity.INFO for finding in result.findings)
    assert result.metrics["probes"] == 0


async def test_buckets_verifies_public_and_private_resources() -> None:
    public_url = "https://example.s3.amazonaws.com/"
    private_url = "https://example-com.s3.amazonaws.com/"
    fake = FakeProviderHttp(
        {
            public_url: (200, b"<ListBucketResult></ListBucketResult>", "application/xml"),
            private_url: (403, b"<Error>AccessDenied</Error>", "application/xml"),
        }
    )
    runtime = ProviderRuntime(
        http=cast(ProviderHttpClient, fake),
        cache=NullProviderCache(),
        settings={},
    )
    result = await BucketIntelModule().run(
        _context(providers=runtime),
        BucketIntelConfig(
            providers=("aws",),
            max_candidates=2,
            verify_public=True,
        ),
    )

    assert result.status is ModuleStatus.OK
    assert len(fake.calls) == 2
    assert result.metrics["public"] == 1
    assert result.metrics["private"] == 1
    types = {finding.type for finding in result.findings}
    assert "osint.bucket_public" in types
    assert "osint.bucket_private" in types
    public = next(f for f in result.findings if f.type == "osint.bucket_public")
    assert public.severity is Severity.MEDIUM
    assert public.confidence is Confidence.MEDIUM
    assert public.evidence["status_code"] == 200


async def test_buckets_skips_not_found_and_records_errors() -> None:
    missing_url = "https://example.s3.amazonaws.com/"
    broken_url = "https://example-com.s3.amazonaws.com/"
    fake = FakeProviderHttp(
        {
            missing_url: (404, b"<Error>NoSuchBucket</Error>", "application/xml"),
            broken_url: (500, b"<Error>InternalError</Error>", "application/xml"),
        }
    )
    runtime = ProviderRuntime(
        http=cast(ProviderHttpClient, fake),
        cache=NullProviderCache(),
        settings={},
    )
    result = await BucketIntelModule().run(
        _context(providers=runtime),
        BucketIntelConfig(
            providers=("aws",),
            max_candidates=2,
            verify_public=True,
        ),
    )

    assert result.metrics["not_found"] == 1
    assert result.metrics["public"] == 0
    assert result.findings == ()
    assert result.assets == ()
