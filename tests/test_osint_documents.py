"""Unit tests for the osint.documents module."""

from __future__ import annotations

import logging

import pytest

from reconforge.config.schema import AppConfig
from reconforge.core.cancellation import CancellationToken
from reconforge.core.context import ExecutionContext
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleStatus, Severity
from reconforge.modules.osint.documents import (
    DocumentMetadataConfig,
    DocumentMetadataModule,
    parse_pdf_metadata,
)
from reconforge.scope.resolver import AddressResolver
from tests.support import make_guard, make_scope


def _context(assets: tuple[Asset, ...] = ()) -> ExecutionContext:
    guard, resolver = make_guard(make_scope(domains=("example.com",)))
    return ExecutionContext(
        config=AppConfig(),
        scope=guard,
        http=None,  # type: ignore[arg-type]
        resolver=None,  # type: ignore[arg-type]
        cancel=CancellationToken(),
        logger=logging.getLogger("test.osint.documents"),
        target="example.com",
        known_assets=assets,
    )


def test_parse_pdf_metadata_valid_pdf() -> None:
    sample_pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj\n"
        b"<<\n"
        b"/Title (Sample Report)\n"
        b"/Author (Jane Doe)\n"
        b"/Creator (PDFCreator)\n"
        b"/Producer (iText 2.1.7)\n"
        b"/CreationDate (D:20260101120000Z)\n"
        b">>\n"
        b"endobj\n"
    )
    meta = parse_pdf_metadata(sample_pdf, "https://example.com/doc.pdf")
    assert meta is not None
    assert meta.title == "Sample Report"
    assert meta.author == "Jane Doe"
    assert meta.creator == "PDFCreator"
    assert meta.producer == "iText 2.1.7"
    assert meta.creation_date == "D:20260101120000Z"


def test_parse_pdf_metadata_invalid_header() -> None:
    sample = b"Not a PDF file content"
    meta = parse_pdf_metadata(sample, "https://example.com/doc.pdf")
    assert meta is None


async def test_documents_module_run_with_assets() -> None:
    sample_pdf = (
        b"%PDF-1.4\n"
        b"<< /Title (Test Document) /Author (John Smith) >>\n"
    )
    pdf_asset = Asset.create(
        AssetKind.URL,
        "https://example.com/test.pdf",
        in_scope=True,
        attributes={"raw_bytes": sample_pdf},
    )
    context = _context(assets=(pdf_asset,))
    module = DocumentMetadataModule()
    result = await module.run(context, DocumentMetadataConfig())

    assert result.status is ModuleStatus.OK
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.type == "osint.document_metadata"
    assert finding.evidence["title"] == "Test Document"
    assert finding.evidence["author"] == "John Smith"
    assert len(result.assets) == 1
    assert result.assets[0].kind is AssetKind.DOCUMENT


async def test_documents_module_run_no_assets() -> None:
    context = _context(assets=())
    module = DocumentMetadataModule()
    result = await module.run(context, DocumentMetadataConfig())

    assert result.status is ModuleStatus.OK
    assert len(result.findings) == 0
    assert len(result.assets) == 0
    assert any("No document assets" in note for note in result.notes)
