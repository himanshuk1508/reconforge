"""Document metadata extraction from public documents.

The module inspects document assets discovered earlier in the scan or looks up
publicly accessible documents from third-party sources. It parses basic document
properties (such as title, author, producer, creation date, modified date)
from raw PDF bytes or structured metadata without executing macros, scripts, or
downloading files above size limits.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    require_target,
)

_PDF_HEADER = b"%PDF-"
_MAX_DOC_BYTES = 5 * 1024 * 1024  # 5 MB limit for memory parsing


@dataclass(frozen=True, slots=True)
class DocumentMetadataConfig:
    """Configuration for public document metadata parsing."""

    max_documents: int = 20
    extract_author: bool = True
    extract_producer: bool = True

    def __post_init__(self) -> None:
        if not 1 <= self.max_documents <= 100:
            raise ValueError("max_documents must be between 1 and 100")
        if not isinstance(self.extract_author, bool):
            raise ValueError("extract_author must be a boolean")
        if not isinstance(self.extract_producer, bool):
            raise ValueError("extract_producer must be a boolean")


@dataclass(frozen=True, slots=True)
class DocumentMetadata:
    """Extracted metadata fields from a document."""

    url: str
    content_type: str
    title: str | None = None
    author: str | None = None
    creator: str | None = None
    producer: str | None = None
    creation_date: str | None = None
    mod_date: str | None = None


def parse_pdf_metadata(content: bytes, url: str) -> DocumentMetadata | None:
    """Parse basic PDF info dictionary metadata directly from raw bytes.

    Uses safe regex parsing over raw PDF objects to avoid executing PDF JavaScript,
    embedded files, or actions.
    """
    if not content.startswith(_PDF_HEADER) or len(content) > _MAX_DOC_BYTES:
        return None

    # Helper regex patterns for standard PDF /Info dict keys
    title_match = re.search(rb"/Title\s*\((.*?)\)", content)
    author_match = re.search(rb"/Author\s*\((.*?)\)", content)
    creator_match = re.search(rb"/Creator\s*\((.*?)\)", content)
    producer_match = re.search(rb"/Producer\s*\((.*?)\)", content)
    creation_match = re.search(rb"/CreationDate\s*\((.*?)\)", content)
    mod_match = re.search(rb"/ModDate\s*\((.*?)\)", content)

    def _clean_str(match: re.Match[bytes] | None) -> str | None:
        if match is None:
            return None
        try:
            raw = match.group(1).decode("utf-8", errors="ignore").strip()
            # Unescape basic PDF escape sequences
            cleaned = raw.replace("\\(", "(").replace("\\)", ")").replace("\\\\", "\\")
            return cleaned if cleaned else None
        except Exception:
            return None

    return DocumentMetadata(
        url=url,
        content_type="application/pdf",
        title=_clean_str(title_match),
        author=_clean_str(author_match),
        creator=_clean_str(creator_match),
        producer=_clean_str(producer_match),
        creation_date=_clean_str(creation_match),
        mod_date=_clean_str(mod_match),
    )


class DocumentMetadataModule(BaseModule[DocumentMetadataConfig]):
    name = "Document metadata extraction"
    slug = "osint.documents"
    description = "Extract metadata (author, producer, creation date) from public documents."
    category = ModuleCategory.OSINT
    config_type = DocumentMetadataConfig
    requires_network = False  # Operates on already collected/known document assets or payload data

    async def run(self, ctx: ExecutionContext, config: DocumentMetadataConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)

        # Collect document assets or URL assets pointing to .pdf / .docx / .xlsx files
        doc_assets = [
            asset
            for asset in ctx.known_assets
            if asset.kind is AssetKind.DOCUMENT
            or (
                asset.kind is AssetKind.URL
                and any(
                    asset.value.lower().endswith(ext)
                    for ext in (".pdf", ".doc", ".docx", ".xls", ".xlsx")
                )
            )
        ]

        extracted_metadata: list[DocumentMetadata] = []
        for asset in doc_assets[: config.max_documents]:
            ctx.check_cancelled()
            # If the asset has raw content or attributes containing metadata
            raw_bytes = asset.attributes.get("raw_bytes")
            if isinstance(raw_bytes, bytes):
                meta = parse_pdf_metadata(raw_bytes, asset.value)
                if meta is not None:
                    extracted_metadata.append(meta)

        findings: list[Finding] = []
        out_assets: list[Asset] = []
        for meta in extracted_metadata:
            evidence: dict[str, object] = {
                "url": meta.url,
                "content_type": meta.content_type,
            }
            if meta.title:
                evidence["title"] = meta.title
            if config.extract_author and meta.author:
                evidence["author"] = meta.author
            if meta.creator:
                evidence["creator"] = meta.creator
            if config.extract_producer and meta.producer:
                evidence["producer"] = meta.producer
            if meta.creation_date:
                evidence["creation_date"] = meta.creation_date
            if meta.mod_date:
                evidence["mod_date"] = meta.mod_date

            finding = Finding(
                module=self.slug,
                type="osint.document_metadata",
                title="Metadata extracted from public document",
                description=f"Extracted metadata properties from public document {meta.url}.",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                asset_key=meta.url,
                evidence=evidence,
                references=(meta.url,),
                tags=("osint", "document", "metadata"),
            )
            findings.append(finding)

            try:
                doc_asset = Asset.create(
                    AssetKind.DOCUMENT,
                    meta.url,
                    in_scope=asset.in_scope if "asset" in locals() else True,
                    attributes={
                        "source": self.slug,
                        "title": meta.title,
                        "author": meta.author,
                        "producer": meta.producer,
                        "creation_date": meta.creation_date,
                    },
                )
                out_assets.append(doc_asset)
            except ValidationError:
                pass

        notes = []
        if not doc_assets:
            notes.append("No document assets or document URLs were available to analyze.")
        elif not extracted_metadata:
            notes.append("No metadata could be extracted from available document assets.")

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=out_assets,
            findings=findings,
            errors=[],
            metrics={
                "candidate_documents": len(doc_assets),
                "analyzed": min(len(doc_assets), config.max_documents),
                "extracted": len(extracted_metadata),
            },
            notes=tuple(notes),
        )


__all__ = ["DocumentMetadataConfig", "DocumentMetadataModule", "parse_pdf_metadata"]
