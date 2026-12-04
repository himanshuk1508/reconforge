"""Company and domain intelligence from Wikipedia.

The module queries Wikipedia for articles related to the target company, recording
business details and relations as confidence-scored intelligence. It never
contacts the target and makes only public, throttled queries to Wikipedia.
"""

from __future__ import annotations

from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError
from reconforge.core.time import utc_now
from reconforge.models.enums import Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_domain,
)
from reconforge.providers.wikipedia import WikipediaProvider


@dataclass(frozen=True, slots=True)
class CompanyIntelConfig:
    """Bound the search query and results."""

    max_results: int = 5

    def __post_init__(self) -> None:
        if not 1 <= self.max_results <= 20:
            raise ValueError("max_results must be between 1 and 20")


class CompanyIntelModule(BaseModule[CompanyIntelConfig]):
    name = "Public company intelligence"
    slug = "osint.company"
    description = "Extract business background and organizational details from Wikipedia."
    category = ModuleCategory.OSINT
    config_type = CompanyIntelConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: CompanyIntelConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        domain_name = target.split(".")[0].capitalize()

        if ctx.providers is None or not ctx.providers.enabled("wikipedia"):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="wikipedia provider is disabled",
            )

        provider = WikipediaProvider(ctx.providers)
        try:
            pages = await provider.search_pages(domain_name, max_results=config.max_results)
        except ProviderError as exc:
            return ModuleResult.failed(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=(module_error(self.slug, exc),),
            )

        findings: list[Finding] = []
        for page in pages:
            findings.append(
                Finding(
                    module=self.slug,
                    type="osint.company_profile",
                    title="Company background found in public intelligence",
                    description=f"Public information found for {domain_name}: {page.title}.",
                    severity=Severity.INFO,
                    confidence=Confidence.LOW,
                    asset_key=target,
                    evidence={
                        "title": page.title,
                        "extract": page.extract,
                        "url": page.url,
                    },
                    references=(page.url,),
                    tags=("osint", "company", "wikipedia"),
                )
            )

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=[],
            findings=findings,
            errors=[],
            metrics={"results": len(pages)},
            notes=(
                ("Findings derived from public Wikipedia article search",)
                if findings
                else ("No company background found in Wikipedia",)
            ),
        )


__all__ = ["CompanyIntelConfig", "CompanyIntelModule"]
