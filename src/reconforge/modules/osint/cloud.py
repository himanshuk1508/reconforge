"""Public cloud intelligence for a target domain.

The module sends one repository-search query to GitHub's public API, keeps only
results that are explicitly public, and records repository metadata. It never
contacts the target, clones a repository, downloads repository content, or
executes anything. Association is a text match, so findings are deliberately
confidence-scored rather than presented as proof of ownership.
"""

from __future__ import annotations

from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import ProviderError, ProviderRateLimited
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    module_error,
    require_domain,
    url_asset,
)
from reconforge.providers.cloud import CloudProvider, CloudRepository


@dataclass(frozen=True, slots=True)
class CloudIntelConfig:
    """Bound the query and choose which public repositories are reported."""

    max_results: int = 25
    include_forks: bool = False
    include_archived: bool = True

    def __post_init__(self) -> None:
        if not 1 <= self.max_results <= 100:
            raise ValueError("max_results must be between 1 and 100")
        if not isinstance(self.include_forks, bool):
            raise ValueError("include_forks must be a boolean")
        if not isinstance(self.include_archived, bool):
            raise ValueError("include_archived must be a boolean")


class CloudIntelModule(BaseModule[CloudIntelConfig]):
    name = "Cloud public intelligence"
    slug = "osint.cloud"
    description = "Search public repositories that mention the target domain in their metadata."
    category = ModuleCategory.OSINT
    config_type = CloudIntelConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: CloudIntelConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_domain(ctx)
        if ctx.providers is None or not ctx.providers.enabled("cloud"):
            return ModuleResult.skipped(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                note="cloud provider is unavailable or disabled",
            )

        ctx.check_cancelled()
        provider = CloudProvider(ctx.providers)
        query = f'"{target}" in:name,description'
        try:
            repositories = await provider.search_repositories(
                query,
                max_results=config.max_results,
            )
        except ProviderRateLimited as exc:
            return ModuleResult.partial(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=(module_error(self.slug, exc),),
                metrics={"results": 0, "repositories": 0},
                notes=(
                    "GitHub rate limit reached; set providers.cloud.token_env for a larger quota",
                ),
            )
        except ProviderError as exc:
            return ModuleResult.failed(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                errors=(module_error(self.slug, exc),),
            )
        ctx.check_cancelled()

        needle = target.casefold()
        selected: list[CloudRepository] = []
        forks = 0
        archived = 0
        irrelevant = 0
        for repository in repositories:
            if repository.fork and not config.include_forks:
                forks += 1
                continue
            if repository.archived and not config.include_archived:
                archived += 1
                continue
            if not _mentions_target(repository, needle):
                irrelevant += 1
                continue
            selected.append(repository)

        assets: dict[str, Asset] = {}
        findings: list[Finding] = []
        for repository in selected:
            evidence = {
                "provider": "cloud",
                "repository": repository.full_name,
                "owner": repository.owner_login,
                "owner_type": repository.owner_type,
                "description": repository.description,
                "homepage": repository.homepage,
                "language": repository.language,
                "stars": repository.stars,
                "forks": repository.forks,
                "archived": repository.archived,
                "fork": repository.fork,
            }
            asset = url_asset(
                ctx,
                repository.url,
                attributes={**evidence, "source": self.slug},
            )
            if asset is not None:
                assets[asset.dedupe_key] = asset

            findings.append(
                Finding(
                    module=self.slug,
                    type="osint.cloud_repository",
                    title="Public cloud repository references the target",
                    description=(
                        f"{repository.full_name} mentions {target} in its repository name "
                        "or description."
                    ),
                    severity=Severity.INFO,
                    confidence=(
                        Confidence.MEDIUM
                        if needle in repository.full_name.casefold()
                        else Confidence.LOW
                    ),
                    asset_key=asset.value if asset is not None else repository.url,
                    evidence=evidence,
                    references=(
                        repository.url,
                        "https://docs.github.com/en/rest/search/search",
                    ),
                    tags=("osint", "cloud", "public", "third-party"),
                )
            )

        notes: list[str] = []
        if forks:
            notes.append(f"{forks} fork(s) were excluded; enable include_forks to report them")
        if archived:
            notes.append(f"{archived} archived repositor(ies) were excluded")
        if irrelevant:
            notes.append(f"{irrelevant} result(s) did not contain the target text")
        if not selected:
            notes.append("GitHub returned no matching public repositories")
        if ctx.providers.secret("cloud") is None:
            notes.append("no GitHub token configured; the anonymous search quota was used")

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=[],
            metrics={
                "results": len(repositories),
                "repositories": len(selected),
                "filtered_forks": forks,
                "filtered_archived": archived,
                "filtered_irrelevant": irrelevant,
            },
            notes=tuple(notes),
        )


def _mentions_target(repository: CloudRepository, needle: str) -> bool:
    if needle in repository.full_name.casefold():
        return True
    return repository.description is not None and needle in repository.description.casefold()


__all__ = ["CloudIntelConfig", "CloudIntelModule"]