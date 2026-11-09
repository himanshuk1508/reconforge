"""ASN and netblock lookup through Team Cymru's public DNS service.

Team Cymru publishes origin ASN, covering prefix, country, registry, and
allocation date records in DNS, so the lookup needs no API key and no HTTP
provider. The resolver, not the target, is queried; the target's addresses are
visible to Team Cymru, as documented in ``docs/PASSIVE.md``.
"""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass

from reconforge.core.context import ExecutionContext
from reconforge.core.errors import NetworkError, ValidationError
from reconforge.core.time import utc_now
from reconforge.models.assets import Asset, normalize_asn, normalize_netblock
from reconforge.models.enums import AssetKind, Confidence, ModuleCategory, Severity
from reconforge.models.findings import Finding
from reconforge.models.results import ModuleError, ModuleResult
from reconforge.modules.base import BaseModule
from reconforge.modules.passive._shared import (
    build_result,
    ip_asset,
    is_global_address,
    module_error,
    require_dns,
    require_target,
    resolve_target_addresses,
)
from reconforge.net.dns import DnsRecord

_ORIGIN_SUFFIX = "origin.asn.cymru.com"
_ORIGIN6_SUFFIX = "origin6.asn.cymru.com"
_ASN_SUFFIX = "asn.cymru.com"


@dataclass(frozen=True, slots=True)
class AsnLookupConfig:
    """Bounds for address count and ASN enrichment."""

    max_addresses: int = 50
    max_origins: int = 100
    include_names: bool = True

    def __post_init__(self) -> None:
        if not 1 <= self.max_addresses <= 500:
            raise ValueError("max_addresses must be between 1 and 500")
        if not 1 <= self.max_origins <= 1000:
            raise ValueError("max_origins must be between 1 and 1000")
        if not isinstance(self.include_names, bool):
            raise ValueError("include_names must be a boolean")


@dataclass(frozen=True, slots=True)
class OriginRecord:
    """One origin mapping published by Team Cymru."""

    asn: str
    prefix: str
    country: str | None = None
    registry: str | None = None
    allocated: str | None = None


@dataclass(frozen=True, slots=True)
class AsnName:
    """The organisation name registered for an ASN."""

    asn: str
    organisation: str | None = None
    country: str | None = None
    registry: str | None = None


class AsnLookupModule(BaseModule[AsnLookupConfig]):
    name = "ASN and netblock lookup"
    slug = "passive.asn"
    description = "Map resolved addresses to origin ASNs, prefixes, and organisations."
    category = ModuleCategory.PASSIVE
    config_type = AsnLookupConfig
    requires_network = True

    async def run(self, ctx: ExecutionContext, config: AsnLookupConfig) -> ModuleResult:
        started_at = utc_now()
        target = require_target(ctx)
        dns = require_dns(ctx)
        ctx.check_cancelled()

        lookup = await resolve_target_addresses(
            ctx,
            dns,
            module=self.slug,
            limit=config.max_addresses,
        )
        if not lookup.addresses:
            if lookup.errors:
                raise NetworkError(
                    f"could not resolve {target} for ASN lookup",
                    detail="; ".join(error.message for error in lookup.errors[:3]),
                )
            return build_result(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                assets=[],
                findings=[],
                errors=[],
                metrics={"addresses": 0, "origins": 0},
                notes=("the target resolved to no addresses",),
            )

        addresses = [address for address in lookup.addresses if is_global_address(address)]
        skipped = len(lookup.addresses) - len(addresses)
        if not addresses:
            return build_result(
                module=self.slug,
                category=self.category,
                target=target,
                started_at=started_at,
                finished_at=utc_now(),
                assets=[],
                findings=[],
                errors=list(lookup.errors),
                metrics={"addresses": 0, "origins": 0},
                notes=("no globally routable addresses were found",),
            )

        ctx.check_cancelled()
        origin_queries = [(address, _origin_query(address)) for address in addresses]
        outcomes = await asyncio.gather(
            *(dns.query(name, "TXT") for _, name in origin_queries),
            return_exceptions=True,
        )
        ctx.check_cancelled()

        errors: list[ModuleError] = list(lookup.errors)
        origins: dict[tuple[str, str], OriginRecord] = {}
        failures = 0
        for outcome in outcomes:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
            if isinstance(outcome, BaseException):
                failures += 1
                errors.append(module_error(self.slug, outcome))
                continue
            origin = _parse_origin(outcome)
            if origin is not None:
                origins.setdefault((origin.asn, origin.prefix), origin)

        if origin_queries and failures == len(origin_queries):
            raise NetworkError(
                f"all ASN origin queries failed for {target}",
                detail="; ".join(error.message for error in errors[-3:]),
            )

        selected = list(origins.values())[: config.max_origins]
        truncated = len(origins) > config.max_origins
        asns = tuple(dict.fromkeys(origin.asn for origin in selected))

        names: dict[str, AsnName] = {}
        if config.include_names and asns:
            name_outcomes = await asyncio.gather(
                *(dns.query(f"{asn}.{_ASN_SUFFIX}", "TXT") for asn in asns),
                return_exceptions=True,
            )
            ctx.check_cancelled()
            for asn, outcome in zip(asns, name_outcomes, strict=True):
                if isinstance(outcome, asyncio.CancelledError):
                    raise outcome
                if isinstance(outcome, BaseException):
                    errors.append(module_error(self.slug, outcome))
                    continue
                name = _parse_asn_name(outcome, asn)
                if name is not None:
                    names[asn] = name

        assets: dict[str, Asset] = {}
        for address in addresses:
            asset = ip_asset(
                ctx,
                address,
                attributes={"source": self.slug, "record_type": "origin"},
            )
            if asset is not None:
                assets[asset.dedupe_key] = asset

        in_scope_prefixes: dict[str, bool] = {}
        for origin in selected:
            in_scope = _network_in_scope(ctx, origin.prefix)
            in_scope_prefixes[origin.asn] = in_scope_prefixes.get(origin.asn, False) or in_scope
            netblock = _netblock_asset(ctx, origin, in_scope)
            if netblock is not None:
                assets[netblock.dedupe_key] = netblock

        for asn in asns:
            asset = _simple_asset(
                AssetKind.ASN,
                asn,
                in_scope=in_scope_prefixes.get(asn, False),
                attributes={"source": self.slug},
            )
            if asset is not None:
                assets[asset.dedupe_key] = asset

            name = names.get(asn)
            if name is not None and name.organisation:
                organisation = _simple_asset(
                    AssetKind.ORGANIZATION,
                    name.organisation,
                    in_scope=in_scope_prefixes.get(asn, False),
                    attributes={
                        "source": self.slug,
                        "asn": asn,
                        "country": name.country,
                        "registry": name.registry,
                    },
                )
                if organisation is not None:
                    assets[organisation.dedupe_key] = organisation

        findings = [
            Finding(
                module=self.slug,
                type="asn.mapping",
                title="Origin ASN and netblocks identified",
                description=(
                    f"{len(selected)} origin mapping(s) across {len(asns)} ASN(s) "
                    f"were published for {target}."
                ),
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                asset_key=target,
                evidence={
                    "origins": [
                        {
                            "asn": origin.asn,
                            "prefix": origin.prefix,
                            "country": origin.country,
                            "registry": origin.registry,
                            "allocated": origin.allocated,
                            "organisation": (
                                names[origin.asn].organisation if origin.asn in names else None
                            ),
                        }
                        for origin in selected[:50]
                    ],
                    "addresses": list(addresses[:50]),
                },
                references=("https://team-cymru.com/community-services/ip-asn-mapping/",),
                tags=("asn", "netblock", "passive"),
            )
        ]

        notes: list[str] = []
        if truncated:
            notes.append("origin mappings were truncated to the configured cap")
        if skipped:
            notes.append(f"{skipped} non-global address(es) were skipped")
        if not selected:
            notes.append("no origin mappings were published for the resolved addresses")

        return build_result(
            module=self.slug,
            category=self.category,
            target=target,
            started_at=started_at,
            finished_at=utc_now(),
            assets=list(assets.values()),
            findings=findings,
            errors=errors,
            metrics={
                "addresses": len(addresses),
                "origins": len(selected),
                "asns": len(asns),
                "organisations": len(names),
            },
            notes=tuple(notes),
        )


def _origin_query(address: str) -> str:
    """Build Team Cymru's origin query name for IPv4 or IPv6."""

    parsed = ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv4Address):
        reversed_octets = ".".join(reversed(str(parsed).split(".")))
        return f"{reversed_octets}.{_ORIGIN_SUFFIX}"
    nibbles = parsed.exploded.replace(":", "")
    return f"{'.'.join(reversed(nibbles))}.{_ORIGIN6_SUFFIX}"


def _parse_origin(records: tuple[DnsRecord, ...]) -> OriginRecord | None:
    for record in records:
        origin = _parse_origin_text(record.value)
        if origin is not None:
            return origin
    return None


def _parse_origin_text(value: str) -> OriginRecord | None:
    fields = [field.strip() for field in value.split("|")]
    if len(fields) < 2:
        return None
    asn_field = fields[0].split()
    prefix_field = fields[1].split()
    if not asn_field or not prefix_field:
        return None
    try:
        asn = normalize_asn(asn_field[0])
        prefix = normalize_netblock(prefix_field[0])
    except ValidationError:
        return None
    return OriginRecord(
        asn=asn,
        prefix=prefix,
        country=_optional(fields, 2),
        registry=_optional(fields, 3),
        allocated=_optional(fields, 4),
    )


def _parse_asn_name(records: tuple[DnsRecord, ...], asn: str) -> AsnName | None:
    for record in records:
        fields = [field.strip() for field in record.value.split("|")]
        if len(fields) < 5:
            continue
        organisation = _organisation(fields[4]) or None
        return AsnName(
            asn=asn,
            organisation=organisation,
            country=_optional(fields, 1),
            registry=_optional(fields, 2),
        )
    return None


def _organisation(value: str) -> str | None:
    """Strip Team Cymru's trailing ``, CC`` from an AS name."""

    name, separator, country = value.rpartition(",")
    if separator and len(country.strip()) == 2:
        return name.strip() or None
    return value.strip() or None


def _optional(fields: list[str], index: int) -> str | None:
    if index >= len(fields):
        return None
    value = fields[index].strip()
    return value or None


def _network_in_scope(ctx: ExecutionContext, prefix: str) -> bool:
    """Only mark a netblock in scope when the whole block is inside scope."""

    try:
        network = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return False
    spec = ctx.scope.matcher.spec
    for denied in spec.deny_ips:
        if network.version == denied.version and network.overlaps(denied):
            return False
    return any(_is_subnet(network, allowed) for allowed in spec.allow_ips)


def _is_subnet(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
    parent: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    if isinstance(network, ipaddress.IPv4Network) and isinstance(parent, ipaddress.IPv4Network):
        return network.subnet_of(parent)
    if isinstance(network, ipaddress.IPv6Network) and isinstance(parent, ipaddress.IPv6Network):
        return network.subnet_of(parent)
    return False


def _netblock_asset(ctx: ExecutionContext, origin: OriginRecord, in_scope: bool) -> Asset | None:
    try:
        return Asset.create(
            AssetKind.NETBLOCK,
            origin.prefix,
            in_scope=in_scope,
            attributes={
                "source": "passive.asn",
                "asn": origin.asn,
                "country": origin.country,
                "registry": origin.registry,
            },
        )
    except ValidationError:
        return None


def _simple_asset(
    kind: AssetKind,
    value: str,
    *,
    in_scope: bool,
    attributes: dict[str, object],
) -> Asset | None:
    try:
        return Asset.create(kind, value, in_scope=in_scope, attributes=attributes)
    except ValidationError:
        return None


__all__ = ["AsnLookupConfig", "AsnLookupModule", "AsnName", "OriginRecord"]
