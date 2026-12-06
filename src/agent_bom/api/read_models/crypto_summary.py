"""Crypto lane summary: finding counts by algorithm family and readiness class, affected agents and servers, inventory."""

from agent_bom.api.read_models._base import ReadModel, ReadResponse


class CryptoFamilyFindingCounts(ReadModel):
    family: str
    total: int


class CryptoFindingCounts(ReadModel):
    total: int
    by_class: dict[str, int]
    by_family: list[CryptoFamilyFindingCounts]


class CryptoAffectedName(ReadModel):
    name: str
    count: int


class CryptoAffected(ReadModel):
    agents: list[CryptoAffectedName]
    servers: list[CryptoAffectedName]
    agent_total: int
    server_total: int
    unlinked: int


class CryptoInventoryCounts(ReadModel):
    scans: int
    files_scanned: int
    assets: int
    by_class: dict[str, int]
    by_family: list[CryptoFamilyFindingCounts]
    approximate: bool


class CryptoSummaryResponse(ReadResponse):
    schema_version: str
    basis: str
    window: dict[str, object]
    findings: CryptoFindingCounts
    affected: CryptoAffected
    inventory: CryptoInventoryCounts
    approximate: bool
    warnings: list[str]


class CryptoAssetRow(ReadModel):
    key: str
    finding_id: str | None
    occurrence_id: str | None
    asset_type: str
    material_type: str | None
    algorithm: str
    variant: str
    family: str
    primitive: str
    classification: str
    file: str
    line: int | None
    api: str
    language: str
    agents: list[str]
    servers: list[str]
    last_seen: str | None
    scan_id: str


class CryptoFamilyCount(ReadModel):
    family: str
    count: int


class CryptoAssetFacets(ReadModel):
    by_class: dict[str, int]
    by_family: list[CryptoFamilyCount]
    agents: list[CryptoAffectedName]
    servers: list[CryptoAffectedName]
    unlinked_findings: int


class CryptoAssetPageResponse(ReadResponse):
    schema_version: str
    basis: str
    window: dict[str, object]
    facets: CryptoAssetFacets
    assets: list[CryptoAssetRow]
    total: int
    limit: int
    offset: int
    has_more: bool
    approximate: bool
    warnings: list[str]
