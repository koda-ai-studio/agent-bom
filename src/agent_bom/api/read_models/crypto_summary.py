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
