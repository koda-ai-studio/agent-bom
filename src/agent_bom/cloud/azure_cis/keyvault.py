"""CIS Azure section 8 — Key Vault checks."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal

from ..aws_cis_benchmark import CheckStatus, CISCheckResult, not_applicable_if_empty
from ..aws_inventory import is_access_denied_error
from ..azure_errors import azure_read_errors, azure_read_status
from ..collection_errors import CollectionStatus
from ._base import _KEYVAULT_SECTION


@dataclass
class _Coverage:
    """Preserve prior findings when enumeration of another vault or page fails."""

    problems: Counter[str] = field(default_factory=Counter)
    unread: list[str] = field(default_factory=list)
    inspected: int = 0

    def missing(self, reason: str, name: str = "") -> None:
        self.problems[reason] += 1
        if name and len(self.unread) < 20:
            self.unread.append(name)

    def pages(self, fetch: Callable[[], Iterable[Any]], name: str = "", *, data_plane: bool = False) -> Iterator[Any]:
        """Catch only at the SDK iterator boundary, including lazy page requests."""
        try:
            yield from fetch()
        except azure_read_errors() as exc:
            self._record(exc, name, data_plane)
        except Exception as exc:  # broad-except: injected clients can surface untyped failures on initial or subsequent reads
            if type(exc) not in (Exception, RuntimeError) and not isinstance(getattr(exc, "status_code", None), int):
                raise
            self._record(exc, name, data_plane)

    def _record(self, exc: Exception, name: str, data_plane: bool) -> None:
        status = azure_read_status(exc)
        if isinstance(exc, PermissionError) or (type(exc) is Exception and is_access_denied_error(exc)):
            status = CollectionStatus.DENIED
        if status == CollectionStatus.DENIED:
            self.missing("data-plane access denied" if data_plane else "permission denied", name)
        else:
            self.missing(status.value, name)

    def finish(self, result: CISCheckResult, resource: str, passed: str) -> CISCheckResult:
        if self.problems:
            counts = ", ".join(f"{cause}: {count}" for cause, count in sorted(self.problems.items()))
            note = f"Incomplete evaluation ({counts})."
            if "permission denied" in self.problems:
                note += " Check Microsoft.KeyVault/vaults/read."
            if "data-plane access denied" in self.problems:
                note += " Check Key Vault Reader or the vault List policy."
            if "throttled" in self.problems:
                note += " Retry after the provider rate limit resets."
            if result.status == CheckStatus.FAIL:
                result.evidence += " " + note
            else:
                result.status = CheckStatus.ERROR
                result.evidence = note
                result.resource_ids = self.unread
        elif result.status != CheckStatus.FAIL:
            result.status = CheckStatus.PASS
            result.evidence = passed
            not_applicable_if_empty(result, self.inspected, resource)
        return result


def _vaults(client: Any, coverage: _Coverage, *, properties: bool) -> Iterator[tuple[str, Any]]:
    for vault in coverage.pages(lambda: client.vaults.list()):
        name = getattr(vault, "name", None)
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9-]+", name):
            coverage.missing("invalid vault name")
            continue
        if not properties:
            yield name, None
            continue
        vault_id = getattr(vault, "id", None)
        group = re.search(r"/resourcegroups/([^/]+)/", vault_id, re.IGNORECASE) if isinstance(vault_id, str) else None
        if not group:
            coverage.missing("missing resource group", name)
            continue
        for detail in coverage.pages(lambda: (client.vaults.get(group[1], name),), name):
            props = getattr(detail, "properties", None)
            if props is None:
                coverage.missing("missing vault properties", name)
            else:
                yield name, props


def _items(name: str, kind: Literal["key", "secret"]) -> Iterable[Any]:
    from azure.identity import DefaultAzureCredential

    url = f"https://{name}.vault.azure.net/"
    if kind == "key":
        from azure.keyvault.keys import KeyClient

        return KeyClient(vault_url=url, credential=DefaultAzureCredential()).list_properties_of_keys()
    from azure.keyvault.secrets import SecretClient

    return SecretClient(vault_url=url, credential=DefaultAzureCredential()).list_properties_of_secrets()


def _check_items(
    client: Any, result: CISCheckResult, kind: Literal["key", "secret"], *, rbac_only: bool = False, content_type: bool = False
) -> CISCheckResult:
    coverage = _Coverage()
    failing = []
    for name, props in _vaults(client, coverage, properties=rbac_only):
        if rbac_only:
            enabled = getattr(props, "enable_rbac_authorization", None)
            if not isinstance(enabled, bool):
                coverage.missing("unknown RBAC mode", name)
                continue
            if not enabled:
                continue
        for item in coverage.pages(lambda: _items(name, kind), name, data_plane=True):
            item_name = getattr(item, "name", None)
            if not isinstance(item_name, str) or not item_name:
                coverage.missing("invalid item", name)
                continue
            coverage.inspected += 1
            missing = not getattr(item, "content_type", None) if content_type else getattr(item, "expires_on", None) is None
            if missing:
                failing.append(f"{name}/{item_name}")
    attribute = "content type" if content_type else "expiration"
    scope = " in RBAC vaults" if rbac_only else ""
    if failing:
        result.status = CheckStatus.FAIL
        result.resource_ids = failing
        result.evidence = f"{kind.title()}s without {attribute}{scope}: {', '.join(failing[:10])}"
    return coverage.finish(result, f"Key Vault {kind}", f"All {coverage.inspected} {kind}(s){scope} have {attribute} set.")


def _check_8_1(kv_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 8.1 — Ensure expiration date is set on all Key Vault keys."""
    result = CISCheckResult(
        check_id="8.1",
        title="Expiration date set on Key Vault keys",
        status=CheckStatus.ERROR,
        severity="medium",
        recommendation="Set an expiration date on all Key Vault keys to enforce key rotation.",
        cis_section=_KEYVAULT_SECTION,
    )
    return _check_items(kv_client, result, "key")


def _check_8_2(kv_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 8.2 — Ensure expiration date is set on all Key Vault secrets."""
    result = CISCheckResult(
        check_id="8.2",
        title="Expiration date set on Key Vault secrets",
        status=CheckStatus.ERROR,
        severity="medium",
        recommendation="Set an expiration date on all Key Vault secrets to enforce secret rotation.",
        cis_section=_KEYVAULT_SECTION,
    )
    return _check_items(kv_client, result, "secret")


def _check_8_3(kv_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 8.3 — Ensure Key Vault is recoverable (soft delete + purge protection)."""
    result = CISCheckResult(
        check_id="8.3",
        title="Key Vault recoverable (soft-delete and purge protection)",
        status=CheckStatus.ERROR,
        severity="high",
        recommendation="Enable both soft-delete and purge protection on all Key Vaults.",
        cis_section=_KEYVAULT_SECTION,
    )
    coverage = _Coverage()
    failing = []
    for name, props in _vaults(kv_client, coverage, properties=True):
        coverage.inspected += 1
        missing = []
        if not getattr(props, "enable_soft_delete", False):
            missing.append("soft-delete")
        if not getattr(props, "enable_purge_protection", False):
            missing.append("purge-protection")
        if missing:
            result.resource_ids.append(name)
            failing.append(f"{name} (missing: {', '.join(missing)})")
    if failing:
        result.status = CheckStatus.FAIL
        result.evidence = f"Key Vaults without full recoverability: {', '.join(failing[:10])}"
    return coverage.finish(result, "Key Vault", "All Key Vault(s) have soft-delete and purge protection enabled.")


def _check_8_4(kv_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 8.4 — Ensure key expiration date is set for all keys in RBAC Key Vaults."""
    result = CISCheckResult(
        check_id="8.4",
        title="Expiration date set on RBAC Key Vault keys",
        status=CheckStatus.ERROR,
        severity="medium",
        recommendation="Set an expiration date on all keys in Key Vaults using RBAC access model.",
        cis_section=_KEYVAULT_SECTION,
    )
    return _check_items(kv_client, result, "key", rbac_only=True)


def _check_8_5(kv_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 8.5 — Ensure secret expiration date is set for all secrets in RBAC Key Vaults."""
    result = CISCheckResult(
        check_id="8.5",
        title="Expiration date set on RBAC Key Vault secrets",
        status=CheckStatus.ERROR,
        severity="medium",
        recommendation="Set an expiration date on all secrets in Key Vaults using RBAC access model.",
        cis_section=_KEYVAULT_SECTION,
    )
    return _check_items(kv_client, result, "secret", rbac_only=True)


def _check_8_6(kv_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 8.6 — Ensure Key Vault secrets have content type set."""
    result = CISCheckResult(
        check_id="8.6",
        title="Key Vault secrets have a content type set",
        status=CheckStatus.ERROR,
        severity="low",
        recommendation="Set a content type on all Key Vault secrets to describe the secret's usage.",
        cis_section=_KEYVAULT_SECTION,
    )
    return _check_items(kv_client, result, "secret", content_type=True)


def _check_8_7(kv_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 8.7 — Ensure private endpoints are used for Key Vault."""
    result = CISCheckResult(
        check_id="8.7",
        title="Private endpoints used for Key Vault",
        status=CheckStatus.ERROR,
        severity="high",
        recommendation="Configure private endpoints for all Key Vaults to restrict network access.",
        cis_section=_KEYVAULT_SECTION,
    )
    coverage = _Coverage()
    for name, props in _vaults(kv_client, coverage, properties=True):
        coverage.inspected += 1
        if not getattr(props, "private_endpoint_connections", None):
            result.resource_ids.append(name)
    if result.resource_ids:
        result.status = CheckStatus.FAIL
        result.evidence = f"Key Vaults without private endpoints: {', '.join(result.resource_ids[:10])}"
    return coverage.finish(result, "Key Vault", "All Key Vault(s) have private endpoints configured.")
