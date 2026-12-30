"""CIS Azure section 2 — Microsoft Defender for Cloud plan checks."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from ..aws_cis_benchmark import CheckStatus, CISCheckResult
from ..azure_errors import azure_read_errors, azure_read_status
from ..collection_errors import CollectionStatus
from ._base import _DEFENDER_SECTION

_MAX_RECORDS = 1000
_MAX_CONTACT_CHARS = 16_384
_LOCAL_PART = re.compile(r"[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")
_DOMAIN_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


def _incomplete(result: CISCheckResult, note: str) -> None:
    if result.status == CheckStatus.FAIL:
        result.evidence += " " + note
    else:
        result.status = CheckStatus.ERROR
        result.evidence = note


def _read(result: CISCheckResult, fetch: Callable[[], Iterable[Any]]) -> Iterator[Any]:
    """Guard SDK calls and lazy pages only. Never echo a contact, tier or error body."""
    count = 0
    try:
        for record in fetch():
            if count == _MAX_RECORDS:
                _incomplete(result, f"Incomplete evaluation. Reached the {_MAX_RECORDS} record limit.")
                return
            count += 1
            yield record
        return
    except azure_read_errors() as exc:
        status = CollectionStatus.DENIED if isinstance(exc, PermissionError) else azure_read_status(exc)
    except Exception as exc:  # broad-except: injected clients can raise untyped errors or expose only HTTP status
        if type(exc) not in (Exception, RuntimeError) and not isinstance(getattr(exc, "status_code", None), int):
            raise
        status = azure_read_status(exc)

    guidance = {
        CollectionStatus.DENIED: "Check Defender for Cloud read permissions.",
        CollectionStatus.THROTTLED: "Retry after the provider rate limit resets.",
    }.get(status, "Check provider availability and retry.")
    unit = "record" if count == 1 else "records"
    _incomplete(result, f"Incomplete evaluation after {count} {unit}. Read {status.value}. {guidance}")


def _plan(client: Any, subscription: str, check: str, name: str, product: str, title: str = "") -> CISCheckResult:
    result = CISCheckResult(
        check_id=check,
        title=title or f"Microsoft Defender for {product} enabled",
        status=CheckStatus.ERROR,
        severity="high",
        recommendation=f"Enable Microsoft Defender for {product} (Standard tier) in Defender for Cloud > Environment settings.",
        cis_section=_DEFENDER_SECTION,
    )
    for price in _read(result, lambda: (client.pricings.get(scope_id=f"/subscriptions/{subscription}", pricing_name=name),)):
        tier = getattr(price, "pricing_tier", None)
        if isinstance(tier, str) and tier.lower() == "standard":
            result.status = CheckStatus.PASS
            result.evidence = f"Microsoft Defender for {product} is enabled (Standard tier)."
        elif isinstance(tier, str) and tier.lower() == "free":
            result.status = CheckStatus.FAIL
            result.evidence = f"Microsoft Defender for {product} pricing tier is 'Free', expected 'Standard'."
        else:
            result.evidence = "Incomplete evaluation. Missing or unrecognized Defender pricing tier."
    return result


def _check_2_1(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.1", "VirtualMachines", "Servers")


def _check_2_2(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.2", "AppServices", "App Services")


def _check_2_3(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.3", "SqlServers", "SQL Servers", "Microsoft Defender for Azure SQL Databases enabled")


def _check_2_4(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.4", "StorageAccounts", "Storage")


def _check_2_5(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.5", "KeyVaults", "Key Vault")


def _check_2_6(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.6", "Dns", "DNS")


def _check_2_7(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.7", "Arm", "Resource Manager")


def _check_2_8(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(
        security_client,
        subscription_id,
        "2.8",
        "OpenSourceRelationalDatabases",
        "Open-Source Relational Databases",
        "Microsoft Defender for open-source relational DBs enabled",
    )


def _check_2_9(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.9", "CosmosDbs", "Cosmos DB")


def _check_2_10(security_client: Any, subscription_id: str) -> CISCheckResult:
    return _plan(security_client, subscription_id, "2.10", "Containers", "Containers")


def _check_2_11(security_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 2.11 — Ensure auto-provisioning of Log Analytics agent is set to On."""
    result = CISCheckResult(
        check_id="2.11",
        title="Log Analytics agent auto-provisioning enabled",
        status=CheckStatus.ERROR,
        severity="medium",
        recommendation="Enable auto-provisioning of the Log Analytics agent in Defender for Cloud > Environment settings > Auto provisioning.",  # noqa: E501 (CIS remediation/log-filter string — kept verbatim for copy-paste)
        cis_section=_DEFENDER_SECTION,
    )
    result.evidence = ""
    enabled = malformed = False
    for setting in _read(result, lambda: security_client.auto_provisioning_settings.list()):
        name = getattr(setting, "name", None)
        if not isinstance(name, str) or not name.strip():
            malformed = True
            continue
        if name.lower() != "default":
            continue
        state = getattr(setting, "auto_provision", None)
        if isinstance(state, str) and state.lower() == "off":
            result.status = CheckStatus.FAIL
            result.evidence = "Auto-provisioning of the Log Analytics agent is 'Off', expected 'On'."
        elif isinstance(state, str) and state.lower() == "on":
            enabled = True
        else:
            malformed = True

    if malformed:
        result.evidence = (result.evidence + " Incomplete evaluation. Invalid auto-provisioning setting.").strip()
    if result.evidence:
        return result
    if enabled:
        result.status = CheckStatus.PASS
        result.evidence = "Auto-provisioning of the Log Analytics agent is enabled."
    else:
        result.status = CheckStatus.FAIL
        result.evidence = "No default auto-provisioning setting found."
    return result


def _notifications(contact: Any) -> bool | None:
    settings = getattr(contact, "alert_notifications", None)
    if settings is None:
        state = getattr(contact, "alert_notifications_state", None)
        level = getattr(contact, "alert_notifications_minimal_severity", None)
    else:
        state = getattr(settings, "state", None)
        level = getattr(settings, "minimal_severity", None)
    if not isinstance(state, str) or state.lower() not in {"on", "off"}:
        return None
    if state.lower() == "off":
        return False
    # Each documented minimum includes High. Unknown thresholds cannot prove it.
    if not isinstance(level, str) or level.lower() not in {"low", "medium", "high"}:
        return None
    return True


def _address(value: str) -> bool:
    """Accept ordinary unquoted mailbox syntax without DNS or delivery checks."""
    if len(value) > 254:
        return False
    local, _, domain = value.partition("@")
    if not _LOCAL_PART.fullmatch(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    return "." in domain and all(_DOMAIN_LABEL.fullmatch(part) for part in domain.split("."))


def _email(contact: Any) -> bool | None:
    value = getattr(contact, "emails", None)
    if not isinstance(value, str) or len(value) > _MAX_CONTACT_CHARS or not value.isprintable():
        return None
    if not value.strip():
        return False
    if not all(_address(item.strip()) for item in re.split("[;,]", value)):
        return None
    return True


def contact_checks(client: Any) -> tuple[CISCheckResult, CISCheckResult]:
    """Reduce one paged read to independent outcomes. Do not cache contact data."""
    email = CISCheckResult(
        check_id="2.12",
        title="Security contact email addresses configured",
        status=CheckStatus.ERROR,
        severity="medium",
        recommendation="Configure additional email addresses in Defender for Cloud > Environment settings > Email notifications.",
        cis_section=_DEFENDER_SECTION,
        evidence="",
    )
    alerts = CISCheckResult(
        check_id="2.13",
        title="Email notification for high-severity alerts enabled",
        status=CheckStatus.ERROR,
        severity="medium",
        recommendation="Enable email notifications for high severity alerts in Defender for Cloud > Environment settings > Email notifications.",  # noqa: E501
        cis_section=_DEFENDER_SECTION,
    )
    addresses: set[bool | None] = set()
    notifications: set[bool | None] = set()
    for contact in _read(email, lambda: client.security_contacts.list()):
        addresses.add(_email(contact))
        notifications.add(_notifications(contact))
    if email.evidence:
        alerts.evidence = email.evidence
        return email, alerts
    for result, observations, field, passed, failed in (
        (
            email,
            addresses,
            "email addresses",
            "Additional email addresses are configured for security contact notifications.",
            "No additional email addresses configured for security contact notifications.",
        ),
        (
            alerts,
            notifications,
            "alert state or minimum severity",
            "Email notifications for high severity alerts are enabled.",
            "Email notifications for high severity alerts are not enabled.",
        ),
    ):
        if None in observations:
            result.evidence = f"Incomplete evaluation. Missing or invalid security contact {field}."
        elif True in observations:
            result.status = CheckStatus.PASS
            result.evidence = passed
        else:
            result.status = CheckStatus.FAIL
            result.evidence = failed
    return email, alerts


def _check_2_12(security_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 2.12 — Ensure additional email addresses are configured for security alerts."""
    return contact_checks(security_client)[0]


def _check_2_13(security_client: Any, subscription_id: str) -> CISCheckResult:
    """CIS 2.13 — Ensure email notification for high severity alerts is enabled."""
    return contact_checks(security_client)[1]
