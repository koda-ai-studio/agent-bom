"""Exercise Defender reads through the Azure benchmark's public check dispatch."""

from types import SimpleNamespace as Record
from unittest.mock import Mock

import pytest

from agent_bom.cloud import azure_cis_benchmark as benchmark
from agent_bom.cloud.aws_cis_benchmark import CheckStatus


class ProviderError(Exception):
    def __init__(self, code):
        super().__init__("private provider response")
        self.status_code = code


def evaluate(check, client):
    return getattr(benchmark, f"_check_2_{check}")(client, "example-sub")


@pytest.mark.parametrize("check", range(1, 14))
@pytest.mark.parametrize(("code", "label"), [(403, "denied"), (429, "throttled"), (503, "unavailable")])
def test_incomplete_reads_never_claim_a_clean_or_inapplicable_control(check, code, label):
    client = Mock()
    for operation in (client.pricings.get, client.security_contacts.list, client.auto_provisioning_settings.list):
        operation.side_effect = ProviderError(code)
    result = evaluate(check, client)
    assert result.status == CheckStatus.ERROR
    assert label in result.evidence.lower()
    assert "private" not in result.evidence


@pytest.mark.parametrize("check", range(1, 11))
def test_pricing_accepts_only_recognized_tiers(check):
    client = Mock()
    for value, expected in (
        ("Standard", CheckStatus.PASS),
        ("Free", CheckStatus.FAIL),
        (None, CheckStatus.ERROR),
        ("private tag", CheckStatus.ERROR),
        (42, CheckStatus.ERROR),
    ):
        client.pricings.get.return_value = Record(pricing_tier=value)
        result = evaluate(check, client)
        assert result.status == expected
        assert "private" not in result.evidence


@pytest.mark.parametrize("check", [11, 12, 13])
def test_absence_requires_a_complete_enumeration(check):
    client = Mock()
    read = client.auto_provisioning_settings.list if check == 11 else client.security_contacts.list
    read.return_value = []
    assert evaluate(check, client).status == CheckStatus.FAIL
    read.return_value = [
        Record(
            name="default",
            auto_provision="On",
            emails="ops@example.invalid",
            alert_notifications_state="On",
            alert_notifications_minimal_severity="High",
        )
    ]
    assert evaluate(check, client).status == CheckStatus.PASS
    read.return_value = [Record(name="default", auto_provision="private field", emails=42, alert_notifications_state="private field")]
    result = evaluate(check, client)
    assert result.status == CheckStatus.ERROR
    assert "private" not in result.evidence


@pytest.mark.parametrize("check", [11, 12, 13])
def test_later_page_failure_preserves_observed_evidence(check):
    def partial():
        yield Record(name="default", auto_provision="Off", emails="ops@example.invalid", alert_notifications=Record(state="On"))
        raise ProviderError(429)

    client = Mock()
    read = client.auto_provisioning_settings.list if check == 11 else client.security_contacts.list
    read.return_value = partial()
    result = evaluate(check, client)
    assert result.status == (CheckStatus.FAIL if check == 11 else CheckStatus.ERROR)
    assert "throttled" in result.evidence.lower()
    assert "1 record" in result.evidence
    assert "example.invalid" not in result.evidence


def test_unrelated_programming_fault_is_visible():
    client = Mock()
    client.pricings.get.side_effect = AssertionError("client bug")
    with pytest.raises(AssertionError):
        evaluate(6, client)


@pytest.mark.parametrize("state", ["On", "Off"])
def test_invalid_setting_cannot_erase_failure_or_create_pass(state):
    client = Mock()
    client.auto_provisioning_settings.list.return_value = [Record(name="default", auto_provision=state), Record()]
    result = evaluate(11, client)
    assert result.status == (CheckStatus.ERROR if state == "On" else CheckStatus.FAIL)
    assert "Incomplete" in result.evidence
    if state == "Off":
        assert "Off" in result.evidence


def test_real_sdk_http_error_is_classified_without_message():
    azure = pytest.importorskip("azure.core.exceptions")
    client = Mock()
    exc = azure.HttpResponseError(message="private provider response")
    exc.status_code = 403
    client.pricings.get.side_effect = exc
    result = evaluate(6, client)
    assert result.status == CheckStatus.ERROR
    assert "denied" in result.evidence and "private" not in result.evidence


@pytest.mark.parametrize(
    "value",
    [
        " ; ; ",
        ",",
        "private",
        "@example.invalid",
        "a..b@example.invalid",
        "ops@-bad.invalid",
        "ops@example.invalid;private",
        "ops@example.invalid\r\nprivate",
        "ops@example.invalid,,ops@example.invalid",
        "a" * 65 + "@example.invalid",
        "a@b",
        "ops@exa_mple.invalid",
        "ops@example.invalid;" * 5000,
    ],
)
def test_invalid_address_is_incomplete_even_with_valid_contact(value):
    client = Mock()
    client.security_contacts.list.return_value = [Record(emails="ops@example.invalid"), Record(emails=value)]
    result = evaluate(12, client)
    assert result.status == CheckStatus.ERROR
    assert "private" not in result.evidence and "@" not in result.evidence


@pytest.mark.parametrize(
    "value", ["ops+alerts@example.invalid", "a@example.invalid; b@sub.example.invalid", "a@example.invalid, b@example.invalid"]
)
def test_valid_addresses_are_never_echoed(value):
    client = Mock()
    client.security_contacts.list.return_value = [Record(emails=value)]
    result = evaluate(12, client)
    assert result.status == CheckStatus.PASS
    assert "@" not in result.evidence


@pytest.mark.parametrize("level", [None, "", "private", "Critical", 1, False])
def test_unknown_alert_threshold_does_not_confirm_high_alerts(level):
    client = Mock()
    client.security_contacts.list.return_value = [Record(alert_notifications=Record(state="On", minimal_severity=level))]
    result = evaluate(13, client)
    assert result.status == CheckStatus.ERROR
    assert "private" not in result.evidence


@pytest.mark.parametrize("level", ["High", "medium", "LOW"])
def test_high_alerts_at_all_supported_thresholds(level):
    client = Mock()
    client.security_contacts.list.return_value = [Record(alert_notifications=Record(state="On", minimal_severity=level))]
    assert evaluate(13, client).status == CheckStatus.PASS


def test_explicitly_disabled_notifications_need_no_threshold():
    client = Mock()
    client.security_contacts.list.return_value = [Record(alert_notifications=Record(state="Off"))]
    assert evaluate(13, client).status == CheckStatus.FAIL


def test_contact_snapshot_is_scoped_to_each_benchmark_run(monkeypatch):
    import sys

    sdk = Mock()
    monkeypatch.setitem(sys.modules, "azure.mgmt.security", sdk)
    client = sdk.SecurityCenter.return_value
    read = client.security_contacts.list
    read.side_effect = [
        iter([Record(emails="ops@example.invalid", alert_notifications=Record(state="On", minimal_severity="High"))]),
        iter([Record(emails="", alert_notifications=Record(state="Off"))]),
    ]
    for sub, expected in [("first", CheckStatus.PASS), ("second", CheckStatus.FAIL)]:
        report = benchmark.run_benchmark(sub, checks=["2.12", "2.13"], credential=object())
        assert [(item.check_id, item.status) for item in report.checks] == [("2.12", expected), ("2.13", expected)]
    assert read.call_count == 2


def test_unexpected_client_error_does_not_expose_provider_payload(monkeypatch, caplog):
    import sys

    sdk = Mock()
    monkeypatch.setitem(sys.modules, "azure.mgmt.security", sdk)
    sdk.SecurityCenter.side_effect = RuntimeError("private provider message")
    result = benchmark.run_benchmark("sub", checks=["2.13"], credential=object()).checks[0]
    assert result.status == CheckStatus.ERROR
    assert "private provider message" not in result.evidence + caplog.text


def test_sdk_contact_shape():
    models = pytest.importorskip("azure.mgmt.security.v2020_01_01_preview.models")
    client = Mock()
    contact = models.SecurityContact(
        emails=" ; ; ", alert_notifications=models.SecurityContactPropertiesAlertNotifications(state="On", minimal_severity="Unknown")
    )
    client.security_contacts.list.return_value = [contact]
    assert [evaluate(n, client).status for n in (12, 13)] == [CheckStatus.ERROR, CheckStatus.ERROR]


@pytest.mark.parametrize("check", [11, 12, 13])
def test_truncated_reads_do_not_pass(check):
    client = Mock()
    read = client.auto_provisioning_settings.list if check == 11 else client.security_contacts.list
    record = Record(
        name="default", auto_provision="On", emails="ops@example.invalid", alert_notifications=Record(state="On", minimal_severity="High")
    )
    read.return_value = iter([record] * 1001)
    result = evaluate(check, client)
    assert result.status == CheckStatus.ERROR
    assert "limit" in result.evidence


def test_flat_notification_state_alone_cannot_confirm_threshold():
    client = Mock()
    client.security_contacts.list.return_value = [Record(alert_notifications_state="On")]
    assert evaluate(13, client).status == CheckStatus.ERROR


def test_failed_contact_read_is_shared_without_disclosing_partial_data(monkeypatch):
    import sys

    sdk = Mock()
    monkeypatch.setitem(sys.modules, "azure.mgmt.security", sdk)
    read = sdk.SecurityCenter.return_value.security_contacts.list
    read.side_effect = ProviderError(403)
    report = benchmark.run_benchmark("example", checks=["2.12", "2.13"], credential=object())
    assert len(report.checks) == 2
    assert all(r.status == CheckStatus.ERROR and "denied" in r.evidence and "private" not in r.evidence for r in report.checks)
    read.assert_called_once_with()
