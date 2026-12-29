"""Key Vault checks must distinguish missing evidence from an empty subscription."""

from __future__ import annotations

import sys
from types import SimpleNamespace as Obj
from unittest.mock import Mock

import pytest

from agent_bom.cloud import azure_cis_benchmark as cis
from agent_bom.cloud.aws_cis_benchmark import CheckStatus

CHECKS = [getattr(cis, f"_check_8_{number}") for number in range(1, 8)]
DATA_CHECKS = [CHECKS[i] for i in (0, 1, 3, 4, 5)]


class ReadError(OSError):
    def __init__(self, status):
        self.status_code = status
        super().__init__("private-response-fragment")


def _vault(name):
    return Obj(name=name, id=f"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/{name}")


def _management(*vaults):
    client = Mock()
    client.vaults.list.return_value = vaults
    client.vaults.get.return_value = Obj(
        properties=Obj(
            enable_rbac_authorization=True, enable_soft_delete=True, enable_purge_protection=True, private_endpoint_connections=[object()]
        )
    )
    return client


def _data(monkeypatch, *pages):
    rows = iter(pages)

    def create(**_kwargs):
        page = next(rows)
        return Obj(list_properties_of_keys=lambda: page, list_properties_of_secrets=lambda: page)

    monkeypatch.setitem(sys.modules, "azure.identity", Obj(DefaultAzureCredential=object))
    monkeypatch.setitem(sys.modules, "azure.keyvault.keys", Obj(KeyClient=create))
    monkeypatch.setitem(sys.modules, "azure.keyvault.secrets", Obj(SecretClient=create))


def _partial(status, *records):
    yield from records
    raise ReadError(status)


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize(("status", "cause"), [(403, "denied"), (429, "throttled"), (503, "unavailable")])
def test_vault_list_errors_are_bounded_and_classified(check, status, cause):
    client = _management()
    client.vaults.list.return_value = _partial(status)
    result = check(client, "sub")
    assert result.status is CheckStatus.ERROR
    assert cause in result.evidence.lower()
    assert "private-response-fragment" not in result.evidence


@pytest.mark.parametrize("check", DATA_CHECKS)
@pytest.mark.parametrize(("status", "cause"), [(403, "denied"), (429, "throttled"), (503, "unavailable")])
def test_incomplete_data_never_certifies_other_vaults(check, status, cause, monkeypatch, caplog):
    _data(monkeypatch, [Obj(name="ok", expires_on="later", content_type="text")], _partial(status))
    result = check(_management(_vault("one"), _vault("two")), "sub")
    assert result.status is CheckStatus.ERROR
    assert cause in result.evidence.lower()
    assert "two" in result.resource_ids
    assert "private-response-fragment" not in result.evidence + caplog.text


@pytest.mark.parametrize("check", DATA_CHECKS)
def test_vault_item_page_failure_keeps_findings(check, monkeypatch):
    _data(monkeypatch, _partial(429, Obj(name="bad", expires_on=None, content_type=None)))
    result = check(_management(_vault("one")), "sub")
    assert result.status is CheckStatus.FAIL
    assert result.resource_ids == ["one/bad"]
    assert "throttled" in result.evidence


@pytest.mark.parametrize("check", [cis._check_8_3, cis._check_8_4, cis._check_8_5, cis._check_8_7])
def test_unknown_management_scope_is_incomplete(check):
    client = _management(_vault("one"))
    client.vaults.get.side_effect = ReadError(429)
    result = check(client, "sub")
    assert result.status is CheckStatus.ERROR
    assert "throttled" in result.evidence
    assert check(_management(Obj(name="missing")), "sub").status is CheckStatus.ERROR


def test_vault_list_page_failure_keeps_failures():
    client = _management()
    client.vaults.list.return_value = _partial(503, _vault("one"))
    client.vaults.get.return_value.properties.enable_soft_delete = False
    result = cis._check_8_3(client, "sub")
    assert result.status is CheckStatus.FAIL
    assert result.resource_ids == ["one"]
    assert "unavailable" in result.evidence


@pytest.mark.parametrize("check", CHECKS)
def test_successful_empty_subscription_is_not_applicable(check):
    result = check(_management(), "sub")
    assert result.status is CheckStatus.NOT_APPLICABLE and result.vacuous


def test_vault_client_unexpected_assertion_propagates():
    client = _management()
    client.vaults.list.side_effect = AssertionError("client contract")
    with pytest.raises(AssertionError, match="client contract"):
        cis._check_8_1(client, "sub")


def test_malformed_data_plane_name_never_builds_sdk_url(monkeypatch):
    create = Mock()
    monkeypatch.setitem(sys.modules, "azure.identity", Obj(DefaultAzureCredential=object))
    monkeypatch.setitem(sys.modules, "azure.keyvault.keys", Obj(KeyClient=create))
    result = cis._check_8_1(_management(_vault("bad/name")), "sub")
    assert result.status is CheckStatus.ERROR
    create.assert_not_called()


def test_vault_partial_failure_still_checks_next_vault(monkeypatch):
    _data(monkeypatch, _partial(403), [Obj(name="unknown", expires_on=None)])
    result = cis._check_8_1(_management(_vault("one"), _vault("two")), "sub")
    assert result.status is CheckStatus.FAIL
    assert result.resource_ids == ["two/unknown"]
    assert "data-plane access denied" in result.evidence


@pytest.mark.parametrize("mode", [False, None])
def test_vault_rbac_scope_excludes_only_confirmed_non_rbac(mode):
    client = _management(_vault("one"))
    client.vaults.get.return_value.properties.enable_rbac_authorization = mode
    result = cis._check_8_4(client, "sub")
    assert result.status is (CheckStatus.ERROR if mode is None else CheckStatus.NOT_APPLICABLE)
