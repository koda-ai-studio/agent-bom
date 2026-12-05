"""Open a registered model-provider key under its own tenant and record id."""

from __future__ import annotations

from agent_bom.api.model_key_broker import ModelKeyBrokerError, ModelProviderKey
from agent_bom.api.stored_secrets.binding import MODEL_PROVIDER_KEY, ConnectionSecretError, open_stored_secret


def unseal_provider_key(provider_key: ModelProviderKey) -> str:
    """Decrypt the provider key; failures surface only as ``sealing_failed``, never with key or ciphertext detail."""
    try:
        return open_stored_secret(
            provider_key.secret_encrypted,
            kind=MODEL_PROVIDER_KEY,
            tenant_id=provider_key.tenant_id,
            record_id=provider_key.provider_key_id,
        )
    except ConnectionSecretError as exc:
        raise ModelKeyBrokerError("Unable to unseal the provider key.", reason="sealing_failed") from exc
