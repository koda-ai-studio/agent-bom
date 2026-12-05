"""Open stored secrets under their owning tenant and record, with an explicit legacy fallback.

Every write seals the secret with its tenant id and record id as AES-GCM
associated data (:func:`agent_bom.api.connection_crypto.encrypt_secret`).
Reads try that bound form first. Rows written before binding reached a call
site (legacy Fernet, or v2 sealed without context) still open, but only after
the bound form fails; each such read is counted per secret type and form and
logged once per process, never with the value. ``agent-bom db
reencrypt-secrets`` rewrites those rows, after which
``AGENT_BOM_STORED_SECRETS_REQUIRE_BOUND`` refuses the fallback.
"""

from __future__ import annotations

import logging
import threading

from agent_bom.api.connection_crypto import V2_PREFIX, ConnectionSecretError, decrypt_secret, encrypt_secret, open_v2
from agent_bom.api.stored_secrets.targets import (
    CLOUD_CONNECTION,
    ENDPOINT_CONNECTOR,
    EXPORT_DESTINATION,
    MODEL_PROVIDER_KEY,
    TICKETING_CONNECTION,
    WEBHOOK_SIGNING_SECRET,
)
from agent_bom.core.settings import env_bool

logger = logging.getLogger(__name__)

REQUIRE_BOUND_ENV = "AGENT_BOM_STORED_SECRETS_REQUIRE_BOUND"

# Forms a stored secret can be in, newest first.
STATE_CURRENT = "current"  # v2, bound to tenant and record, primary key
STATE_STALE_KEY = "stale_key"  # v2, bound, sealed under a non-primary key
STATE_UNBOUND = "unbound"  # v2 sealed without tenant/record context
STATE_LEGACY = "legacy"  # Fernet token from before the v2 envelope

_KIND_LABELS = {
    CLOUD_CONNECTION: "cloud connection",
    ENDPOINT_CONNECTOR: "endpoint connector",
    EXPORT_DESTINATION: "export destination",
    MODEL_PROVIDER_KEY: "model provider",
    TICKETING_CONNECTION: "ticketing connection",
    WEBHOOK_SIGNING_SECRET: "webhook signing",
}
_STATE_LABELS = {STATE_UNBOUND: "unbound", STATE_LEGACY: "legacy"}

_FALLBACK_COUNTS: dict[tuple[str, str], int] = {}
_FALLBACK_LOCK = threading.Lock()


def inspect_stored_secret(token: str, *, tenant_id: str, record_id: str) -> tuple[str, str]:
    """Open a stored secret and report its form: one of the ``STATE_*`` values.

    The bound form is tried first; v2 written without context is tried only when
    that fails. Raises :class:`ConnectionSecretError` when no form opens.
    """
    if not tenant_id or not record_id:
        raise ConnectionSecretError("A stored secret is opened only with its owning tenant and record id.")
    if not token:
        raise ConnectionSecretError("No connection secret ciphertext to decrypt.")
    if not token.startswith(V2_PREFIX):
        return decrypt_secret(token), STATE_LEGACY
    try:
        plaintext, index = open_v2(token, tenant_id, record_id)
    except ConnectionSecretError:
        return open_v2(token, "", "")[0], STATE_UNBOUND
    return plaintext, STATE_CURRENT if index == 0 else STATE_STALE_KEY


def _note_fallback(kind: str, state: str) -> None:
    with _FALLBACK_LOCK:
        count = _FALLBACK_COUNTS.get((kind, state), 0) + 1
        _FALLBACK_COUNTS[(kind, state)] = count
    if count == 1:
        # Fixed labels only: the log line never carries a value read from storage.
        logger.warning(
            "stored %s credential read through the %s fallback; run `agent-bom db reencrypt-secrets` to bind it",
            _KIND_LABELS.get(kind, "other"),
            _STATE_LABELS.get(state, "other"),
        )


def open_stored_secret(token: str, *, kind: str, tenant_id: str, record_id: str) -> str:
    """Decrypt a stored secret owned by ``tenant_id``/``record_id``.

    Bound v2 ciphertext opens only under the same tenant and record. Rows not yet
    rebound (legacy Fernet, v2 without context) still open, are counted per
    ``kind`` and form, and are logged once per process without the secret. With
    ``AGENT_BOM_STORED_SECRETS_REQUIRE_BOUND`` set they are refused.
    """
    plaintext, state = inspect_stored_secret(token, tenant_id=tenant_id, record_id=record_id)
    if state in (STATE_UNBOUND, STATE_LEGACY):
        if env_bool(REQUIRE_BOUND_ENV, on_invalid="default"):
            raise ConnectionSecretError(
                f"Stored {kind} secret is not bound to its tenant and record and {REQUIRE_BOUND_ENV} is set; "
                "run `agent-bom db reencrypt-secrets`."
            )
        _note_fallback(kind, state)
    return plaintext


def fallback_counts() -> dict[tuple[str, str], int]:
    """Fallback reads since process start, keyed by (secret type, form)."""
    with _FALLBACK_LOCK:
        return dict(_FALLBACK_COUNTS)


def reset_fallback_counts() -> None:
    with _FALLBACK_LOCK:
        _FALLBACK_COUNTS.clear()


__all__ = [
    "CLOUD_CONNECTION",
    "ENDPOINT_CONNECTOR",
    "EXPORT_DESTINATION",
    "MODEL_PROVIDER_KEY",
    "REQUIRE_BOUND_ENV",
    "STATE_CURRENT",
    "STATE_LEGACY",
    "STATE_STALE_KEY",
    "STATE_UNBOUND",
    "TICKETING_CONNECTION",
    "WEBHOOK_SIGNING_SECRET",
    "ConnectionSecretError",
    "encrypt_secret",
    "fallback_counts",
    "inspect_stored_secret",
    "open_stored_secret",
    "reset_fallback_counts",
]
