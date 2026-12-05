"""Where each stored-secret type lives, and how to read and replace its ciphertext in a row."""

from __future__ import annotations

import json
from dataclasses import dataclass

WEBHOOK_SEALED_PREFIX = "enc:v1:"

# Secret type names: the ``kind`` passed to ``open_stored_secret`` and reported by re-encryption.
CLOUD_CONNECTION = "cloud_connection"
ENDPOINT_CONNECTOR = "endpoint_connector"
EXPORT_DESTINATION = "export_destination"
MODEL_PROVIDER_KEY = "model_provider_key"
TICKETING_CONNECTION = "ticketing_connection"
WEBHOOK_SIGNING_SECRET = "webhook_signing_secret"


class RowFormatError(ValueError):
    """The row's secret column is not in the shape this secret type stores."""


@dataclass(frozen=True)
class SecretTarget:
    """One table column (or one field of a JSON document column) holding a sealed secret.

    ``prefix`` marks sealed values where the column can also hold plaintext:
    webhook signing secrets written while no at-rest key was configured.
    """

    kind: str
    table: str
    id_column: str
    column: str
    json_field: str = ""
    prefix: str = ""

    def extract(self, raw: str) -> tuple[str, bool] | None:
        """Return ``(value, is_plaintext)``, or None when the row holds no secret."""
        value = self._value(raw)
        if not value:
            return None
        if self.prefix:
            if value.startswith(self.prefix):
                return value[len(self.prefix) :], False
            return value, True
        return value, False

    def replace(self, raw: str, token: str) -> str:
        """Return the column value with the secret swapped for ``token``."""
        sealed = self.prefix + token
        if not self.json_field:
            return sealed
        document = self._document(raw)
        document[self.json_field] = sealed
        return json.dumps(document)

    def _value(self, raw: str) -> str:
        if not self.json_field:
            return raw or ""
        value = self._document(raw).get(self.json_field) or ""
        if not isinstance(value, str):
            raise RowFormatError(f"{self.kind} row field is not a string")
        return value

    def _document(self, raw: str) -> dict[str, object]:
        try:
            document = json.loads(raw)
        except (TypeError, ValueError):
            raise RowFormatError(f"{self.kind} row is not a JSON document") from None
        if not isinstance(document, dict):
            raise RowFormatError(f"{self.kind} row is not a JSON object")
        return document


TARGETS: tuple[SecretTarget, ...] = (
    SecretTarget(CLOUD_CONNECTION, "cloud_connections", "id", "external_id_encrypted"),
    SecretTarget(ENDPOINT_CONNECTOR, "endpoint_connections", "id", "secret"),
    SecretTarget(EXPORT_DESTINATION, "export_destinations", "id", "secret_encrypted"),
    SecretTarget(MODEL_PROVIDER_KEY, "model_provider_keys", "provider_key_id", "data", json_field="secret_encrypted"),
    SecretTarget(TICKETING_CONNECTION, "ticketing_connections", "id", "secret_encrypted"),
    SecretTarget(
        WEBHOOK_SIGNING_SECRET,
        "webhook_subscriptions",
        "subscription_id",
        "data",
        json_field="signing_secret",
        prefix=WEBHOOK_SEALED_PREFIX,
    ),
)

SECRET_KINDS: tuple[str, ...] = tuple(target.kind for target in TARGETS)
