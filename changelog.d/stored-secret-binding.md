### Security
- Every stored secret (cloud connections, endpoint connectors, export destinations, model provider keys, ticketing connections and webhook signing secrets) is now sealed to its tenant and record, so a ciphertext copied to another tenant's or record's row no longer decrypts. Rows written by earlier releases still open through a fallback that is counted and logged once per type; `AGENT_BOM_STORED_SECRETS_REQUIRE_BOUND=true` refuses it.
- An ML-DSA-65 compliance signing key set without a usable Ed25519 key now stops API startup with a configuration error instead of being silently ignored.

### Added
- `agent-bom db reencrypt-secrets` rewrites legacy Fernet, unbound and old-key stored secrets as bound AES-256-GCM under the primary connections key, completing key rotation. It runs in batches per tenant (through the maintenance role on Postgres), is idempotent and resumable, never prints values, writes one audit entry per run, supports `--dry-run`, and exits 1 on any row it cannot decrypt.
