### Docs
- TRUST.md and SECURITY.md no longer call the audit log append-only without qualification. The application only appends to it and no API edits or deletes an entry; entries are HMAC-chained, so a row edited, deleted or cut from the tail directly in the database fails verification. The database does not refuse such changes, so restrict write access to it.

### CI
- Audit tamper evidence is tested on a live Postgres as well as SQLite: an edited row, edited details, a deleted middle row and a cut tail each fail `verify_integrity`. A static check keeps any new code path from editing or deleting audit rows.
- Two `agent-bom serve` processes sharing one Postgres key store show that a key revoked through one is refused by the other on its next request, with both verify caches warm.
