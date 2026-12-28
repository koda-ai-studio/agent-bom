### Fixed

- Queue concurrent PostgreSQL graph imports before checkout. Allow longer recovery windows for addressed graph reads and keyed gateway audit receipts.
- Persist post-decision events locally while the retry worker delivers them. Tool admission still requires a remote receipt.
