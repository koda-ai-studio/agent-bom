### Fixed

- Crowded graph pages in SQLite and Postgres now give connected ranked nodes a recorded relationship before spending the remaining edge budget on additional links. The fallback looks up those relationships in a single statement.
