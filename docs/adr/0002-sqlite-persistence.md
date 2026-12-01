# 0002. SQLite, one serialized connection, single-writer lock

Status: accepted (implemented). This is the record `db.py` refers to.

## Context
Authorization decisions must read a consistent snapshot; a decision cache must never miss an external change; operational simplicity matters more than horizontal scale at this stage.

## Decision
One SQLite connection (WAL, `synchronous=FULL`) guarded by a re-entrant lock; `BEGIN IMMEDIATE` for every transaction, nested use as savepoints; reads for authorization run in a snapshot. A POSIX advisory lock on `<db>.lock` allows exactly one writer process per file. Migrations are ordered SQL files with checksums recorded; a database newer than the software or an edited applied migration is refused.

## Consequences
- Commit-then-invalidate ordering is simple to reason about (see 0005), and the in-process cache cannot be made stale by another process because there is none.
- No clustering or horizontal scaling; throughput limited by the single connection. Durable writes cost one fsync each with `FULL`.
- Backup uses SQLite's online backup API; restore requires the server stopped.
- A CLI command that opens the database cannot run while the server holds the lock (documented in OPERATIONS).

## Evidence
`tests/test_db.py`, `tests/test_cli.py` (backup, restore, lock), `tests/test_authz_cache.py`.
