"""SQLite persistence: one serialized connection, WAL, explicit transactions, ordered migrations.

Design (see docs/adr/0002-sqlite-persistence.md): a single connection guarded by a re-entrant
lock gives every authorization evaluation a consistent snapshot and makes commit-then-invalidate
ordering simple to reason about. A POSIX advisory lock enforces a single writer process per
database file so the in-process decision cache can never miss an external change.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from importlib import resources
from pathlib import Path
from typing import Any

from .errors import DatabaseLockedError, MigrationError

try:  # POSIX only; see LIMITATIONS.md
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]


def create_private_file(path: str | Path, *, exclusive: bool = False) -> None:
    """Create `path` with mode 0600 if it does not exist (SQLite then gives its -wal and -shm files the same mode).

    The database, its journal and every backup hold all sealed secrets and keyed secret hashes; creating them with the
    process umask (usually 0644) would leave them readable by other local users until somebody narrowed the mode. An
    existing file is never touched. With `exclusive`, an existing file is an error (used for backups).
    """
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else 0)
    os.close(os.open(path, flags, 0o600))


class Tx:
    """Handle valid only inside `Database.tx()`; carries commit/rollback hooks."""

    def __init__(self, db: Database):
        self._db = db
        self._commit_hooks: list[Callable[[], None]] = []
        self._rollback_hooks: list[Callable[[], None]] = []

    def execute(self, sql: str, params: tuple | list | dict = ()) -> sqlite3.Cursor:
        return self._db._conn.execute(sql, params)

    def all(self, sql: str, params: tuple | list | dict = ()) -> list[sqlite3.Row]:
        return self._db._conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple | list | dict = ()) -> sqlite3.Row | None:
        return self._db._conn.execute(sql, params).fetchone()

    def agg(self, sql: str, params: tuple | list | dict = ()) -> sqlite3.Row:
        """One row that must exist (aggregate queries and rows guarded by a foreign key)."""
        row = self._db._conn.execute(sql, params).fetchone()
        if row is None:  # pragma: no cover (aggregates always yield a row)
            raise LookupError("expected a row")
        return row

    def on_commit(self, fn: Callable[[], None]) -> None:
        self._commit_hooks.append(fn)

    def on_rollback(self, fn: Callable[[], None]) -> None:
        self._rollback_hooks.append(fn)


class Database:
    def __init__(self, path: str | Path = ":memory:", *, synchronous: str = "FULL", busy_timeout_ms: int = 5000):
        self.path = str(path)
        self.memory = self.path == ":memory:"
        self._lock = threading.RLock()
        self._lockfile: Any = None
        if not self.memory:
            self._acquire_file_lock()
            create_private_file(self.path)
        self._conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        self._conn.execute("PRAGMA foreign_keys=ON")
        if not self.memory:
            self._conn.execute("PRAGMA journal_mode=WAL")
        if synchronous.upper() not in ("OFF", "NORMAL", "FULL", "EXTRA"):
            raise ValueError("invalid synchronous mode")
        self._conn.execute(f"PRAGMA synchronous={synchronous.upper()}")
        self._depth = 0
        self._tx_stack: list[Tx] = []
        self._sp = 0
        self.closed = False

    # -- single writer process -------------------------------------------------
    def _acquire_file_lock(self) -> None:
        if fcntl is None:  # pragma: no cover
            return
        lf = open(self.path + ".lock", "a+b")  # noqa: SIM115 (held for the object lifetime)
        try:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            lf.close()
            raise DatabaseLockedError(f"database {self.path} is open in another process") from exc
        self._lockfile = lf

    # -- transactions -----------------------------------------------------------
    @contextmanager
    def tx(self) -> Iterator[Tx]:
        with self._lock:
            if self._depth == 0:
                self._conn.execute("BEGIN IMMEDIATE")
                tx = Tx(self)
                self._tx_stack = [tx]
                self._depth = 1
                try:
                    yield tx
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    self._depth = 0
                    self._tx_stack = []
                    for fn in tx._rollback_hooks:
                        fn()
                    raise
                else:
                    self._conn.execute("COMMIT")
                    self._depth = 0
                    self._tx_stack = []
                    for fn in tx._commit_hooks:
                        fn()
            else:
                outer = self._tx_stack[0]
                self._sp += 1
                name = f"sp{self._sp}"
                marks = (len(outer._commit_hooks), len(outer._rollback_hooks))
                self._conn.execute(f"SAVEPOINT {name}")
                self._depth += 1
                try:
                    yield outer
                except BaseException:
                    self._conn.execute(f"ROLLBACK TO {name}")
                    self._conn.execute(f"RELEASE {name}")
                    del outer._commit_hooks[marks[0] :]
                    del outer._rollback_hooks[marks[1] :]
                    raise
                else:
                    self._conn.execute(f"RELEASE {name}")
                finally:
                    self._depth -= 1

    @contextmanager
    def snapshot(self) -> Iterator[Tx]:
        """Hold the lock for a multi-statement consistent read. Inside a tx it joins that tx."""
        with self._lock:
            if self._depth:
                yield self._tx_stack[0]
            else:
                yield Tx(self)

    def all(self, sql: str, params: tuple | list | dict = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple | list | dict = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def agg(self, sql: str, params: tuple | list | dict = ()) -> sqlite3.Row:
        """One row that must exist (aggregate queries)."""
        row = self.one(sql, params)
        if row is None:  # pragma: no cover (aggregates always yield a row)
            raise LookupError("expected a row")
        return row

    def execute(self, sql: str, params: tuple | list | dict = ()) -> None:
        with self.tx() as tx:
            tx.execute(sql, params)

    # -- operations ---------------------------------------------------------------
    def integrity_check(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._conn.execute("PRAGMA integrity_check").fetchall()]

    def backup(self, dest: str | Path) -> None:
        """Online consistent backup using the SQLite backup API."""
        if not Path(dest).exists():
            create_private_file(dest)
        target = sqlite3.connect(str(dest))
        try:
            with self._lock:
                self._conn.backup(target)
        finally:
            target.close()

    def close(self) -> None:
        with self._lock:
            if self.closed:
                return
            self.closed = True
            if not self.memory:
                try:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:  # pragma: no cover
                    pass
            self._conn.close()
            if self._lockfile is not None:
                self._lockfile.close()
                self._lockfile = None


# ---------------------------------------------------------------------------------------
# Migrations
# ---------------------------------------------------------------------------------------


def _migration_files() -> list[tuple[int, str, str]]:
    out = []
    root = resources.files("identity_core").joinpath("migrations")
    for entry in root.iterdir():
        name = entry.name
        if name.endswith(".sql") and name[:4].isdigit():
            out.append((int(name[:4]), name[5:-4], entry.read_text(encoding="utf-8")))
    out.sort()
    versions = [v for v, _, _ in out]
    if versions != list(range(1, len(versions) + 1)):
        raise MigrationError("migration versions must be contiguous starting at 1")
    return out


def _checksum(sql: str) -> str:
    return hashlib.sha256(sql.encode()).hexdigest()


def migrate(db: Database, *, target: int | None = None) -> int:
    """Apply pending migrations in order. Each runs in its own transaction.

    Refuses to run if the database records a migration this code does not know (database is
    newer than the software) or if an applied migration's checksum no longer matches its file.
    """
    files = _migration_files()
    with db.tx() as tx:
        tx.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations("
            "version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at REAL NOT NULL)"
        )
    applied = {r["version"]: r["checksum"] for r in db.all("SELECT version, checksum FROM schema_migrations")}
    known = {v for v, _, _ in files}
    unknown = set(applied) - known
    if unknown:
        raise MigrationError(f"database has migrations unknown to this release: {sorted(unknown)}")
    for v, name, sql in files:
        if v in applied and applied[v] != _checksum(sql):
            raise MigrationError(f"migration {v:04d}_{name} was modified after being applied")
    import time

    current = max(applied) if applied else 0
    for v, name, sql in files:
        if v in applied or (target is not None and v > target):
            continue
        with db.tx() as tx:
            for stmt in _split_statements(sql):
                tx.execute(stmt)
            tx.execute(
                "INSERT INTO schema_migrations(version,name,checksum,applied_at) VALUES(?,?,?,?)",
                (v, name, _checksum(sql), time.time()),
            )
        current = v
    return current


def latest_version() -> int:
    """The newest schema version this release knows."""
    return max(v for v, _, _ in _migration_files())


def schema_version(db: Database) -> int:
    try:
        row = db.agg("SELECT MAX(version) AS v FROM schema_migrations")
    except sqlite3.OperationalError:
        return 0
    return int(row["v"] or 0)


def _split_statements(sql: str) -> list[str]:
    """Split on ';' at statement ends. Migration files must not contain ';' inside literals."""
    out = []
    for part in sql.split(";"):
        lines = [ln for ln in part.splitlines() if not ln.strip().startswith("--")]
        stmt = "\n".join(lines).strip()
        if stmt:
            out.append(stmt)
    return out


def open_database(path: str | Path = ":memory:", **kw: Any) -> Database:
    db = Database(path, **kw)
    try:
        migrate(db)
    except BaseException:
        db.close()
        raise
    return db
