from __future__ import annotations

import sqlite3
import threading

import pytest

from identity_core import db as dbm
from identity_core.errors import DatabaseLockedError, MigrationError


def test_migrations_apply_and_are_idempotent(tmp_path):
    d = dbm.open_database(tmp_path / "a.db")
    v = dbm.schema_version(d)
    assert v >= 3
    assert dbm.migrate(d) == v  # second run is a no-op
    assert d.one("PRAGMA journal_mode")[0] == "wal"
    assert d.one("PRAGMA foreign_keys")[0] == 1
    d.close()


def test_modified_migration_is_detected(tmp_path):
    d = dbm.open_database(tmp_path / "a.db")
    d.execute("UPDATE schema_migrations SET checksum='deadbeef' WHERE version=1")
    with pytest.raises(MigrationError, match="modified"):
        dbm.migrate(d)
    d.close()


def test_database_newer_than_software_is_refused(tmp_path):
    d = dbm.open_database(tmp_path / "a.db")
    d.execute("INSERT INTO schema_migrations(version,name,checksum,applied_at) VALUES(999,'future','x',0)")
    with pytest.raises(MigrationError, match="unknown"):
        dbm.migrate(d)
    d.close()


def test_failed_migration_rolls_back(tmp_path, monkeypatch):
    d = dbm.Database(tmp_path / "a.db")
    files = dbm._migration_files()
    monkeypatch.setattr(dbm, "_migration_files", lambda: [*files[:1], (2, "bad", "CREATE TABLE t(x); INSERT INTO nope VALUES(1)")])
    with pytest.raises(sqlite3.OperationalError):
        dbm.migrate(d)
    assert dbm.schema_version(d) == 1
    assert d.one("SELECT name FROM sqlite_master WHERE name='t'") is None
    d.close()


def test_single_writer_process_lock(tmp_path):
    d = dbm.open_database(tmp_path / "a.db")
    with pytest.raises(DatabaseLockedError):
        dbm.Database(tmp_path / "a.db")
    d.close()
    dbm.Database(tmp_path / "a.db").close()  # released on close


def test_transaction_commit_rollback_and_hooks():
    d = dbm.open_database()
    log = []
    with pytest.raises(RuntimeError), d.tx() as tx:
        tx.execute("INSERT INTO meta VALUES('k','v')")
        tx.on_commit(lambda: log.append("commit"))
        tx.on_rollback(lambda: log.append("rollback"))
        raise RuntimeError
    assert log == ["rollback"] and d.one("SELECT * FROM meta") is None
    with d.tx() as tx:
        tx.execute("INSERT INTO meta VALUES('k','v')")
        tx.on_commit(lambda: log.append("commit"))
    assert log == ["rollback", "commit"] and d.one("SELECT value FROM meta")[0] == "v"


def test_nested_savepoint_rolls_back_only_inner_and_drops_inner_hooks():
    d = dbm.open_database()
    log = []
    with d.tx() as tx:
        tx.execute("INSERT INTO meta VALUES('outer','1')")
        tx.on_commit(lambda: log.append("outer"))
        with pytest.raises(ValueError), d.tx() as inner:
            inner.execute("INSERT INTO meta VALUES('inner','1')")
            inner.on_commit(lambda: log.append("inner"))
            raise ValueError
    assert [r[0] for r in d.all("SELECT key FROM meta")] == ["outer"]
    assert log == ["outer"]


def test_concurrent_writers_are_serialised():
    d = dbm.open_database()
    d.execute("CREATE TABLE counter(n INTEGER)")
    d.execute("INSERT INTO counter VALUES(0)")

    def work():
        for _ in range(50):
            with d.tx() as tx:
                n = tx.one("SELECT n FROM counter")[0]
                tx.execute("UPDATE counter SET n=?", (n + 1,))

    ts = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert d.one("SELECT n FROM counter")[0] == 400


def test_backup_is_consistent_and_integrity_ok(tmp_path):
    d = dbm.open_database(tmp_path / "a.db")
    d.execute("INSERT INTO meta VALUES('x','1')")
    d.backup(tmp_path / "b.db")
    assert d.integrity_check() == ["ok"]
    d.close()
    c = sqlite3.connect(tmp_path / "b.db")
    assert c.execute("SELECT value FROM meta WHERE key='x'").fetchone()[0] == "1"
