"""Change publication for precise cache invalidation and consistency tokens.

Every write that can affect an authorization decision calls `ChangeBus.record(tx, org, keys)`
inside its own transaction. The per-org revision is bumped and persisted in that same transaction;
on commit the keys are published (their version stamped with a global tick) and listeners (the
decision cache) drop dependent entries. A reader snapshots the tick *before* reading, and a cache
store is refused if any dependency key was published after that tick. That ordering closes the
read-old-data / store-after-invalidation race.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterable
from typing import Any

from .db import Database, Tx

Key = tuple[Any, ...]


class ChangeBus:
    MAX_KEYS = 200_000

    def __init__(self, db: Database):
        self.db = db
        self._lock = threading.Lock()
        self._tick = 0
        self._floor = 0
        self._key_tick: dict[Key, int] = {}
        self._rev: dict[str, int] = {}
        self._listeners: list[Callable[[set[Key]], None]] = []

    def subscribe(self, fn: Callable[[set[Key]], None]) -> None:
        self._listeners.append(fn)

    def tick(self) -> int:
        with self._lock:
            return self._tick

    def key_tick(self, key: Key) -> int:
        with self._lock:
            return self._key_tick.get(key, self._floor)

    def changed_since(self, keys: Iterable[Key], tick: int) -> bool:
        with self._lock:
            return any(self._key_tick.get(k, self._floor) > tick for k in keys)

    def revision(self, org_id: str) -> int:
        with self._lock:
            cached = self._rev.get(org_id)
        if cached is not None:
            return cached
        row = self.db.one("SELECT revision FROM org_revision WHERE org_id=?", (org_id,))
        rev = int(row["revision"]) if row else 0
        with self._lock:
            return self._rev.setdefault(org_id, rev)

    def record(self, tx: Tx, org_id: str, keys: Iterable[Key]) -> int:
        keyset = set(keys)
        tx.execute(
            "INSERT INTO org_revision(org_id,revision) VALUES(?,1) ON CONFLICT(org_id) DO UPDATE SET revision=revision+1",
            (org_id,),
        )
        rev = int(tx.agg("SELECT revision FROM org_revision WHERE org_id=?", (org_id,))["revision"])

        def publish() -> None:
            with self._lock:
                self._tick += 1
                for k in keyset:
                    self._key_tick[k] = self._tick
                if len(self._key_tick) > self.MAX_KEYS:
                    # Bounded memory: forget per-key history; readers that started earlier are refused stores.
                    self._key_tick.clear()
                    self._floor = self._tick
                self._rev[org_id] = max(self._rev.get(org_id, 0), rev)
            for fn in self._listeners:
                fn(keyset)

        tx.on_commit(publish)
        return rev
