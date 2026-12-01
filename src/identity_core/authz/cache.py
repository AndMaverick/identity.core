"""Authorization decision cache with dependency-precise invalidation.

Each entry stores the set of dependency keys its evaluation read. A published change drops exactly the
entries that depend on a changed key (inverted index). Entries also carry `valid_until`, the earliest
time at which a time-bounded grant, membership or delegation they relied on changes validity.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass

from ..changes import ChangeBus, Key


@dataclass
class _Entry:
    value: object
    deps: frozenset
    valid_until: float


class DecisionCache:
    def __init__(self, bus: ChangeBus, max_entries: int = 20_000):
        self.bus = bus
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple, _Entry] = OrderedDict()
        self._index: dict[Key, set[tuple]] = {}
        self.hits = self.misses = self.stores = self.refused = self.invalidated = self.evicted = 0
        bus.subscribe(self.invalidate)

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, key: tuple, now: float):
        with self._lock:
            e = self._entries.get(key)
            if e is None:
                self.misses += 1
                return None
            if now >= e.valid_until:
                self._drop(key)
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return e.value

    def put(self, key: tuple, value: object, deps: set[Key], valid_until: float, snapshot_tick: int) -> bool:
        """Store unless a dependency changed after the evaluation began (closes the read/invalidate race)."""
        with self._lock:
            if self.bus.changed_since(deps, snapshot_tick):
                self.refused += 1
                return False
            if key in self._entries:
                self._drop(key)
            self._entries[key] = _Entry(value, frozenset(deps), valid_until)
            for d in deps:
                self._index.setdefault(d, set()).add(key)
            self.stores += 1
            while len(self._entries) > self.max_entries:
                oldest = next(iter(self._entries))
                self._drop(oldest)
                self.evicted += 1
            return True

    def _drop(self, key: tuple) -> None:
        e = self._entries.pop(key, None)
        if e is None:
            return
        for d in e.deps:
            s = self._index.get(d)
            if s is not None:
                s.discard(key)
                if not s:
                    del self._index[d]

    def invalidate(self, keys: set[Key]) -> None:
        with self._lock:
            victims: set[tuple] = set()
            for k in keys:
                victims |= self._index.get(k, set())
            for v in victims:
                self._drop(v)
            self.invalidated += len(victims)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._index.clear()

    def stats(self) -> dict:
        total = self.hits + self.misses
        return {"entries": len(self._entries), "hits": self.hits, "misses": self.misses, "stores": self.stores,
                "refused_stale_stores": self.refused, "invalidated": self.invalidated, "evicted": self.evicted,
                "hit_ratio": (self.hits / total) if total else None}
