"""Progressive lockout keyed by a keyed hash of (scope, identifier) so unknown names throttle identically."""

from __future__ import annotations

from ..clock import Clock
from ..db import Database, Tx
from ..errors import AccountLocked
from ..vault import KeyVault


class Throttle:
    def __init__(self, db: Database, vault: KeyVault, clock: Clock, *, max_failures: int = 5,
                 base_lock: float = 30.0, max_lock: float = 3600.0, decay: float = 1800.0):
        self.db, self.vault, self.clock = db, vault, clock
        self.max_failures, self.base_lock, self.max_lock, self.decay = max_failures, base_lock, max_lock, decay

    def key(self, scope: str, *parts: str) -> str:
        return self.vault.mac("throttle", scope + "\x1f" + "\x1f".join(parts))

    def check(self, tx: Tx, key: str) -> None:
        row = tx.one("SELECT locked_until FROM login_throttle WHERE key_mac=?", (key,))
        now = self.clock.now()
        if row and row["locked_until"] > now:
            raise AccountLocked("too many failed attempts", retry_after=row["locked_until"] - now)

    def failure(self, tx: Tx, key: str) -> float:
        """Record a failure; returns lock expiry (or 0.0 when not locked)."""
        now = self.clock.now()
        row = tx.one("SELECT failures, last_failure_at FROM login_throttle WHERE key_mac=?", (key,))
        failures = 1
        if row:
            failures = 1 if now - row["last_failure_at"] > self.decay else row["failures"] + 1
        locked_until = 0.0
        if failures >= self.max_failures:
            locked_until = now + min(self.max_lock, self.base_lock * (2 ** (failures - self.max_failures)))
        tx.execute(
            "INSERT INTO login_throttle(key_mac,failures,locked_until,last_failure_at) VALUES(?,?,?,?) "
            "ON CONFLICT(key_mac) DO UPDATE SET failures=excluded.failures, locked_until=excluded.locked_until, last_failure_at=excluded.last_failure_at",
            (key, failures, locked_until, now),
        )
        return locked_until

    def success(self, tx: Tx, key: str) -> None:
        tx.execute("DELETE FROM login_throttle WHERE key_mac=?", (key,))
