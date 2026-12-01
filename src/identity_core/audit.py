"""Tamper-evident, per-organization audit history.

Each entry's MAC is HMAC-SHA256(audit key, canonical entry || previous MAC), forming a chain per org.
Detects: modified entries, deleted or reordered entries, inserted entries, and (given an externally
stored checkpoint) truncation of the tail. An attacker who also holds the master key can re-chain;
that is a documented limit (SECURITY.md).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .clock import Clock
from .db import Database, Tx
from .util import canonical_json, consteq
from .vault import KeyVault

GENESIS = "0" * 64
_SECRET_KEY_RE = re.compile(r"pass(word)?|secret|token|authorization|credential|code_verifier|hash|private|mac$|otp", re.I)
MAX_DETAIL_BYTES = 8192


def scrub(value: Any, depth: int = 0) -> Any:
    """Defense in depth: never let secret-looking fields reach audit or logs."""
    if depth > 8:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {
            str(k): ("[REDACTED]" if _SECRET_KEY_RE.search(str(k)) else scrub(v, depth + 1)) for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [scrub(v, depth + 1) for v in value[:100]]
    if isinstance(value, str):
        return value[:512]
    return value


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    count: int
    head: str
    bad_seq: int | None = None
    reason: str = ""


class AuditLog:
    def __init__(self, db: Database, vault: KeyVault, clock: Clock):
        self.db, self.vault, self.clock = db, vault, clock

    def _mac(self, entry: dict, prev: str) -> str:
        return self.vault.mac("audit", canonical_json(entry) + b"|" + prev.encode())

    def record(self, tx: Tx, org_id: str, actor: str, action: str, target: str = "", detail: dict | None = None) -> int:
        last = tx.one("SELECT seq, mac FROM audit_log WHERE org_id=? ORDER BY seq DESC LIMIT 1", (org_id,))
        seq = (last["seq"] + 1) if last else 1
        prev = last["mac"] if last else GENESIS
        clean = scrub(detail or {})
        if len(canonical_json(clean)) > MAX_DETAIL_BYTES:
            clean = {"truncated": True}
        ts = self.clock.now()
        entry = {"org": org_id, "seq": seq, "ts": ts, "actor": actor, "action": action, "target": target, "detail": clean}
        mac = self._mac(entry, prev)
        tx.execute(
            "INSERT INTO audit_log(org_id,seq,ts,actor,action,target,detail,prev_mac,mac) VALUES(?,?,?,?,?,?,?,?,?)",
            (org_id, seq, ts, actor, action, target, canonical_json(clean).decode(), prev, mac),
        )
        return seq

    def verify(self, org_id: str, *, expected_head: str | None = None, expected_count: int | None = None) -> VerifyResult:
        prev = GENESIS
        count = 0
        expected_seq = 1
        with self.db.snapshot() as tx:
            rows = tx.all("SELECT * FROM audit_log WHERE org_id=? ORDER BY seq", (org_id,))
        for r in rows:
            if r["seq"] != expected_seq:
                return VerifyResult(False, count, prev, r["seq"], "sequence gap or reorder")
            if not consteq(r["prev_mac"], prev):
                return VerifyResult(False, count, prev, r["seq"], "previous link mismatch")
            entry = {
                "org": r["org_id"], "seq": r["seq"], "ts": r["ts"], "actor": r["actor"], "action": r["action"],
                "target": r["target"], "detail": json.loads(r["detail"]),
            }
            if not consteq(r["mac"], self._mac(entry, prev)):
                return VerifyResult(False, count, prev, r["seq"], "entry MAC mismatch")
            prev = r["mac"]
            count += 1
            expected_seq += 1
        if expected_head is not None and not consteq(expected_head, prev):
            return VerifyResult(False, count, prev, None, "head does not match checkpoint (truncation or rewrite)")
        if expected_count is not None and expected_count != count:
            return VerifyResult(False, count, prev, None, "count does not match checkpoint")
        return VerifyResult(True, count, prev)

    def checkpoint(self, org_id: str) -> dict:
        res = self.verify(org_id)
        return {"org_id": org_id, "count": res.count, "head": res.head, "ok": res.ok}

    def query(self, org_id: str, *, after_seq: int = 0, limit: int = 100, action_prefix: str | None = None) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        sql = "SELECT seq,ts,actor,action,target,detail FROM audit_log WHERE org_id=? AND seq>?"
        params: list[Any] = [org_id, int(after_seq)]
        if action_prefix:
            sql += " AND action LIKE ? ESCAPE '\\'"
            params.append(action_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        sql += " ORDER BY seq LIMIT ?"
        params.append(limit)
        return [
            {"seq": r["seq"], "ts": r["ts"], "actor": r["actor"], "action": r["action"], "target": r["target"], "detail": json.loads(r["detail"])}
            for r in self.db.all(sql, params)
        ]
