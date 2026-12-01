"""Account recovery and invitation workflows, and the encrypted notification outbox.

Recovery never reveals whether an account exists (identical response and similar work for unknown
identifiers). Tokens are single-use, short-lived, stored only as keyed hashes, and completing a recovery
revokes every session and refresh token. Recovery does NOT disable MFA: a mailbox compromise alone cannot
bypass the second factor. MFA loss goes through an administrator approval workflow instead.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from ..errors import AccountLocked, InvalidCredentials, NotFound, StateError
from ..util import consteq, new_id, norm_name, random_secret, split_token

if TYPE_CHECKING:
    from ..core import Core

MAX_ACTIVE_REQUESTS = 3


class Outbox:
    """Notification hand-off. Payloads are sealed at rest; a delivery worker drains and acknowledges them."""

    def __init__(self, core: Core):
        self.core = core

    def enqueue(self, tx, org_id: str, principal_id: str, kind: str, payload: dict) -> str:
        nid = new_id("ntf_")
        sealed = self.core.vault.seal("outbox", json.dumps(payload).encode(), aad=nid.encode())
        tx.execute("INSERT INTO notifications(id,org_id,principal_id,kind,payload_sealed,created_at) VALUES(?,?,?,?,?,?)",
                   (nid, org_id, principal_id, kind, sealed, self.core.clock.now()))
        return nid

    def drain(self, org_id: str | None = None, limit: int = 100) -> list[dict]:
        """Return and delete pending notifications (at-most-once hand-off to the delivery worker)."""
        out = []
        with self.core.db.tx() as tx:
            sql = "SELECT * FROM notifications"
            params: list[Any] = []
            if org_id:
                sql += " WHERE org_id=?"
                params.append(org_id)
            sql += " ORDER BY created_at LIMIT ?"
            params.append(max(1, min(limit, 1000)))
            for r in tx.all(sql, params):
                payload = json.loads(self.core.vault.open("outbox", bytes(r["payload_sealed"]), aad=r["id"].encode()))
                out.append({"id": r["id"], "org_id": r["org_id"], "principal_id": r["principal_id"], "kind": r["kind"], "payload": payload})
                tx.execute("DELETE FROM notifications WHERE id=?", (r["id"],))
        return out

    def pending(self) -> int:
        return self.core.db.agg("SELECT COUNT(*) AS n FROM notifications")["n"]


class RecoveryService:
    def __init__(self, core: Core):
        self.core = core

    def _issue(self, tx, prow, ttl: float, ip: str | None, kind: str) -> str:
        core = self.core
        rid, raw = new_id("rcv_"), random_secret(32)
        now = core.clock.now()
        tx.execute("INSERT INTO recovery_requests(id,principal_id,secret_mac,created_at,expires_at,requested_ip) VALUES(?,?,?,?,?,?)",
                   (rid, prow["id"], core.vault.mac("recovery", raw), now, now + ttl, ip))
        token = f"{rid}.{raw}"
        core.outbox.enqueue(tx, prow["org_id"], prow["id"], kind, {"token": token, "expires_at": now + ttl, "username": prow["username"]})
        return token

    def request(self, org_ref: str, identifier: str, *, ip: str | None = None) -> None:
        """Always returns None. Whether anything was sent is observable only through the outbox."""
        core = self.core
        org = core.db.one("SELECT id FROM orgs WHERE id=? OR slug=?", (org_ref, org_ref)) if isinstance(org_ref, str) else None
        ident = norm_name(identifier) if isinstance(identifier, str) and 0 < len(identifier) <= 254 else ""
        with core.db.tx() as tx:
            key = core.throttle.key("recovery-ip", ip or "-")
            try:
                core.throttle.check(tx, key)
            except AccountLocked:
                return None  # silent: do not turn throttling into an oracle
            core.throttle.failure(tx, key)
            prow = None
            if org and ident:
                prow = tx.one(
                    "SELECT * FROM principals WHERE org_id=? AND kind='user' AND (username_norm=? OR lower(email)=?)",
                    (org["id"], ident, ident),
                )
            if prow is None or prow["state"] not in ("active", "locked", "suspended") or not core.orgs.is_operational(prow["org_id"], tx):
                core.vault.mac("recovery", "equalise-work")
                return None
            active = tx.agg("SELECT COUNT(*) AS n FROM recovery_requests WHERE principal_id=? AND used_at IS NULL AND expires_at>?",
                            (prow["id"], core.clock.now()))["n"]
            if active >= MAX_ACTIVE_REQUESTS or prow["state"] == "suspended":
                return None
            self._issue(tx, prow, core.settings.recovery_ttl, ip, "account_recovery")
            core.audit.record(tx, prow["org_id"], "anonymous", "recovery.request", prow["id"], {"ip": ip})
            core.events.emit(tx, prow["org_id"], "recovery_requested", principal_id=prow["id"], ip=ip)
        return None

    def invite(self, org_id: str, pid: str, *, actor: str, ip: str | None = None) -> None:
        """Administrative invitation for a pending account: delivers a long-lived single-use setup token."""
        core = self.core
        with core.db.tx() as tx:
            prow = core.principals.row(pid, tx)
            if prow is None or prow["org_id"] != org_id or prow["kind"] != "user":
                raise NotFound("user not found")
            if prow["state"] != "pending":
                raise StateError("only pending accounts can be invited")
            self._issue(tx, prow, core.settings.invite_ttl, ip, "account_invitation")
            core.audit.record(tx, org_id, actor, "principal.invite", pid, {})

    def complete(self, token: str, new_password: str, *, ip: str | None = None) -> dict:
        core = self.core
        rid, raw = split_token(token)
        mac = core.vault.mac("recovery", raw)
        pw_hash: str | None = None
        with core.db.snapshot() as tx:
            row = tx.one("SELECT principal_id FROM recovery_requests WHERE id=?", (rid,)) if rid.startswith("rcv_") else None
            prow = core.principals.row(row["principal_id"], tx) if row else None
        if prow is not None:
            core.passwords.check_policy(new_password, username=prow["username"])
            pw_hash = core.passwords.hash(new_password)
        failure = False
        out: dict = {}
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM recovery_requests WHERE id=?", (rid,)) if rid.startswith("rcv_") else None
            stored = row["secret_mac"] if row else core.vault.mac("recovery", "none")
            now = core.clock.now()
            if row is None or not consteq(stored, mac) or row["used_at"] is not None or now >= row["expires_at"] or pw_hash is None:
                failure = True
            else:
                cur = core.principals.row(row["principal_id"], tx)
                if cur["state"] in ("deleted", "disabled") or not core.orgs.is_operational(cur["org_id"], tx):
                    failure = True
                else:
                    claimed = tx.execute("UPDATE recovery_requests SET used_at=? WHERE id=? AND used_at IS NULL", (now, rid)).rowcount
                    if not claimed:
                        failure = True
                    else:
                        tx.execute("UPDATE recovery_requests SET used_at=? WHERE principal_id=? AND used_at IS NULL", (now, cur["id"]))
                        tx.execute("UPDATE principals SET password_hash=?, password_updated_at=?, updated_at=? WHERE id=?", (pw_hash, now, now, cur["id"]))
                        core.sessions.revoke_principal_sessions(tx, cur["id"], "recovery")
                        tx.execute("UPDATE principals SET token_epoch=token_epoch+1 WHERE id=?", (cur["id"],))
                        tx.execute("DELETE FROM login_throttle WHERE key_mac=?", (core.throttle.key("login", cur["org_id"], cur["username_norm"]),))
                        if cur["state"] in ("pending", "locked", "suspended"):
                            # Recovery proves mailbox control only. It activates invited accounts and clears
                            # lockouts; an administrative suspension is not lifted by the user.
                            if cur["state"] != "suspended":
                                core.principals.transition(cur["org_id"], cur["id"], "active", actor="recovery", reason="recovery", tx=tx)
                        core.audit.record(tx, cur["org_id"], "recovery", "recovery.complete", cur["id"], {"ip": ip})
                        core.events.emit(tx, cur["org_id"], "recovery_completed", principal_id=cur["id"], ip=ip)
                        core.changes.record(tx, cur["org_id"], [("principal", cur["id"])])
                        out = {"principal_id": cur["id"], "mfa_required_on_next_login": core.mfa.enrolled(cur["id"], tx)}
        if failure:
            raise InvalidCredentials("recovery token is invalid or expired", code="invalid_recovery_token")
        return out
