"""Sessions, session rotation/inspection/kill, and refresh tokens with rotation and reuse detection."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from ..errors import NotFound, TokenError
from ..util import consteq, new_id, random_secret, split_token

if TYPE_CHECKING:
    from ..core import Core


def public(row: Any) -> dict:
    """Session inspection view. Contains no token or credential material."""
    return {
        "id": row["id"], "org_id": row["org_id"], "principal_id": row["principal_id"], "state": row["state"],
        "created_at": row["created_at"], "last_seen_at": row["last_seen_at"], "idle_expires_at": row["idle_expires_at"],
        "absolute_expires_at": row["absolute_expires_at"], "ip": row["ip"], "user_agent": row["user_agent"],
        "auth_methods": json.loads(row["auth_methods"]), "revoked_at": row["revoked_at"], "revoked_reason": row["revoked_reason"],
    }


class SessionService:
    def __init__(self, core: Core):
        self.core = core

    # ------------------------------------------------------------------ sessions
    def create(self, tx, principal_row, *, ip: str | None, user_agent: str | None, methods: list[str], rotated_from: str | None = None) -> str:
        s = self.core.settings
        now = self.core.clock.now()
        sid = new_id("ses_")
        tx.execute(
            "INSERT INTO sessions(id,org_id,principal_id,state,created_at,last_seen_at,idle_expires_at,absolute_expires_at,ip,user_agent,auth_methods,rotated_from) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, principal_row["org_id"], principal_row["id"], "active", now, now, now + s.session_idle, now + s.session_absolute,
             (ip or "")[:64] or None, (user_agent or "")[:256] or None, json.dumps(methods), rotated_from),
        )
        return sid

    def get_active(self, tx, sid: str):
        """Return the row if the session is usable now; lazily mark timed-out sessions as expired."""
        row = tx.one("SELECT * FROM sessions WHERE id=?", (sid,))
        if row is None or row["state"] != "active":
            return None
        now = self.core.clock.now()
        if now >= row["idle_expires_at"] or now >= row["absolute_expires_at"]:
            return None
        return row

    def revoke(self, tx, sid: str, reason: str) -> bool:
        now = self.core.clock.now()
        cur = tx.execute("UPDATE sessions SET state='revoked', revoked_at=?, revoked_reason=? WHERE id=? AND state='active'", (now, reason, sid))
        tx.execute("UPDATE refresh_tokens SET state='revoked' WHERE session_id=? AND state='active'", (sid,))
        return cur.rowcount > 0

    def revoke_principal_sessions(self, tx, pid: str, reason: str, *, except_sid: str | None = None) -> int:
        n = 0
        for r in tx.all("SELECT id FROM sessions WHERE principal_id=? AND state='active'", (pid,)):
            if r["id"] != except_sid:
                n += int(self.revoke(tx, r["id"], reason))
        return n

    def revoke_org_sessions(self, tx, org_id: str, reason: str) -> int:
        n = 0
        for r in tx.all("SELECT id FROM sessions WHERE org_id=? AND state='active'", (org_id,)):
            n += int(self.revoke(tx, r["id"], reason))
        return n

    def kill(self, org_id: str, sid: str, *, actor: str, reason: str = "admin_kill") -> None:
        """Administrative session termination (org-scoped: other orgs' sessions are invisible)."""
        core = self.core
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM sessions WHERE id=?", (sid,))
            if row is None or row["org_id"] != org_id:
                raise NotFound("session not found")
            changed = self.revoke(tx, sid, reason)
            core.audit.record(tx, org_id, actor, "session.kill", sid, {"principal": row["principal_id"], "changed": changed})
            core.events.emit(tx, org_id, "session_revoked", principal_id=row["principal_id"], detail={"session": sid, "reason": reason})

    def kill_all(self, org_id: str, pid: str, *, actor: str, reason: str = "admin_kill_all") -> int:
        core = self.core
        with core.db.tx() as tx:
            row = tx.one("SELECT org_id FROM principals WHERE id=?", (pid,))
            if row is None or row["org_id"] != org_id:
                raise NotFound("principal not found")
            n = self.revoke_principal_sessions(tx, pid, reason)
            core.audit.record(tx, org_id, actor, "session.kill_all", pid, {"count": n})
            return n

    def rotate(self, sid: str, *, ip: str | None = None, user_agent: str | None = None, add_method: str | None = None) -> str:
        """Session rotation: new id, old id revoked. Used on privilege change (step-up, password change)."""
        core = self.core
        with core.db.tx() as tx:
            old = self.get_active(tx, sid)
            if old is None:
                raise NotFound("session not found")
            prow = tx.one("SELECT * FROM principals WHERE id=?", (old["principal_id"],))
            methods = json.loads(old["auth_methods"])
            if add_method and add_method not in methods:
                methods.append(add_method)
            new = self.create(tx, prow, ip=ip or old["ip"], user_agent=user_agent or old["user_agent"], methods=methods, rotated_from=sid)
            self.revoke(tx, sid, "rotated")
            return new

    def inspect(self, org_id: str, *, principal_id: str | None = None, state: str | None = "active", limit: int = 100) -> list[dict]:
        sql = "SELECT * FROM sessions WHERE org_id=?"
        params: list[Any] = [org_id]
        if principal_id:
            sql += " AND principal_id=?"
            params.append(principal_id)
        if state:
            sql += " AND state=?"
            params.append(state)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        return [public(r) for r in self.core.db.all(sql, params)]

    def prune(self) -> int:
        """Housekeeping: mark timed-out sessions expired, drop dead refresh tokens and stale revocation rows."""
        now = self.core.clock.now()
        with self.core.db.tx() as tx:
            n = tx.execute("UPDATE sessions SET state='expired' WHERE state='active' AND (idle_expires_at<=? OR absolute_expires_at<=?)", (now, now)).rowcount
            tx.execute("UPDATE refresh_tokens SET state='revoked' WHERE state='active' AND session_id IN (SELECT id FROM sessions WHERE state<>'active')")
            tx.execute("DELETE FROM revoked_tokens WHERE expires_at<?", (now - 3600,))
            tx.execute("DELETE FROM mfa_challenges WHERE expires_at<?", (now - 3600,))
            tx.execute("DELETE FROM login_throttle WHERE locked_until<? AND last_failure_at<?", (now, now - self.core.throttle.decay))
            return n

    # ------------------------------------------------------------------ refresh tokens
    def issue_refresh(self, tx, session_row, *, family_id: str | None = None, client_id: str | None = None, scope: str = "") -> str:
        s = self.core.settings
        now = self.core.clock.now()
        rid, raw = new_id("rt_"), random_secret(32)
        expires = min(now + s.refresh_ttl, session_row["absolute_expires_at"])
        tx.execute(
            "INSERT INTO refresh_tokens(id,family_id,session_id,principal_id,secret_mac,state,client_id,scope,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (rid, family_id or new_id("fam_"), session_row["id"], session_row["principal_id"], self.core.vault.mac("refresh", raw),
             "active", client_id, scope, now, expires),
        )
        return f"{rid}.{raw}"

    def rotate_refresh(self, token: str, *, client_id: str | None = None, ip: str | None = None) -> tuple[Any, Any, str, str]:
        """Exchange a refresh token for a new one (one-time use). Returns (session_row, principal_row, new_token).

        Presenting an already-used token is treated as theft: the whole family and its session are revoked,
        a critical security event is recorded, and the call fails.
        """
        core = self.core
        rid, raw = split_token(token)
        mac = core.vault.mac("refresh", raw)
        failure: str | None = None
        result = None
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM refresh_tokens WHERE id=?", (rid,)) if rid.startswith("rt_") else None
            stored = row["secret_mac"] if row else core.vault.mac("refresh", "no-such-token")
            if not consteq(stored, mac) or row is None:
                failure = "unknown"
            elif row["state"] == "used":
                # Reuse detection: revoke the family and the session it belongs to.
                tx.execute("UPDATE refresh_tokens SET state='revoked' WHERE family_id=?", (row["family_id"],))
                self.revoke(tx, row["session_id"], "refresh_reuse")
                core.events.emit(tx, tx.agg("SELECT org_id FROM principals WHERE id=?", (row["principal_id"],))["org_id"], "refresh_reuse",
                                 principal_id=row["principal_id"], ip=ip, detail={"family": row["family_id"], "session": row["session_id"]})
                core.metrics.inc("identity_refresh_reuse_total")
                failure = "refresh_reuse"
            elif row["state"] != "active" or core.clock.now() >= row["expires_at"]:
                failure = "expired_or_revoked"
            # The binding is symmetric: a token issued to an OAuth client is refreshable only by that client, and a first-party
            # token (client_id NULL) only through the first-party endpoint. Skipping the check when the caller names no client
            # let a consented, scope-limited client token be exchanged for an unrestricted first-party one.
            elif row["client_id"] != client_id:
                failure = "client_mismatch"
            else:
                sess = self.get_active(tx, row["session_id"])
                prow = tx.one("SELECT * FROM principals WHERE id=?", (row["principal_id"],))
                if sess is None or prow is None or prow["state"] != "active" or not core.orgs.is_operational(prow["org_id"], tx):
                    failure = "session_inactive"
                else:
                    now = core.clock.now()
                    tx.execute("UPDATE refresh_tokens SET state='used', used_at=? WHERE id=?", (now, rid))
                    tx.execute("UPDATE sessions SET last_seen_at=?, idle_expires_at=? WHERE id=?",
                               (now, min(now + core.settings.session_idle, sess["absolute_expires_at"]), sess["id"]))
                    new = self.issue_refresh(tx, sess, family_id=row["family_id"], client_id=row["client_id"], scope=row["scope"])
                    sess = tx.one("SELECT * FROM sessions WHERE id=?", (sess["id"],))
                    result = (sess, prow, new, row["scope"])
        if failure:
            raise TokenError(failure)
        return result  # type: ignore[return-value]
