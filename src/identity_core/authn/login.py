"""Interactive authentication: password login, MFA completion, refresh, logout.

Flow (docs/ARCHITECTURE.md): the password is verified outside the database lock; every outcome is then
recorded in one transaction and errors are raised only after that transaction has committed, so a
failed attempt's throttle bump and security event are never rolled back by the error itself.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..errors import AccountLocked, AuthenticationError, InvalidCredentials, NotFound, TokenError
from ..util import consteq, new_id, norm_name, random_secret, split_token
from .tokens import TokenSet

if TYPE_CHECKING:
    from ..core import Core


@dataclass(frozen=True)
class LoginResult:
    tokens: TokenSet | None = None
    mfa_token: str | None = None
    mfa_methods: tuple[str, ...] = ()
    recovery_codes_remaining: int | None = None

    def to_dict(self) -> dict:
        if self.tokens:
            out = self.tokens.to_dict()
            if self.recovery_codes_remaining is not None:
                out["recovery_codes_remaining"] = self.recovery_codes_remaining
            return out
        return {"mfa_required": True, "mfa_token": self.mfa_token, "mfa_methods": list(self.mfa_methods)}


class AuthService:
    def __init__(self, core: Core):
        self.core = core

    def _org(self, org_ref: str):
        row = self.core.db.one("SELECT id, state FROM orgs WHERE id=? OR slug=?", (org_ref, org_ref))
        return row

    # ------------------------------------------------------------------ password login
    def login(self, org_ref: str, username: str, password: str, *, ip: str | None = None, user_agent: str | None = None) -> LoginResult:
        core = self.core
        if not isinstance(username, str) or not isinstance(password, str) or not username or len(username) > 256:
            raise InvalidCredentials("invalid credentials")
        org = self._org(org_ref) if isinstance(org_ref, str) else None
        org_id = org["id"] if org else None
        tkey = core.throttle.key("login", org_id or "?", norm_name(username))
        # 1. reserve an attempt (counts before verification, so parallel guesses cannot outrun lockout)
        with core.db.tx() as tx:
            core.throttle.check(tx, tkey)
            locked = core.throttle.failure(tx, tkey)
        # 2. verify outside the lock (argon2 is deliberately expensive)
        prow = core.db.one("SELECT * FROM principals WHERE org_id=? AND username_norm=? AND kind='user'",
                           (org_id, norm_name(username))) if org_id else None
        ok = core.passwords.verify(prow["password_hash"] if prow else None, password)
        # 3. record the outcome
        outcome: str | None = None
        result: LoginResult | None = None
        with core.db.tx() as tx:
            if not ok or prow is None:
                outcome = "invalid"
                evt_org = org_id or "system"
                core.events.emit(tx, evt_org, "login_failure", principal_id=prow["id"] if prow else None, ip=ip,
                                 detail={"known_user": prow is not None})
                if locked:
                    core.events.emit(tx, evt_org, "account_lockout", principal_id=prow["id"] if prow else None, ip=ip, detail={"factor": "password"})
                core.metrics.inc("identity_login_total", result="failure")
            else:
                core.throttle.success(tx, tkey)
                cur = core.principals.row(prow["id"], tx)
                if cur["state"] != "active" or not core.orgs.is_operational(cur["org_id"], tx):
                    outcome = "inactive"
                    core.events.emit(tx, cur["org_id"], "login_failure", principal_id=cur["id"], ip=ip, detail={"reason": "inactive"})
                elif core.mfa.enrolled(cur["id"], tx):
                    cid, raw = new_id("mfc_"), random_secret(32)
                    now = core.clock.now()
                    tx.execute(
                        "INSERT INTO mfa_challenges(id,secret_mac,principal_id,org_id,attempts,created_at,expires_at,ip,user_agent) VALUES(?,?,?,?,0,?,?,?,?)",
                        (cid, core.vault.mac("mfa-challenge", raw), cur["id"], cur["org_id"], now, now + core.settings.mfa_challenge_ttl, ip, user_agent),
                    )
                    result = LoginResult(mfa_token=f"{cid}.{raw}", mfa_methods=("totp", "recovery_code"))
                else:
                    sid = core.sessions.create(tx, cur, ip=ip, user_agent=user_agent, methods=["pwd"])
                    srow = tx.one("SELECT * FROM sessions WHERE id=?", (sid,))
                    ts = core.tokens.issue_for_session(tx, srow, cur, scope="", amr=["pwd"])
                    result = LoginResult(tokens=ts)
                    core.events.emit(tx, cur["org_id"], "login_success", principal_id=cur["id"], ip=ip, detail={"mfa": False})
                    core.metrics.inc("identity_login_total", result="success")
        if outcome == "invalid":
            raise InvalidCredentials("invalid credentials")
        if outcome == "inactive":
            raise AuthenticationError("account is not active", code="account_inactive")
        # 4. opportunistic upgrade of stale hashes (needs the plaintext, so only after a verified login)
        if ok and prow is not None and core.passwords.needs_rehash(prow["password_hash"]):
            core.principals.verify_password_and_maybe_rehash(prow["id"], password)
        if result is None:
            raise AssertionError("internal invariant violated")
        return result

    def complete_mfa(self, mfa_token: str, *, code: str | None = None, recovery_code: str | None = None,
                     ip: str | None = None, user_agent: str | None = None) -> LoginResult:
        core = self.core
        if (code is None) == (recovery_code is None):
            raise InvalidCredentials("provide exactly one of code or recovery_code")
        cid, raw = split_token(mfa_token)
        mac = core.vault.mac("mfa-challenge", raw)
        failure: Exception | None = None
        result: LoginResult | None = None
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM mfa_challenges WHERE id=?", (cid,)) if cid.startswith("mfc_") else None
            stored = row["secret_mac"] if row else core.vault.mac("mfa-challenge", "none")
            if row is None or not consteq(stored, mac) or row["consumed"] or core.clock.now() >= row["expires_at"]:
                failure = InvalidCredentials("invalid or expired challenge")
            elif row["attempts"] >= core.settings.mfa_max_attempts:
                failure = InvalidCredentials("too many attempts; log in again")
            else:
                tx.execute("UPDATE mfa_challenges SET attempts=attempts+1 WHERE id=?", (cid,))
                try:
                    method = core.mfa.verify_second_factor(tx, row["org_id"], row["principal_id"], code=code, recovery_code=recovery_code, ip=ip)
                except AccountLocked as exc:
                    failure = exc
                    method = None
                if failure is None:
                    cur = core.principals.row(row["principal_id"], tx)
                    if method is None:
                        failure = InvalidCredentials("invalid verification code")
                    elif cur["state"] != "active" or not core.orgs.is_operational(cur["org_id"], tx):
                        failure = AuthenticationError("account is not active", code="account_inactive")
                    else:
                        tx.execute("UPDATE mfa_challenges SET consumed=1 WHERE id=?", (cid,))
                        sid = core.sessions.create(tx, cur, ip=ip or row["ip"], user_agent=user_agent or row["user_agent"], methods=["pwd", method])
                        srow = tx.one("SELECT * FROM sessions WHERE id=?", (sid,))
                        ts = core.tokens.issue_for_session(tx, srow, cur, amr=["pwd", method])
                        remaining = core.mfa.remaining_recovery_codes(cur["id"]) if method == "rcv" else None
                        result = LoginResult(tokens=ts, recovery_codes_remaining=remaining)
                        core.events.emit(tx, cur["org_id"], "login_success", principal_id=cur["id"], ip=ip, detail={"mfa": method})
                        core.metrics.inc("identity_login_total", result="success")
        if failure:
            raise failure
        if result is None:
            raise AssertionError("internal invariant violated")
        return result

    # ------------------------------------------------------------------ refresh / logout
    def refresh(self, refresh_token: str, *, client_id: str | None = None, ip: str | None = None) -> TokenSet:
        core = self.core
        sess, prow, new_rt, scope = core.sessions.rotate_refresh(refresh_token, client_id=client_id, ip=ip)
        methods = json.loads(sess["auth_methods"])
        amr = [m for m in methods if m in ("pwd", "otp", "rcv", "fed")]
        access, _ = core.tokens.issue_access(prow, session_id=sess["id"], scope=scope, amr=amr, client_id=client_id)
        return TokenSet(access, new_rt, core.settings.access_ttl, sess["id"], scope=scope)

    def logout(self, session_id: str, *, actor: str | None = None) -> None:
        core = self.core
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM sessions WHERE id=?", (session_id,))
            if row is None:
                raise NotFound("session not found")
            core.sessions.revoke(tx, session_id, "logout")
            core.audit.record(tx, row["org_id"], actor or row["principal_id"], "session.logout", session_id, {})
            core.events.emit(tx, row["org_id"], "session_revoked", principal_id=row["principal_id"], detail={"session": session_id, "reason": "logout"})

    def change_password_rotating_session(self, org_id: str, pid: str, sid: str, old: str, new: str, *, ip: str | None = None) -> TokenSet:
        """Password change revokes every session (epoch bump) and returns a fresh session for the caller."""
        core = self.core
        core.principals.change_password(org_id, pid, old, new, ip=ip)
        with core.db.tx() as tx:
            prow = core.principals.row(pid, tx)
            nsid = core.sessions.create(tx, prow, ip=ip, user_agent=None, methods=["pwd"])
            srow = tx.one("SELECT * FROM sessions WHERE id=?", (nsid,))
            return core.tokens.issue_for_session(tx, srow, prow, amr=["pwd"])


__all__ = ["AuthService", "LoginResult", "TokenError"]
