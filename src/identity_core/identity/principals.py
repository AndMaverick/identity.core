"""Users and service identities, account lifecycle state machine, passwords and service secrets."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from ..errors import AuthenticationError, Conflict, InvalidCredentials, NotFound, StateError, ValidationError
from ..util import check_name, check_str, consteq, new_id, norm_name, random_secret, split_token

if TYPE_CHECKING:
    from ..core import Core

STATES = ("pending", "active", "suspended", "locked", "disabled", "deleted")
TRANSITIONS: dict[str, set[str]] = {
    "pending": {"active", "disabled", "deleted"},
    "active": {"suspended", "locked", "disabled", "deleted"},
    "suspended": {"active", "disabled", "deleted"},
    "locked": {"active", "disabled", "deleted"},
    "disabled": {"active", "deleted"},
    "deleted": set(),
}
MAX_ATTRS_BYTES = 8192
MAX_SERVICE_SECRETS = 2


def public(row: Any) -> dict:
    """Explicit allowlist. Credential material (password_hash, secrets) can never be serialized."""
    return {
        "id": row["id"], "org_id": row["org_id"], "kind": row["kind"], "username": row["username"], "email": row["email"],
        "display_name": row["display_name"], "state": row["state"], "attrs": json.loads(row["attrs"]),
        "external_id": row["external_id"], "created_at": row["created_at"], "updated_at": row["updated_at"],
        "has_password": row["password_hash"] is not None,
    }


def _attrs(attrs: dict | None) -> str:
    text = json.dumps(attrs or {}, sort_keys=True, separators=(",", ":"))
    if len(text) > MAX_ATTRS_BYTES:
        raise ValidationError("attrs too large")
    if not isinstance(attrs or {}, dict):
        raise ValidationError("attrs must be an object")
    return text


class PrincipalService:
    def __init__(self, core: Core):
        self.core = core

    # ------------------------------------------------------------------ lookup
    def row(self, principal_id: str, tx=None):
        q = tx.one if tx else self.core.db.one
        return q("SELECT * FROM principals WHERE id=?", (principal_id,))

    def get(self, org_id: str, principal_id: str) -> dict:
        row = self.row(principal_id)
        if row is None or row["org_id"] != org_id:  # cross-tenant lookups look like absence
            raise NotFound("principal not found")
        return public(row)

    def find(self, org_id: str, username: str) -> dict | None:
        row = self.core.db.one("SELECT * FROM principals WHERE org_id=? AND username_norm=?", (org_id, norm_name(username)))
        return public(row) if row else None

    def list(self, org_id: str, *, kind: str | None = None, state: str | None = None, after: str = "", limit: int = 100) -> list[dict]:
        sql = "SELECT * FROM principals WHERE org_id=? AND id>?"
        params: list[Any] = [org_id, after]
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        if state:
            sql += " AND state=?"
            params.append(state)
        sql += " ORDER BY id LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        return [public(r) for r in self.core.db.all(sql, params)]

    # ------------------------------------------------------------------ create
    def _insert(self, tx, org_id: str, kind: str, username: str, *, email, display_name, state, password_hash, attrs, external_id, actor: str) -> str:
        check_name(username, "username")
        if email is not None:
            check_str(email, "email", max_len=254)
        check_str(display_name or "x", "display_name", max_len=200)
        org = tx.one("SELECT state FROM orgs WHERE id=?", (org_id,))
        if org is None:
            raise NotFound("organization not found")
        if org["state"] != "active":
            raise StateError("organization is not active")
        un = norm_name(username)
        if tx.one("SELECT 1 FROM principals WHERE org_id=? AND username_norm=?", (org_id, un)):
            raise Conflict("username already in use")
        if external_id and tx.one("SELECT 1 FROM principals WHERE org_id=? AND external_id=?", (org_id, external_id)):
            raise Conflict("externalId already in use")
        pid = new_id("usr_" if kind == "user" else "svc_")
        now = self.core.clock.now()
        tx.execute(
            "INSERT INTO principals(id,org_id,kind,username,username_norm,email,display_name,state,password_hash,password_updated_at,"
            "token_epoch,attrs,external_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,0,?,?,?,?)",
            (pid, org_id, kind, username, un, email, display_name or "", state, password_hash,
             now if password_hash else None, _attrs(attrs), external_id, now, now),
        )
        self.core.audit.record(tx, org_id, actor, f"principal.create.{kind}", pid, {"username": username, "state": state})
        self.core.changes.record(tx, org_id, [("principal", pid)])
        return pid

    def create_user(self, org_id: str, username: str, *, password: str | None = None, email: str | None = None,
                    display_name: str = "", attrs: dict | None = None, external_id: str | None = None, actor: str = "system") -> dict:
        pw_hash = None
        if password is not None:
            self.core.passwords.check_policy(password, username=username)
            pw_hash = self.core.passwords.hash(password)  # hashed outside the DB lock
        state = "active" if pw_hash else "pending"
        with self.core.db.tx() as tx:
            pid = self._insert(tx, org_id, "user", username, email=email, display_name=display_name, state=state,
                               password_hash=pw_hash, attrs=attrs, external_id=external_id, actor=actor)
            return public(self.row(pid, tx))

    def create_federated_user(self, org_id: str, username: str, *, email: str | None, display_name: str, actor: str,
                              external_id: str | None = None) -> dict:
        """Active user with no password (authenticates only through a federation link)."""
        with self.core.db.tx() as tx:
            pid = self._insert(tx, org_id, "user", username, email=email, display_name=display_name, state="active",
                               password_hash=None, attrs=None, external_id=external_id, actor=actor)
            return public(self.row(pid, tx))

    def create_service(self, org_id: str, name: str, *, attrs: dict | None = None, actor: str = "system") -> tuple[dict, str]:
        """Create a service identity. Returns (principal, first client secret shown once)."""
        with self.core.db.tx() as tx:
            pid = self._insert(tx, org_id, "service", name, email=None, display_name=name, state="active",
                               password_hash=None, attrs=attrs, external_id=None, actor=actor)
            secret = self._add_secret(tx, pid, None)
            return public(self.row(pid, tx)), secret

    # ------------------------------------------------------------------ service secrets
    def _add_secret(self, tx, pid: str, ttl: float | None) -> str:
        active = tx.one(
            "SELECT COUNT(*) AS n FROM service_secrets WHERE principal_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)",
            (pid, self.core.clock.now()),
        )["n"]
        if active >= MAX_SERVICE_SECRETS:
            raise StateError(f"a service identity may hold at most {MAX_SERVICE_SECRETS} active secrets")
        sid, raw = new_id("sec_"), random_secret(32)
        now = self.core.clock.now()
        tx.execute(
            "INSERT INTO service_secrets(id,principal_id,secret_mac,created_at,expires_at) VALUES(?,?,?,?,?)",
            (sid, pid, self.core.vault.mac("service-secret", raw), now, now + ttl if ttl else None),
        )
        return f"{sid}.{raw}"

    def add_service_secret(self, org_id: str, pid: str, *, ttl: float | None = None, actor: str = "system") -> str:
        with self.core.db.tx() as tx:
            row = self.row(pid, tx)
            if row is None or row["org_id"] != org_id or row["kind"] != "service":
                raise NotFound("service identity not found")
            self.core.authz_repo.assert_not_above(tx, org_id, actor, pid, what="adding a secret to a service identity with more permissions than the caller holds")
            secret = self._add_secret(tx, pid, ttl)
            self.core.audit.record(tx, org_id, actor, "service.secret.add", pid, {"secret_id": secret.split(".")[0]})
            return secret

    def revoke_service_secret(self, org_id: str, pid: str, secret_id: str, *, actor: str = "system") -> None:
        with self.core.db.tx() as tx:
            row = self.row(pid, tx)
            if row is None or row["org_id"] != org_id or row["kind"] != "service":
                raise NotFound("service identity not found")
            cur = tx.execute("UPDATE service_secrets SET revoked_at=? WHERE id=? AND principal_id=? AND revoked_at IS NULL",
                             (self.core.clock.now(), secret_id, pid))
            if cur.rowcount == 0:
                raise NotFound("secret not found")
            self.core.audit.record(tx, org_id, actor, "service.secret.revoke", pid, {"secret_id": secret_id})

    def authenticate_service(self, client_id: str, secret: str, *, ip: str | None = None) -> dict:
        """Verify a client secret. Always performs the keyed comparison so timing does not reveal existence."""
        core = self.core
        sec_id, raw = split_token(secret)
        mac = core.vault.mac("service-secret", raw)
        throttle_key = core.throttle.key("service", client_id or "")
        outcome: str | None = None
        principal = None
        with core.db.tx() as tx:
            core.throttle.check(tx, throttle_key)
            prow = self.row(client_id, tx) if isinstance(client_id, str) else None
            srow = tx.one("SELECT * FROM service_secrets WHERE id=? AND principal_id=?", (sec_id, client_id)) if prow else None
            stored = srow["secret_mac"] if srow else core.vault.mac("service-secret", "no-such-secret")
            good = consteq(stored, mac) and srow is not None and prow is not None and prow["kind"] == "service"
            now = core.clock.now()
            if good and srow is not None and (srow["revoked_at"] is not None or (srow["expires_at"] is not None and srow["expires_at"] <= now)):
                good = False
            if good and (prow["state"] != "active" or not core.orgs.is_operational(prow["org_id"], tx)):
                outcome = "inactive"
            elif good:
                core.throttle.success(tx, throttle_key)
                principal = prow
            else:
                locked = core.throttle.failure(tx, throttle_key)
                org = prow["org_id"] if prow else "system"
                core.events.emit(tx, org, "login_failure", principal_id=prow["id"] if prow else None, ip=ip, detail={"method": "client_secret"})
                if locked:
                    core.events.emit(tx, org, "account_lockout", principal_id=prow["id"] if prow else None, ip=ip, detail={"method": "client_secret"})
                outcome = "invalid"
        if outcome == "inactive":
            raise AuthenticationError("service identity is not active", code="account_inactive")
        if outcome == "invalid":
            raise InvalidCredentials("invalid client credentials")
        return public(principal)

    def _cancel_recovery(self, tx, pid: str) -> None:
        """Invalidate every outstanding recovery or invitation token of an account."""
        tx.execute("UPDATE recovery_requests SET used_at=? WHERE principal_id=? AND used_at IS NULL", (self.core.clock.now(), pid))

    # ------------------------------------------------------------------ passwords
    def set_password(self, org_id: str, pid: str, new_password: str, *, actor: str, revoke_sessions: bool = True, tx=None) -> None:
        row = self.row(pid, tx)
        if row is None or row["org_id"] != org_id or row["kind"] != "user":
            raise NotFound("user not found")
        self.core.passwords.check_policy(new_password, username=row["username"])
        new_hash = self.core.passwords.hash(new_password)
        db = self.core.db

        def apply(t) -> None:
            cur = self.row(pid, t)
            if cur["state"] == "deleted":
                raise StateError("account is deleted")
            t.execute("UPDATE principals SET password_hash=?, password_updated_at=?, updated_at=? WHERE id=?",
                      (new_hash, self.core.clock.now(), self.core.clock.now(), pid))
            self._cancel_recovery(t, pid)  # a reset token requested before the owner chose a new password must not undo that choice
            if revoke_sessions:
                self.core.sessions.revoke_principal_sessions(t, pid, "password_changed")
                t.execute("UPDATE principals SET token_epoch=token_epoch+1 WHERE id=?", (pid,))
            self.core.audit.record(t, org_id, actor, "principal.password_set", pid, {})
            self.core.events.emit(t, org_id, "password_changed", principal_id=pid)
            self.core.changes.record(t, org_id, [("principal", pid)])

        if tx is not None:
            apply(tx)
        else:
            with db.tx() as t:
                apply(t)

    def change_password(self, org_id: str, pid: str, old_password: str, new_password: str, *, ip: str | None = None) -> None:
        row = self.row(pid)
        if row is None or row["org_id"] != org_id or row["kind"] != "user" or not self.core.passwords.verify(row["password_hash"], old_password):
            raise InvalidCredentials("current password is incorrect")
        self.set_password(org_id, pid, new_password, actor=pid)

    def verify_password_and_maybe_rehash(self, pid: str, password: str) -> bool:
        """Verify outside the DB lock; on success transparently upgrade a stale hash (rehash-on-parameter-change)."""
        row = self.row(pid)
        if row is None:
            self.core.passwords.verify(None, password)
            return False
        stored = row["password_hash"]
        if not self.core.passwords.verify(stored, password):
            return False
        if self.core.passwords.needs_rehash(stored):
            new_hash = self.core.passwords.hash(password)
            with self.core.db.tx() as tx:
                # compare-and-set: do not clobber a concurrent password change
                cur = tx.execute("UPDATE principals SET password_hash=?, updated_at=? WHERE id=? AND password_hash=?",
                                 (new_hash, self.core.clock.now(), pid, stored))
                if cur.rowcount:
                    self.core.events.emit(tx, row["org_id"], "password_rehashed", principal_id=pid)
        return True

    # ------------------------------------------------------------------ lifecycle
    def transition(self, org_id: str, pid: str, new_state: str, *, actor: str, reason: str = "", tx=None) -> dict:
        if new_state not in STATES:
            raise ValidationError("unknown state")
        core = self.core

        def apply(t) -> dict:
            row = self.row(pid, t)
            if row is None or row["org_id"] != org_id:
                raise NotFound("principal not found")
            if new_state not in TRANSITIONS[row["state"]]:
                raise StateError(f"cannot move account from {row['state']} to {new_state}")
            if new_state != "active":
                core.authz_repo.assert_not_above(t, org_id, actor, pid, what="suspending, locking or disabling an account that holds permissions the caller does not hold")
            if new_state == "active" and row["kind"] == "user" and row["password_hash"] is None \
                    and not t.one("SELECT 1 FROM federation_links WHERE principal_id=?", (pid,)):
                raise StateError("a user without a credential cannot be activated; issue an invitation")
            now = core.clock.now()
            t.execute("UPDATE principals SET state=?, updated_at=? WHERE id=?", (new_state, now, pid))
            if new_state not in ("active",):
                core.sessions.revoke_principal_sessions(t, pid, f"account_{new_state}")
                t.execute("UPDATE principals SET token_epoch=token_epoch+1 WHERE id=?", (pid,))
            if new_state == "deleted":
                self._tombstone(t, row)
            core.audit.record(t, org_id, actor, f"principal.state.{new_state}", pid, {"from": row["state"], "reason": reason})
            core.changes.record(t, org_id, [("principal", pid)])
            return public(self.row(pid, t))

        if tx is not None:
            return apply(tx)
        with core.db.tx() as t:
            return apply(t)

    def _tombstone(self, tx, row) -> None:
        pid, org_id = row["id"], row["org_id"]
        tx.execute(
            "UPDATE principals SET username_norm=?, email=NULL, password_hash=NULL, external_id=NULL, attrs='{}' WHERE id=?",
            ("~deleted~" + pid, pid),
        )
        for table in ("mfa_totp", "recovery_codes", "federation_links"):
            tx.execute(f"DELETE FROM {table} WHERE principal_id=?", (pid,))  # noqa: S608 (static fragments only: columns come from an allowlist, values are bound parameters)  # nosec B608
        tx.execute("UPDATE service_secrets SET revoked_at=? WHERE principal_id=? AND revoked_at IS NULL", (self.core.clock.now(), pid))
        self.core.groups.remove_member_everywhere(tx, org_id, pid)
        self.core.authz_repo.purge_subject(tx, org_id, pid)

    def update(self, org_id: str, pid: str, *, display_name: str | None = None, email: str | None = None,
               attrs: dict | None = None, actor: str) -> dict:
        with self.core.db.tx() as tx:
            row = self.row(pid, tx)
            if row is None or row["org_id"] != org_id:
                raise NotFound("principal not found")
            if row["state"] == "deleted":
                raise StateError("account is deleted")
            if display_name is not None:
                check_str(display_name, "display_name", max_len=200, min_len=0)
            if email is not None:
                check_str(email, "email", max_len=254)
            if email is not None and email != row["email"]:
                # The e-mail address is where recovery and invitation tokens are delivered: whoever controls it controls the account.
                self.core.authz_repo.assert_not_above(tx, org_id, actor, pid, what="changing the e-mail address of an account")
                self._cancel_recovery(tx, pid)
            tx.execute(
                "UPDATE principals SET display_name=?, email=?, attrs=?, updated_at=? WHERE id=?",
                (row["display_name"] if display_name is None else display_name, row["email"] if email is None else email,
                 row["attrs"] if attrs is None else _attrs(attrs), self.core.clock.now(), pid),
            )
            self.core.audit.record(tx, org_id, actor, "principal.update", pid, {"fields": [k for k, v in (("display_name", display_name), ("email", email), ("attrs", attrs)) if v is not None]})
            self.core.changes.record(tx, org_id, [("principal", pid)])
            return public(self.row(pid, tx))
