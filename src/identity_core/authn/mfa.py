"""TOTP enrolment/verification (RFC 6238) and single-use recovery codes."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..errors import AccountLocked, NotFound, StateError, ValidationError
from ..util import consteq, new_id
from . import totp

if TYPE_CHECKING:
    from ..core import Core

RECOVERY_CODE_COUNT = 10


class MfaService:
    def __init__(self, core: Core):
        self.core = core

    def enrolled(self, pid: str, tx=None) -> bool:
        q = tx.one if tx else self.core.db.one
        row = q("SELECT confirmed FROM mfa_totp WHERE principal_id=?", (pid,))
        return bool(row and row["confirmed"])

    def _secret(self, row) -> bytes:
        return self.core.vault.open("totp-secret", bytes(row["secret_sealed"]), aad=row["principal_id"].encode())

    def begin_enrollment(self, org_id: str, pid: str, *, issuer: str = "identity.core") -> dict:
        core = self.core
        with core.db.tx() as tx:
            prow = core.principals.row(pid, tx)
            if prow is None or prow["org_id"] != org_id or prow["kind"] != "user" or prow["state"] != "active":
                raise NotFound("user not found")
            if self.enrolled(pid, tx):
                raise StateError("MFA is already enrolled")
            secret = totp.new_secret()
            sealed = core.vault.seal("totp-secret", secret, aad=pid.encode())
            tx.execute(
                "INSERT INTO mfa_totp(principal_id,secret_sealed,confirmed,last_step,created_at) VALUES(?,?,0,-1,?) "
                "ON CONFLICT(principal_id) DO UPDATE SET secret_sealed=excluded.secret_sealed, confirmed=0, last_step=-1, created_at=excluded.created_at",
                (pid, sealed, core.clock.now()),
            )
            import base64

            return {"secret": base64.b32encode(secret).decode().rstrip("="),
                    "otpauth_uri": totp.otpauth_uri(secret, prow["username"], issuer)}

    def confirm_enrollment(self, org_id: str, pid: str, code: str) -> list[str]:
        """Confirm with a valid code; returns the recovery codes (shown once)."""
        core = self.core
        key = core.throttle.key("mfa", pid)
        out: list[str] | None = None
        fail = False
        with core.db.tx() as tx:
            core.throttle.check(tx, key)
            prow = core.principals.row(pid, tx)
            row = tx.one("SELECT * FROM mfa_totp WHERE principal_id=?", (pid,))
            if prow is None or prow["org_id"] != org_id or row is None or row["confirmed"]:
                raise NotFound("no pending enrolment")
            step = totp.verify_totp(self._secret(row), code, core.clock.now())
            if step is None:
                core.throttle.failure(tx, key)
                core.events.emit(tx, org_id, "mfa_failure", principal_id=pid, detail={"stage": "enrol"})
                fail = True
            else:
                core.throttle.success(tx, key)
                tx.execute("UPDATE mfa_totp SET confirmed=1, last_step=? WHERE principal_id=?", (step, pid))
                out = self._new_recovery_codes(tx, pid)
                core.audit.record(tx, org_id, pid, "mfa.enrolled", pid, {})
                core.events.emit(tx, org_id, "mfa_enrolled", principal_id=pid)
        if fail:
            raise ValidationError("invalid verification code", code="invalid_code")
        return out  # type: ignore[return-value]

    def _new_recovery_codes(self, tx, pid: str) -> list[str]:
        core = self.core
        tx.execute("DELETE FROM recovery_codes WHERE principal_id=?", (pid,))
        codes = []
        for _ in range(RECOVERY_CODE_COUNT):
            c = totp.new_recovery_code()
            codes.append(c)
            tx.execute("INSERT INTO recovery_codes(id,principal_id,code_mac,created_at) VALUES(?,?,?,?)",
                       (new_id("rc_"), pid, core.vault.mac("recovery-code", c), core.clock.now()))
        return codes

    def regenerate_recovery_codes(self, org_id: str, pid: str, *, actor: str) -> list[str]:
        with self.core.db.tx() as tx:
            prow = self.core.principals.row(pid, tx)
            if prow is None or prow["org_id"] != org_id or not self.enrolled(pid, tx):
                raise NotFound("MFA not enrolled")
            codes = self._new_recovery_codes(tx, pid)
            self.core.audit.record(tx, org_id, actor, "mfa.recovery_codes_regenerated", pid, {})
            return codes

    def remaining_recovery_codes(self, pid: str) -> int:
        return self.core.db.agg("SELECT COUNT(*) AS n FROM recovery_codes WHERE principal_id=? AND used_at IS NULL", (pid,))["n"]

    def verify_second_factor(self, tx, org_id: str, pid: str, *, code: str | None, recovery_code: str | None,
                             ip: str | None = None) -> str | None:
        """Verify TOTP or recovery code inside `tx`. Returns the AMR value ('otp'|'rcv') or None on failure.

        The attempt is counted against the throttle *before* verification so parallel guesses cannot
        outrun the lockout; success clears the counter.
        """
        core = self.core
        key = core.throttle.key("mfa", pid)
        core.throttle.check(tx, key)
        locked = core.throttle.failure(tx, key)  # reserve the attempt
        method: str | None = None
        if code is not None:
            row = tx.one("SELECT * FROM mfa_totp WHERE principal_id=? AND confirmed=1", (pid,))
            if row:
                step = totp.verify_totp(self._secret(row), code, core.clock.now(), last_step=row["last_step"])
                if step is not None:
                    cur = tx.execute("UPDATE mfa_totp SET last_step=? WHERE principal_id=? AND last_step<?", (step, pid, step))
                    if cur.rowcount:
                        method = "otp"
        elif recovery_code is not None:
            norm = totp.normalise_recovery_code(recovery_code)
            if norm:
                mac = core.vault.mac("recovery-code", norm)
                for r in tx.all("SELECT id, code_mac FROM recovery_codes WHERE principal_id=? AND used_at IS NULL", (pid,)):
                    if consteq(r["code_mac"], mac):
                        cur = tx.execute("UPDATE recovery_codes SET used_at=? WHERE id=? AND used_at IS NULL", (core.clock.now(), r["id"]))
                        if cur.rowcount:
                            method = "rcv"
                        break
        if method:
            core.throttle.success(tx, key)
        else:
            core.events.emit(tx, org_id, "mfa_failure", principal_id=pid, ip=ip, detail={"locked": bool(locked)})
            if locked:
                core.events.emit(tx, org_id, "account_lockout", principal_id=pid, ip=ip, detail={"factor": "mfa"})
        return method

    def reset(self, org_id: str, pid: str, *, actor: str, tx=None) -> None:
        """Remove all second factors (administrative; reached through an approval workflow)."""
        core = self.core

        def apply(t) -> None:
            prow = core.principals.row(pid, t)
            if prow is None or prow["org_id"] != org_id:
                raise NotFound("user not found")
            t.execute("DELETE FROM mfa_totp WHERE principal_id=?", (pid,))
            t.execute("DELETE FROM recovery_codes WHERE principal_id=?", (pid,))
            core.sessions.revoke_principal_sessions(t, pid, "mfa_reset")
            t.execute("UPDATE principals SET token_epoch=token_epoch+1 WHERE id=?", (pid,))
            core.audit.record(t, org_id, actor, "mfa.reset", pid, {})
            core.events.emit(t, org_id, "mfa_reset", principal_id=pid, detail={"by": actor})

        if tx is not None:
            apply(tx)
        else:
            with core.db.tx() as t:
                apply(t)


__all__ = ["MfaService", "AccountLocked"]
