"""Signing key lifecycle: generation, staged publication, rotation with overlap, emergency revocation.

States: pending (published in JWKS, not yet signing) -> active (signs) -> retired (verify only
until `verify_until`) -> expired (implicit). `revoked` is terminal and takes effect immediately.
Exactly one key is active at any time once the ring is bootstrapped. Private keys are sealed with
AES-256-GCM under a vault-derived key, with the kid as associated data.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass

from ..clock import Clock
from ..db import Database
from ..errors import StateError, TokenError, ValidationError
from ..util import canonical_json
from ..vault import KeyVault
from . import jws


@dataclass(frozen=True)
class KeyRecord:
    kid: str
    alg: str
    state: str
    public_jwk: dict
    created_at: float
    activated_at: float | None
    retired_at: float | None
    verify_until: float | None
    revoked_at: float | None


class KeyRing:
    def __init__(
        self,
        db: Database,
        vault: KeyVault,
        clock: Clock,
        *,
        default_alg: str = "ES256",
        min_overlap_seconds: float = 0.0,
    ):
        if default_alg not in jws.SIGN_ALGS:
            raise ValidationError("unsupported signing algorithm")
        self.db, self.vault, self.clock = db, vault, clock
        self.default_alg = default_alg
        self.min_overlap = float(min_overlap_seconds)
        self._mutex = threading.RLock()
        self._records: dict[str, KeyRecord] = {}
        self._pub: dict[str, jws.PublicKey] = {}
        self._priv: dict[str, jws.PrivateKey] = {}
        self._reload()

    # ------------------------------------------------------------------ internals
    def _reload(self) -> None:
        with self._mutex:
            rows = self.db.all("SELECT * FROM signing_keys")
            self._records = {
                r["kid"]: KeyRecord(
                    r["kid"], r["alg"], r["state"], json.loads(r["public_jwk"]), r["created_at"],
                    r["activated_at"], r["retired_at"], r["verify_until"], r["revoked_at"],
                )
                for r in rows
            }
            self._pub = {k: jws.public_key_from_jwk(v.public_jwk) for k, v in self._records.items()}
            self._priv = {k: v for k, v in self._priv.items() if k in self._records and self._records[k].state == "active"}

    def _create(self, tx, alg: str, state: str) -> str:
        key = jws.generate_private_key(alg)
        kid = jws.jwk_thumbprint(jws.public_jwk(key))
        pub = jws.public_jwk(key, kid=kid)
        sealed = self.vault.seal("signing-key", jws.private_key_to_pem(key), aad=kid.encode())
        now = self.clock.now()
        tx.execute(
            "INSERT INTO signing_keys(kid,alg,state,public_jwk,private_sealed,created_at,activated_at) VALUES(?,?,?,?,?,?,?)",
            (kid, alg, state, canonical_json(pub).decode(), sealed, now, now if state == "active" else None),
        )
        return kid

    # ------------------------------------------------------------------ public API
    def bootstrap(self) -> str:
        """Ensure an active signing key exists. Idempotent."""
        with self.db.tx() as tx:
            row = tx.one("SELECT kid FROM signing_keys WHERE state='active'")
            if row:
                return row["kid"]
            kid = self._create(tx, self.default_alg, "active")
            tx.on_commit(self._reload)
            return kid

    def stage_next(self, alg: str | None = None) -> str:
        """Publish the next key in JWKS before it signs, so relying parties can cache it."""
        alg = alg or self.default_alg
        if alg not in jws.SIGN_ALGS:
            raise ValidationError("unsupported signing algorithm")
        with self.db.tx() as tx:
            if tx.one("SELECT 1 FROM signing_keys WHERE state='pending'"):
                raise StateError("a pending key already exists")
            kid = self._create(tx, alg, "pending")
            tx.on_commit(self._reload)
            return kid

    def rotate(self, *, overlap_seconds: float | None = None, alg: str | None = None) -> tuple[str, str]:
        """Promote the pending key (or create one), retire the active key for `overlap_seconds`.

        `overlap_seconds` must be at least the configured minimum (max token lifetime plus leeway)
        so no token signed by the outgoing key can outlive its verification key.
        Returns (new_kid, retired_kid).
        """
        overlap = self.min_overlap if overlap_seconds is None else float(overlap_seconds)
        if overlap < self.min_overlap:
            raise ValidationError(f"overlap must be at least {self.min_overlap} seconds (max token lifetime + leeway)")
        now = self.clock.now()
        with self.db.tx() as tx:
            old = tx.one("SELECT kid FROM signing_keys WHERE state='active'")
            pending = tx.one("SELECT kid FROM signing_keys WHERE state='pending'")
            if pending:
                new_kid = pending["kid"]
                tx.execute("UPDATE signing_keys SET state='active', activated_at=? WHERE kid=?", (now, new_kid))
            else:
                new_kid = self._create(tx, alg or self.default_alg, "active")
            if old:
                tx.execute(
                    "UPDATE signing_keys SET state='retired', retired_at=?, verify_until=? WHERE kid=?",
                    (now, now + overlap, old["kid"]),
                )
            tx.on_commit(self._reload)
            return new_kid, (old["kid"] if old else "")

    def revoke(self, kid: str) -> str | None:
        """Immediately stop trusting `kid`. If it was the signing key a new one takes over atomically."""
        now = self.clock.now()
        with self.db.tx() as tx:
            row = tx.one("SELECT state FROM signing_keys WHERE kid=?", (kid,))
            if row is None:
                raise ValidationError("unknown kid")
            if row["state"] == "revoked":
                raise StateError("key already revoked")
            tx.execute("UPDATE signing_keys SET state='revoked', revoked_at=? WHERE kid=?", (now, kid))
            replacement = None
            if row["state"] == "active":
                pending = tx.one("SELECT kid FROM signing_keys WHERE state='pending'")
                if pending:
                    replacement = pending["kid"]
                    tx.execute("UPDATE signing_keys SET state='active', activated_at=? WHERE kid=?", (now, replacement))
                else:
                    replacement = self._create(tx, self.default_alg, "active")
            tx.on_commit(self._reload)
            return replacement

    def signing_key(self) -> tuple[str, str, jws.PrivateKey]:
        with self._mutex:
            for rec in self._records.values():
                if rec.state == "active":
                    key = self._priv.get(rec.kid)
                    if key is None:
                        row = self.db.agg("SELECT private_sealed FROM signing_keys WHERE kid=?", (rec.kid,))
                        pem = self.vault.open("signing-key", bytes(row["private_sealed"]), aad=rec.kid.encode())
                        key = jws.private_key_from_pem(pem)
                        self._priv[rec.kid] = key
                    return rec.kid, rec.alg, key
        raise StateError("no active signing key; run bootstrap")

    def verification_key(self, kid: str | None) -> tuple[str, jws.PublicKey]:
        """Resolve a verification key. Raises TokenError(reason) for any key that must not verify."""
        if kid is None:
            raise TokenError("missing_kid")
        rec = self._records.get(kid)
        if rec is None:
            raise TokenError("unknown_kid")
        if rec.state == "revoked":
            raise TokenError("key_revoked")
        if rec.state == "pending":
            raise TokenError("key_not_active")
        if rec.state == "retired" and (rec.verify_until is None or self.clock.now() >= rec.verify_until):
            raise TokenError("key_expired")
        return rec.alg, self._pub[kid]

    def jwks(self) -> dict:
        now = self.clock.now()
        keys = []
        for rec in sorted(self._records.values(), key=lambda r: r.created_at):
            if rec.state in ("active", "pending") or (rec.state == "retired" and rec.verify_until and now < rec.verify_until):
                keys.append(rec.public_jwk)
        return {"keys": keys}

    def records(self) -> list[KeyRecord]:
        return sorted(self._records.values(), key=lambda r: r.created_at)
