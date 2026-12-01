"""Access token issuance and verification (JWT over JWS, RFC 7519/7515), revocation, introspection.

Verification order is deliberate: structure and algorithm allowlist, key resolution (the key record
decides the algorithm), signature, registered claims, token type, then the stateful checks
(revocation list, session, account state, token epoch, organization state).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..crypto import jws
from ..errors import TokenError
from ..util import b64u_encode, new_id

if TYPE_CHECKING:
    from ..core import Core

ACCESS_TYP = "at+jwt"
ID_TYP = "JWT"


@dataclass(frozen=True)
class Verified:
    claims: dict
    principal_id: str
    org_id: str
    session_id: str | None
    scopes: frozenset[str]
    amr: tuple[str, ...]
    kind: str

    @property
    def mfa(self) -> bool:
        return "otp" in self.amr or "rcv" in self.amr


@dataclass(frozen=True)
class TokenSet:
    access_token: str
    refresh_token: str | None
    expires_in: int
    session_id: str | None
    token_type: str = "Bearer"  # noqa: S105 (a protocol label, not a credential)
    scope: str = ""

    def to_dict(self) -> dict:
        out = {"access_token": self.access_token, "token_type": self.token_type, "expires_in": self.expires_in, "scope": self.scope}
        if self.refresh_token:
            out["refresh_token"] = self.refresh_token
        if self.session_id:
            out["session_id"] = self.session_id
        return out


class TokenService:
    def __init__(self, core: Core):
        self.core = core

    # ------------------------------------------------------------------ issue
    def _sign(self, claims: dict, typ: str) -> str:
        kid, alg, key = self.core.keyring.signing_key()
        return jws.sign(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode(), alg=alg, key=key, kid=kid, typ=typ)

    def issue_access(self, principal_row, *, session_id: str | None, scope: str = "", amr: list[str] | None = None,
                     client_id: str | None = None, ttl: int | None = None) -> tuple[str, dict]:
        s, now = self.core.settings, self.core.clock.now()
        ttl = min(ttl or s.access_ttl, s.access_ttl)
        claims: dict[str, Any] = {
            "iss": s.issuer, "sub": principal_row["id"], "aud": s.audience, "org": principal_row["org_id"],
            "jti": new_id("jti_"), "iat": int(now), "nbf": int(now), "exp": int(now) + ttl,
            "scope": scope, "te": principal_row["token_epoch"], "pk": principal_row["kind"], "amr": amr or [],
        }
        if session_id:
            claims["sid"] = session_id
        if client_id:
            claims["client_id"] = client_id
        return self._sign(claims, ACCESS_TYP), claims

    def issue_id_token(self, principal_row, *, client_id: str, nonce: str | None, amr: list[str], auth_time: float,
                       access_token: str | None = None) -> str:
        """`access_token`, when given, is bound into the id token as `at_hash` (OIDC Core 3.1.3.6).

        The hash follows the signing algorithm: SHA-256 for ES256, SHA-512 for EdDSA (Ed25519), left half in both cases.
        """
        s, now = self.core.settings, self.core.clock.now()
        kid, alg, key = self.core.keyring.signing_key()  # one resolution: the hash and the signature use the same key
        claims: dict[str, Any] = {
            "iss": s.issuer, "sub": principal_row["id"], "aud": client_id, "iat": int(now), "nbf": int(now),
            "exp": int(now) + s.id_token_ttl, "auth_time": int(auth_time), "amr": amr, "org": principal_row["org_id"],
            "preferred_username": principal_row["username"],
        }
        if nonce:
            claims["nonce"] = nonce
        if access_token:
            digest = hashlib.sha512 if alg == "EdDSA" else hashlib.sha256
            h = digest(access_token.encode("ascii")).digest()
            claims["at_hash"] = b64u_encode(h[: len(h) // 2])
        return jws.sign(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode(), alg=alg, key=key, kid=kid, typ=ID_TYP)

    def issue_for_session(self, tx, session_row, principal_row, *, scope: str = "", amr: list[str] | None = None,
                          client_id: str | None = None, with_refresh: bool = True, family_id: str | None = None,
                          refresh: str | None = None) -> TokenSet:
        """Create an access token (and a refresh token unless one is supplied or disabled) inside `tx`."""
        access, _claims = self.issue_access(principal_row, session_id=session_row["id"], scope=scope, amr=amr, client_id=client_id)
        rt = refresh
        if rt is None and with_refresh:
            rt = self.core.sessions.issue_refresh(tx, session_row, client_id=client_id, scope=scope, family_id=family_id)
        return TokenSet(access, rt, self.core.settings.access_ttl, session_row["id"], scope=scope)

    # ------------------------------------------------------------------ verify
    def verify_signed(self, token: str, *, typ: str = ACCESS_TYP) -> dict:
        """Stateless verification: signature, key state, registered claims, token type. Returns claims."""
        s = self.core.settings
        parsed = jws.parse(token, allowed_algs=jws.SIGN_ALGS)
        alg, key = self.core.keyring.verification_key(parsed.kid)
        jws.verify(parsed, key, alg)
        if parsed.header.get("typ") != typ:
            raise TokenError("wrong_token_type")
        claims = jws.decode_claims(parsed)
        aud_claim = claims.get("aud")
        audience = s.audience if typ == ACCESS_TYP else aud_claim if isinstance(aud_claim, str) else ""
        jws.validate_claims(claims, now=self.core.clock.now(), issuer=s.issuer, audience=audience, leeway=s.clock_leeway)
        return claims

    def verify_access(self, token: str, *, required_scope: str | None = None) -> Verified:
        claims = self.verify_signed(token)
        core = self.core
        pid, org_id, jti = claims["sub"], claims.get("org"), claims.get("jti")
        if not isinstance(org_id, str) or not isinstance(jti, str) or not isinstance(claims.get("te"), int) or isinstance(claims.get("te"), bool):
            raise TokenError("malformed")
        sid = claims.get("sid")
        scope = claims.get("scope", "")
        amr = claims.get("amr", [])
        if not isinstance(scope, str) or not isinstance(amr, list) or not all(isinstance(a, str) for a in amr) or (sid is not None and not isinstance(sid, str)):
            raise TokenError("malformed")
        with core.db.snapshot() as tx:
            if tx.one("SELECT 1 FROM revoked_tokens WHERE jti=?", (jti,)):
                raise TokenError("revoked")
            prow = tx.one("SELECT * FROM principals WHERE id=?", (pid,))
            if prow is None or prow["org_id"] != org_id:
                raise TokenError("unknown_subject")
            if prow["state"] != "active":
                raise TokenError("account_inactive")
            if prow["token_epoch"] != claims["te"]:
                raise TokenError("epoch_mismatch")
            if claims.get("pk") != prow["kind"]:
                raise TokenError("kind_mismatch")
            if not core.orgs.is_operational(org_id, tx):
                raise TokenError("org_inactive")
            if prow["kind"] == "user":
                if not sid or core.sessions.get_active(tx, sid) is None:
                    raise TokenError("session_inactive")
                srow = tx.one("SELECT principal_id FROM sessions WHERE id=?", (sid,))
                if srow is None or srow["principal_id"] != pid:
                    raise TokenError("session_mismatch")
        scopes = frozenset(scope.split())
        if required_scope is not None and required_scope not in scopes:
            raise TokenError("insufficient_scope")
        return Verified(claims, pid, org_id, sid, scopes, tuple(amr), prow["kind"])

    # ------------------------------------------------------------------ revoke / introspect
    def revoke(self, token: str, *, actor: str | None = None) -> bool:
        """Revoke a token we issued by jti (RFC 7009 behaviour: unknown or invalid tokens are a silent no-op)."""
        try:
            claims = self.verify_signed(token)
        except TokenError:
            return False
        core = self.core
        with core.db.tx() as tx:
            tx.execute("INSERT OR IGNORE INTO revoked_tokens(jti,expires_at,revoked_at,reason) VALUES(?,?,?,?)",
                       (claims["jti"], float(claims["exp"]) + core.settings.clock_leeway, core.clock.now(), "revoked"))
            org = claims.get("org", "system")
            core.audit.record(tx, org, actor or claims["sub"], "token.revoke", claims["jti"], {"sub": claims["sub"]})
        return True

    def introspect(self, token: str) -> dict:
        """RFC 7662 style response. Never reveals why a token is inactive."""
        try:
            v = self.verify_access(token)
        except TokenError:
            return {"active": False}
        c = v.claims
        return {"active": True, "sub": c["sub"], "org": v.org_id, "scope": c.get("scope", ""), "exp": c["exp"], "iat": c["iat"],
                "client_id": c.get("client_id"), "token_type": "Bearer", "jti": c["jti"]}  # nosec B105
