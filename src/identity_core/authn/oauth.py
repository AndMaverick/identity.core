"""OAuth 2.0 authorization server subset with OpenID Connect id tokens.

Implemented and tested (RFC sections):
  RFC 6749 4.1 authorization code grant (confidential and public clients), 4.4 client credentials,
  6 refresh token grant with rotation, 5.2 error responses.
  RFC 7636 PKCE: S256 only, mandatory for every client ("plain" is rejected).
  RFC 7009 style revocation lives in TokenService.revoke; RFC 7662 style introspection in TokenService.
  RFC 9207 `iss` parameter in authorization responses.
  OpenID Connect Core 1.0: id_token (3.1.3.7 validation rules are exercised by the relying party tests),
  nonce, at_hash, auth_time, discovery document, UserInfo with scope-gated claims.
Not implemented: implicit and hybrid flows, resource owner password grant, dynamic client registration,
request objects, consent screens (clients are first-party registrations), `prompt`/`max_age`.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..errors import AuthenticationError, IdentityError, NotFound, StateError, ValidationError
from ..util import b64u_encode, check_str, consteq, new_id, random_secret, split_token
from .tokens import Verified

if TYPE_CHECKING:
    from ..core import Core

SCOPE_RE = re.compile(r"^[a-z0-9:._-]{1,64}$")
VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
OIDC_SCOPES = ("openid", "profile", "email")
MAX_REDIRECT_URIS = 10


class OAuthError(IdentityError):
    """RFC 6749 section 5.2 error. `code` is one of the registered error strings."""

    status = 400

    def __init__(self, code: str, description: str = "", *, status: int = 400):
        super().__init__(description or code, code=code)
        self.status = status


def parse_scope(scope: Any) -> list[str]:
    if scope is None or scope == "":
        return []
    if not isinstance(scope, str) or len(scope) > 1024:
        raise OAuthError("invalid_scope", "malformed scope")
    parts = scope.split(" ")
    if len(parts) > 20 or not all(SCOPE_RE.match(p) for p in parts):
        raise OAuthError("invalid_scope", "malformed scope")
    return sorted(set(parts))


def _redirect_ok(uri: str) -> bool:
    # Printable ASCII only: control characters (header injection), spaces and unencoded non-ASCII are refused.
    if not uri.isascii() or not all(0x21 <= ord(ch) <= 0x7E for ch in uri) or len(uri) > 2048:
        return False
    try:
        u = urlsplit(uri)
        _ = u.port  # raises ValueError for a non-numeric or out-of-range port
    except ValueError:
        return False
    if u.fragment or not u.netloc or u.username or u.password or "*" in uri:
        return False
    if u.scheme == "https":
        return True
    return u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")  # loopback redirects (RFC 8252 7.3)


def pkce_challenge(verifier: str) -> str:
    return b64u_encode(hashlib.sha256(verifier.encode("ascii")).digest())


class OAuthService:
    def __init__(self, core: Core):
        self.core = core
        self._dummy_mac = core.vault.mac("client-secret", "no-such-client")

    # ------------------------------------------------------------------ clients
    def register_client(self, org_id: str, name: str, *, kind: str, redirect_uris: list[str] | None = None,
                        scopes: list[str] | None = None, actor: str) -> dict:
        check_str(name, "client name", max_len=100)
        if kind not in ("public", "confidential"):
            raise ValidationError("kind must be public or confidential")
        uris = redirect_uris or []
        if len(uris) > MAX_REDIRECT_URIS or not all(isinstance(u, str) and _redirect_ok(u) for u in uris):
            raise ValidationError("redirect_uris must be absolute https (or loopback http) URLs without fragments or wildcards")
        scopes = scopes or list(OIDC_SCOPES)
        for sc in scopes:
            if not isinstance(sc, str) or not SCOPE_RE.match(sc):
                raise ValidationError("invalid scope")
        core = self.core
        with core.db.tx() as tx:
            org = tx.one("SELECT state FROM orgs WHERE id=?", (org_id,))
            if org is None or org["state"] != "active":
                raise NotFound("organization not found")
            cid, secret = new_id("cli_"), None
            mac = None
            if kind == "confidential":
                secret = random_secret(32)
                mac = core.vault.mac("client-secret", secret)
            tx.execute("INSERT INTO oauth_clients(client_id,org_id,name,kind,secret_mac,redirect_uris,scopes,state,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                       (cid, org_id, name, kind, mac, json.dumps(uris), json.dumps(sorted(set(scopes))), "active", core.clock.now()))
            core.audit.record(tx, org_id, actor, "oauth.client.register", cid, {"name": name, "kind": kind})
        out = {"client_id": cid, "org_id": org_id, "name": name, "kind": kind, "redirect_uris": uris, "scopes": sorted(set(scopes))}
        if secret:
            out["client_secret"] = secret
        return out

    def set_client_state(self, org_id: str, client_id: str, state: str, *, actor: str) -> None:
        if state not in ("active", "disabled"):
            raise ValidationError("state must be active or disabled")
        with self.core.db.tx() as tx:
            cur = tx.execute("UPDATE oauth_clients SET state=? WHERE client_id=? AND org_id=?", (state, client_id, org_id))
            if cur.rowcount == 0:
                raise NotFound("client not found")
            self.core.audit.record(tx, org_id, actor, f"oauth.client.{state}", client_id, {})

    def list_clients(self, org_id: str) -> list[dict]:
        """Client registrations for an organization. Never includes secret material."""
        return [{"client_id": r["client_id"], "name": r["name"], "kind": r["kind"], "redirect_uris": json.loads(r["redirect_uris"]),
                 "scopes": json.loads(r["scopes"]), "state": r["state"], "created_at": r["created_at"]}
                for r in self.core.db.all("SELECT * FROM oauth_clients WHERE org_id=? ORDER BY created_at, rowid", (org_id,))]

    def _client(self, tx, client_id: Any):
        row = tx.one("SELECT * FROM oauth_clients WHERE client_id=?", (client_id,)) if isinstance(client_id, str) else None
        return row

    def _auth_client(self, tx, client_id: Any, client_secret: Any):
        """Authenticate a client. Public clients present no secret; confidential clients must.

        The keyed comparison runs for every request, including unknown clients, so the work done does not
        depend on whether the client exists.
        """
        row = self._client(tx, client_id)
        stored = row["secret_mac"] if row and row["secret_mac"] else self._dummy_mac
        presented = self.core.vault.mac("client-secret", client_secret if isinstance(client_secret, str) else "")
        matches = consteq(stored, presented)
        if row is None or row["state"] != "active":
            raise OAuthError("invalid_client", "unknown or disabled client", status=401)
        if row["kind"] == "confidential" and not matches:
            raise OAuthError("invalid_client", "client authentication failed", status=401)
        if row["kind"] == "public" and client_secret:
            raise OAuthError("invalid_client", "public clients must not present a secret", status=401)
        if not self.core.orgs.is_operational(row["org_id"], tx):
            raise OAuthError("invalid_client", "organization is not active", status=401)
        return row

    # ------------------------------------------------------------------ authorization endpoint
    def authorize(self, who: Verified, *, client_id: str, redirect_uri: str, response_type: str = "code", scope: str = "",
                  state: str | None = None, code_challenge: str | None = None, code_challenge_method: str | None = None,
                  nonce: str | None = None) -> dict:
        """Issue an authorization code for the already-authenticated user `who`. Returns {"redirect": url, "code": ...}."""
        core = self.core
        with core.db.snapshot() as tx:
            client = self._client(tx, client_id)
            if client is None or client["state"] != "active":
                raise OAuthError("invalid_request", "unknown client")  # never redirect for an unknown client
            if client["org_id"] != who.org_id:
                with core.db.tx() as t2:
                    core.events.emit(t2, who.org_id, "cross_tenant_attempt", principal_id=who.principal_id, detail={"client": client_id})
                raise OAuthError("invalid_request", "unknown client")
            uris = json.loads(client["redirect_uris"])
            if redirect_uri not in uris:  # exact string match (RFC 6749 3.1.2.3); never redirect on mismatch
                raise OAuthError("invalid_request", "redirect_uri is not registered for this client")
        if who.kind != "user" or not who.session_id:
            raise OAuthError("access_denied", "authorization requires an interactive user session")

        def fail(code: str, desc: str) -> dict:
            q = {"error": code, "error_description": desc, "iss": core.settings.issuer}
            if state:
                q["state"] = state
            return {"error": code, "redirect": _with_query(redirect_uri, q)}

        if response_type != "code":
            return fail("unsupported_response_type", "only the authorization code flow is supported")
        if not code_challenge or not isinstance(code_challenge, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", code_challenge):
            return fail("invalid_request", "a PKCE S256 code_challenge is required")
        if code_challenge_method != "S256":
            return fail("invalid_request", "code_challenge_method must be S256")
        try:
            scopes = parse_scope(scope)
        except OAuthError as exc:
            return fail(exc.code, str(exc))
        allowed = set(json.loads(client["scopes"]))
        if not set(scopes) <= allowed:
            return fail("invalid_scope", "scope exceeds what the client may request")
        if nonce is not None and (not isinstance(nonce, str) or len(nonce) > 256):
            return fail("invalid_request", "bad nonce")
        if state is not None and (not isinstance(state, str) or len(state) > 512):
            return fail("invalid_request", "bad state")
        with core.db.tx() as tx:
            sess = core.sessions.get_active(tx, who.session_id)
            if sess is None or sess["principal_id"] != who.principal_id:
                raise OAuthError("access_denied", "session is not active")
            cid, raw = new_id("cod_"), random_secret(32)
            now = core.clock.now()
            tx.execute(
                "INSERT INTO auth_codes(code_id,secret_mac,client_id,principal_id,session_id,redirect_uri,code_challenge,scope,nonce,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (cid, core.vault.mac("auth-code", raw), client_id, who.principal_id, who.session_id, redirect_uri, code_challenge,
                 " ".join(scopes), nonce, now, now + core.settings.auth_code_ttl),
            )
        code = f"{cid}.{raw}"
        q = {"code": code, "iss": core.settings.issuer}
        if state:
            q["state"] = state
        return {"redirect": _with_query(redirect_uri, q), "code": code}

    # ------------------------------------------------------------------ token endpoint
    def token(self, params: dict, *, client_id: str | None = None, client_secret: str | None = None, ip: str | None = None) -> dict:
        """RFC 6749 section 3.2. `client_id`/`client_secret` come from HTTP Basic auth if the caller used it."""
        if not isinstance(params, dict):
            raise OAuthError("invalid_request", "malformed request")
        grant = params.get("grant_type")
        body_cid = params.get("client_id")
        if client_id is not None and body_cid is not None and body_cid != client_id:
            raise OAuthError("invalid_request", "client_id in the body does not match the authenticated client")
        cid = client_id or body_cid
        secret = client_secret if client_secret is not None else params.get("client_secret")
        if grant == "authorization_code":
            return self._code_grant(params, cid, secret, ip)
        if grant == "refresh_token":
            return self._refresh_grant(params, cid, secret, ip)
        if grant == "client_credentials":
            return self._client_credentials(params, cid, secret, ip)
        raise OAuthError("unsupported_grant_type", "grant_type must be authorization_code, refresh_token or client_credentials")

    def _client_credentials(self, params: dict, cid: Any, secret: Any, ip: str | None) -> dict:
        core = self.core
        if not isinstance(cid, str) or not isinstance(secret, str):
            raise OAuthError("invalid_client", "client_id and client_secret are required", status=401)
        try:
            svc = core.principals.authenticate_service(cid, secret, ip=ip)
        except AuthenticationError as exc:
            if exc.code == "account_inactive":
                raise OAuthError("unauthorized_client", "service identity is not active", status=401) from exc
            raise OAuthError("invalid_client", "client authentication failed", status=401) from exc
        except IdentityError as exc:  # lockout
            raise OAuthError("invalid_client", "client authentication failed", status=429 if exc.status == 429 else 401) from exc
        scopes = parse_scope(params.get("scope"))
        row = core.principals.row(svc["id"])
        access, _ = core.tokens.issue_access(row, session_id=None, scope=" ".join(scopes), amr=["client_secret"], client_id=svc["id"])
        with core.db.tx() as tx:
            core.audit.record(tx, svc["org_id"], svc["id"], "oauth.client_credentials", svc["id"], {"scope": scopes})
        return {"access_token": access, "token_type": "Bearer", "expires_in": core.settings.access_ttl, "scope": " ".join(scopes)}  # nosec B105

    def _code_grant(self, params: dict, cid: Any, secret: Any, ip: str | None) -> dict:
        core = self.core
        code, redirect_uri, verifier = params.get("code"), params.get("redirect_uri"), params.get("code_verifier")
        if not (isinstance(code, str) and isinstance(redirect_uri, str) and isinstance(verifier, str)):
            raise OAuthError("invalid_request", "code, redirect_uri and code_verifier are required")
        if not VERIFIER_RE.match(verifier):
            raise OAuthError("invalid_request", "malformed code_verifier")
        code_id, raw = split_token(code)
        mac = core.vault.mac("auth-code", raw)
        failure: OAuthError | None = None
        result: dict | None = None
        with core.db.tx() as tx:
            client = self._auth_client(tx, cid, secret)  # raises invalid_client (nothing to persist)
            row = tx.one("SELECT * FROM auth_codes WHERE code_id=?", (code_id,)) if code_id.startswith("cod_") else None
            stored = row["secret_mac"] if row else core.vault.mac("auth-code", "none")
            now = core.clock.now()
            if row is None or not consteq(stored, mac) or row["client_id"] != client["client_id"]:
                failure = OAuthError("invalid_grant", "authorization code is invalid")
            elif row["used_at"] is not None:
                # Reuse: revoke everything that was issued from this code (RFC 6749 section 4.1.2).
                if row["family_id"]:
                    core.sessions.revoke(tx, row["family_id"], "auth_code_reuse")
                core.events.emit(tx, client["org_id"], "auth_code_reuse", principal_id=row["principal_id"], ip=ip, detail={"client": client["client_id"]})
                failure = OAuthError("invalid_grant", "authorization code was already used")
            elif now >= row["expires_at"]:
                failure = OAuthError("invalid_grant", "authorization code expired")
            elif row["redirect_uri"] != redirect_uri:
                failure = OAuthError("invalid_grant", "redirect_uri does not match the authorization request")
            elif not consteq(pkce_challenge(verifier), row["code_challenge"]):
                tx.execute("UPDATE auth_codes SET used_at=? WHERE code_id=?", (now, code_id))  # a wrong verifier burns the code
                failure = OAuthError("invalid_grant", "PKCE verification failed")
            else:
                parent = tx.agg("SELECT * FROM sessions WHERE id=?", (row["session_id"],))
                prow = core.principals.row(row["principal_id"], tx)
                if core.sessions.get_active(tx, row["session_id"]) is None or prow["state"] != "active":
                    failure = OAuthError("invalid_grant", "the authorizing session is no longer active")
                else:
                    tx.execute("UPDATE auth_codes SET used_at=? WHERE code_id=?", (now, code_id))
                    methods = json.loads(parent["auth_methods"])
                    sid = core.sessions.create(tx, prow, ip=ip, user_agent=f"oauth:{client['client_id']}", methods=methods)
                    tx.execute("UPDATE auth_codes SET family_id=? WHERE code_id=?", (sid, code_id))
                    srow = tx.one("SELECT * FROM sessions WHERE id=?", (sid,))
                    amr = [m for m in methods if m in ("pwd", "otp", "rcv", "fed")]
                    ts = core.tokens.issue_for_session(tx, srow, prow, scope=row["scope"], amr=amr, client_id=client["client_id"])
                    result = ts.to_dict()
                    scopes = row["scope"].split()
                    if "openid" in scopes:
                        result["id_token"] = core.tokens.issue_id_token(
                            prow, client_id=client["client_id"], nonce=row["nonce"], amr=amr, auth_time=parent["created_at"],
                            access_token=ts.access_token)
                    core.audit.record(tx, prow["org_id"], prow["id"], "oauth.code_exchange", client["client_id"], {"scope": row["scope"]})
        if failure:
            raise failure
        if result is None:
            raise AssertionError("internal invariant violated")
        return result

    def _refresh_grant(self, params: dict, cid: Any, secret: Any, ip: str | None) -> dict:
        core = self.core
        token = params.get("refresh_token")
        if not isinstance(token, str):
            raise OAuthError("invalid_request", "refresh_token is required")
        with core.db.tx() as tx:
            client = self._auth_client(tx, cid, secret)
        try:
            ts = core.auth.refresh(token, client_id=client["client_id"], ip=ip)
        except IdentityError as exc:
            raise OAuthError("invalid_grant", "refresh token is invalid or expired") from exc
        return ts.to_dict()

    # ------------------------------------------------------------------ revocation and introspection
    def revoke(self, token: Any, *, client_id: str | None, client_secret: str | None = None) -> None:
        """RFC 7009. A client may only revoke tokens that were issued to it; anything else is a silent no-op."""
        core = self.core
        with core.db.snapshot() as tx:
            client = self._auth_client(tx, client_id, client_secret)
        rid, raw = split_token(token)
        if rid.startswith("rt_"):
            with core.db.tx() as tx:
                row = tx.one("SELECT * FROM refresh_tokens WHERE id=?", (rid,))
                if row and consteq(row["secret_mac"], core.vault.mac("refresh", raw)) and row["client_id"] == client["client_id"]:
                    tx.execute("UPDATE refresh_tokens SET state='revoked' WHERE family_id=?", (row["family_id"],))
                    core.sessions.revoke(tx, row["session_id"], "oauth_revoke")
                    core.audit.record(tx, client["org_id"], client["client_id"], "oauth.revoke.refresh", rid, {})
            return
        try:
            claims = core.tokens.verify_signed(token) if isinstance(token, str) else None
        except Exception:
            claims = None
        if claims and claims.get("client_id") == client["client_id"]:
            core.tokens.revoke(token, actor=client["client_id"])

    def introspect(self, token: Any, *, client_id: str | None, client_secret: str | None = None) -> dict:
        """RFC 7662. Only confidential clients may introspect, and only tokens of their own organization."""
        core = self.core
        with core.db.snapshot() as tx:
            client = self._auth_client(tx, client_id, client_secret)
        if client["kind"] != "confidential" or not isinstance(token, str):
            raise OAuthError("invalid_client", "introspection requires a confidential client", status=401)
        out = core.tokens.introspect(token)
        if out.get("active") and out.get("org") != client["org_id"]:
            return {"active": False}
        return out

    # ------------------------------------------------------------------ discovery and userinfo
    def discovery(self, base_url: str | None = None) -> dict:
        iss = self.core.settings.issuer
        base = (base_url or iss).rstrip("/")
        return {
            "issuer": iss,
            "authorization_endpoint": f"{base}/v1/oauth/authorize",
            "token_endpoint": f"{base}/v1/oauth/token",
            "jwks_uri": f"{base}/.well-known/jwks.json",
            "userinfo_endpoint": f"{base}/v1/oauth/userinfo",
            "revocation_endpoint": f"{base}/v1/oauth/revoke",
            "introspection_endpoint": f"{base}/v1/oauth/introspect",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256", "EdDSA"],
            "scopes_supported": list(OIDC_SCOPES),
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "code_challenge_methods_supported": ["S256"],
            "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nonce", "auth_time", "amr", "preferred_username", "email", "name", "at_hash"],
            "authorization_response_iss_parameter_supported": True,
        }

    def userinfo(self, who: Verified) -> dict:
        if "openid" not in who.scopes:
            raise OAuthError("insufficient_scope", "openid scope required", status=403)
        row = self.core.principals.row(who.principal_id)
        if row is None:
            raise StateError("principal not found")
        out: dict[str, Any] = {"sub": row["id"]}
        if "profile" in who.scopes:
            out.update({"preferred_username": row["username"], "name": row["display_name"] or row["username"]})
        if "email" in who.scopes and row["email"]:
            out["email"] = row["email"]
        return out


def _with_query(uri: str, extra: dict[str, str]) -> str:
    u = urlsplit(uri)
    q = parse_qsl(u.query, keep_blank_values=True) + list(extra.items())
    return urlunsplit((u.scheme, u.netloc, u.path, urlencode(q), ""))
