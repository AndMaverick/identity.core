"""OpenID Connect relying party: sign in with an external identity provider (authorization code flow with PKCE).

What is verified on every callback (OIDC Core 3.1.3.7 and RFC 9207):
  * `state` is a single-use, expiring, server-side value bound to the organization and provider that began the flow.
  * The authorization response `iss` parameter, when present, equals the configured issuer (mix-up defence).
  * The code is redeemed with the PKCE verifier created by `begin`, over a transport that refuses private
    networks, redirects, oversize bodies and non-JSON responses.
  * The id_token is a compact JWS whose `alg` is on the provider's allowlist AND equals the algorithm implied
    by the key it resolves to (algorithm confusion defence); `none`, symmetric algorithms and header-supplied
    keys (jku, jwk, x5u, x5c) are never accepted; `iss`, `aud` (and `azp` for several audiences), `exp`, `iat`,
    `nbf`, `nonce` and `at_hash` (when present) are checked.
Account resolution never attaches an external identity to an existing local account by email unless the
provider is explicitly configured for it, the email is asserted verified (boolean true) and its domain is on
an allowlist. A first login with an unknown subject creates an account only when JIT provisioning is enabled.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import quote, urlencode, urlsplit

from ..crypto import jws
from ..errors import AuthenticationError, Conflict, NotFound, RateLimited, ValidationError
from ..util import b64u_encode, check_name, check_str, consteq, loads_strict, norm_name, random_secret
from .oauth import SCOPE_RE, _redirect_ok

if TYPE_CHECKING:
    from ..core import Core

ALLOWED_ALGS = ("ES256", "EdDSA", "RS256")
MAX_PENDING_STATES = 2000
JWKS_REFETCH_MIN_INTERVAL = 60.0
MAX_JWKS_KEYS = 20


class FederationError(AuthenticationError):
    """Federated sign-in failed. Clients get one generic message; `reason` goes to the security event."""

    code = "federation_failed"

    def __init__(self, reason: str):
        super().__init__("federated sign-in failed")
        self.reason = reason


class Transport(Protocol):
    def get_json(self, url: str) -> dict: ...
    def post_form(self, url: str, data: dict[str, str], headers: dict[str, str]) -> dict: ...


class TransportError(Exception):
    pass


# --------------------------------------------------------------------------- real transport
def _check_address(ip: str, allow_private: bool) -> None:
    addr = ipaddress.ip_address(ip.split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if not allow_private and (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
                              or addr.is_multicast or addr.is_unspecified or not addr.is_global):
        raise TransportError("destination address is not a public address")


class HttpTransport:
    """Outbound HTTPS with SSRF controls. The address is resolved once, checked, and then connected to directly,
    so a DNS answer cannot change between the check and the connection (rebinding)."""

    def __init__(self, *, allow_private: bool = False, timeout: float = 5.0, max_bytes: int = 256 * 1024,
                 ssl_context: ssl.SSLContext | None = None):
        self.allow_private, self.timeout, self.max_bytes = allow_private, timeout, max_bytes
        self.ssl_context = ssl_context or ssl.create_default_context()

    def get_json(self, url: str) -> dict:
        return self._request("GET", url, None, {"Accept": "application/json"})

    def post_form(self, url: str, data: dict[str, str], headers: dict[str, str]) -> dict:
        h = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded", **headers}
        return self._request("POST", url, urlencode(data).encode(), h)

    def _request(self, method: str, url: str, body: bytes | None, headers: dict[str, str]) -> dict:
        try:
            u = urlsplit(url)
            host, port = u.hostname, u.port
        except ValueError as exc:
            raise TransportError("bad url") from exc
        if u.scheme not in ("https", "http") or not host or u.username or u.password:
            raise TransportError("bad url")
        if u.scheme == "http" and not self.allow_private:
            raise TransportError("plain http is only permitted when private networks are allowed")
        port = port or (443 if u.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise TransportError("name resolution failed") from exc
        if not infos:
            raise TransportError("name resolution failed")
        for info in infos:
            _check_address(str(info[4][0]), self.allow_private)
        ip = str(infos[0][4][0])
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        ctx, timeout = self.ssl_context, self.timeout

        class Conn(http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection):  # type: ignore[misc]
            def connect(self_inner) -> None:  # noqa: N805
                sock = socket.create_connection((ip, port), timeout=timeout)
                self_inner.sock = ctx.wrap_socket(sock, server_hostname=host) if u.scheme == "https" else sock

        conn = Conn(host, port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:  # redirects are never followed
                raise TransportError(f"unexpected status {resp.status}")
            if "json" not in (resp.getheader("Content-Type") or "").lower():
                raise TransportError("response is not JSON")
            raw = resp.read(self.max_bytes + 1)
            if len(raw) > self.max_bytes:
                raise TransportError("response too large")
            out = loads_strict(raw)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise TransportError(f"request failed: {type(exc).__name__}") from exc
        finally:
            conn.close()
        if not isinstance(out, dict):
            raise TransportError("response is not an object")
        return out


# --------------------------------------------------------------------------- id token validation
def _half_hash(value: str, alg: str) -> str:
    digest = hashlib.sha512 if alg == "EdDSA" else hashlib.sha256
    d = digest(value.encode("ascii", "replace")).digest()
    return b64u_encode(d[: len(d) // 2])


def validate_id_token(token: Any, *, cfg: dict, keys: list[dict], nonce: str, now: float, leeway: float,
                      access_token: str | None = None, refetch: Any = None) -> dict:
    """Pure validation of an id_token against a provider config and a JWKS key list. Raises FederationError."""
    try:
        parsed = jws.parse(token, allowed_algs=tuple(cfg["allowed_algs"]))
    except Exception as exc:
        raise FederationError(f"id_token_{getattr(exc, 'reason', 'malformed')}") from exc
    if parsed.header.get("typ") not in (None, "JWT", "jwt"):
        raise FederationError("id_token_typ")

    def candidates(ks: list[dict]) -> list[dict]:
        out = []
        for k in ks:
            if not isinstance(k, dict) or k.get("use") not in (None, "sig"):
                continue
            if parsed.kid is not None and k.get("kid") != parsed.kid:
                continue
            if k.get("alg") not in (None, parsed.alg):
                continue
            out.append(k)
        return out

    cands = candidates(keys)
    if not cands and refetch is not None:
        cands = candidates(refetch())
    if not cands:
        raise FederationError("id_token_unknown_key")
    if parsed.kid is None and len(cands) != 1:
        raise FederationError("id_token_ambiguous_key")
    try:
        key = jws.public_key_from_jwk(cands[0])
        implied = jws.alg_for_key(key)
    except ValueError as exc:
        raise FederationError("id_token_bad_key") from exc
    if implied != parsed.alg:  # the key decides the algorithm, never the header
        raise FederationError("id_token_alg_mismatch")
    try:
        jws.verify(parsed, key, implied)
        claims = jws.decode_claims(parsed)
        jws.validate_claims(claims, now=now, issuer=cfg["issuer"], audience=cfg["client_id"], leeway=leeway, require_sub=False)
    except Exception as exc:
        raise FederationError(f"id_token_{getattr(exc, 'reason', 'invalid')}") from exc
    if "iat" not in claims:
        raise FederationError("id_token_missing_iat")
    aud = claims["aud"]
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != cfg["client_id"]:
        raise FederationError("id_token_azp")
    if "azp" in claims and claims["azp"] != cfg["client_id"]:
        raise FederationError("id_token_azp")
    if not isinstance(claims.get("nonce"), str) or not consteq(claims["nonce"], nonce):
        raise FederationError("id_token_nonce")
    if access_token is not None and "at_hash" in claims:
        if not isinstance(claims["at_hash"], str) or not consteq(claims["at_hash"], _half_hash(access_token, implied)):
            raise FederationError("id_token_at_hash")
    return claims


# --------------------------------------------------------------------------- service
def _https_or_loopback(url: Any, what: str) -> str:
    if not isinstance(url, str) or not _redirect_ok(url):
        raise ValidationError(f"{what} must be an https URL (loopback http allowed)")
    return url


class FederationService:
    def __init__(self, core: Core, transport: Transport | None = None):
        self.core = core
        s = core.settings
        self.transport: Transport = transport or HttpTransport(
            allow_private=s.federation_allow_private_networks, timeout=s.federation_http_timeout, max_bytes=s.federation_max_response_bytes)
        self._jwks: dict[tuple[str, str], tuple[float, list[dict]]] = {}

    # ------------------------------------------------------------------ providers
    def register_provider(self, org_id: str, name: str, *, issuer: str, client_id: str, redirect_uri: str,
                          authorization_endpoint: str, token_endpoint: str, client_secret: str | None = None,
                          jwks_uri: str | None = None, jwks: dict | None = None, scopes: list[str] | None = None,
                          allowed_algs: list[str] | None = None, token_auth: str | None = None, subject_claim: str = "sub",
                          username_claim: str = "preferred_username", email_claim: str = "email", name_claim: str = "name",
                          jit: bool = False, link_by_verified_email: bool = False, allowed_email_domains: list[str] | None = None,
                          actor: str) -> dict:
        check_name(name, "provider name")
        _https_or_loopback(issuer, "issuer")
        check_str(client_id, "client_id", max_len=256)
        for what, val in (("client_secret", client_secret), ("jwks_uri", jwks_uri)):
            if val is not None and not isinstance(val, str):
                raise ValidationError(f"{what} must be a string")
        for what, lst in (("scopes", scopes), ("allowed_algs", allowed_algs), ("allowed_email_domains", allowed_email_domains)):
            if lst is not None and (not isinstance(lst, list) or not all(isinstance(x, str) for x in lst)):
                raise ValidationError(f"{what} must be a list of strings")
        for what, url in (("redirect_uri", redirect_uri), ("authorization_endpoint", authorization_endpoint), ("token_endpoint", token_endpoint)):
            _https_or_loopback(url, what)
        if (jwks is None) == (jwks_uri is None):
            raise ValidationError("provide exactly one of jwks (pinned keys) or jwks_uri")
        if jwks_uri is not None:
            _https_or_loopback(jwks_uri, "jwks_uri")
        keys: list[dict] = []
        if jwks is not None:
            if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list) or not 0 < len(jwks["keys"]) <= MAX_JWKS_KEYS:
                raise ValidationError("jwks must contain 1 to 20 keys")
            for k in jwks["keys"]:
                try:
                    jws.public_key_from_jwk(k)
                except (ValueError, TypeError, AttributeError) as exc:
                    raise ValidationError(f"invalid key in jwks: {exc}") from exc
            keys = jwks["keys"]
        algs = list(["ES256", "EdDSA", "RS256"] if allowed_algs is None else allowed_algs)
        if not algs or not set(algs) <= set(ALLOWED_ALGS):
            raise ValidationError(f"allowed_algs must be a non-empty subset of {ALLOWED_ALGS}")
        scopes = ["openid", "email", "profile"] if scopes is None else scopes
        if "openid" not in scopes or not all(isinstance(x, str) and SCOPE_RE.match(x) for x in scopes):
            raise ValidationError("scopes must include openid and be well formed")
        if token_auth is None:
            token_auth = "basic" if client_secret else "none"
        if token_auth not in ("basic", "post", "none") or (token_auth != "none") != bool(client_secret):  # noqa: S105 (a protocol label, not a credential)  # nosec B105
            raise ValidationError("token_auth must be basic or post with a client secret, or none without one")
        for claim in (subject_claim, username_claim, email_claim, name_claim):
            check_name(claim, "claim name")
        domains = sorted({norm_name(d) for d in (allowed_email_domains or [])})
        if not all(re.fullmatch(r"[a-z0-9.-]{1,253}", d) for d in domains):
            raise ValidationError("invalid email domain")
        if link_by_verified_email and not domains:
            raise ValidationError("link_by_verified_email requires allowed_email_domains")
        core = self.core
        cfg = {
            "issuer": issuer, "client_id": client_id, "redirect_uri": redirect_uri, "authorization_endpoint": authorization_endpoint,
            "token_endpoint": token_endpoint, "jwks_uri": jwks_uri, "jwks": keys or None, "scopes": sorted(set(scopes)),
            "allowed_algs": sorted(set(algs)), "token_auth": token_auth, "subject_claim": subject_claim, "username_claim": username_claim,
            "email_claim": email_claim, "name_claim": name_claim, "jit": bool(jit), "link_by_verified_email": bool(link_by_verified_email),
            "allowed_email_domains": domains,
            "client_secret_sealed": base64.b64encode(core.vault.seal("fed-client-secret", client_secret.encode(), aad=f"{org_id}:{name}".encode())).decode()
            if client_secret else None,
        }
        with core.db.tx() as tx:
            org = tx.one("SELECT state FROM orgs WHERE id=?", (org_id,))
            if org is None or org["state"] != "active":
                raise NotFound("organization not found")
            if tx.one("SELECT 1 FROM federation_providers WHERE org_id=? AND name=?", (org_id, name)):
                raise Conflict("provider name already in use")
            tx.execute("INSERT INTO federation_providers(org_id,name,kind,config,state,created_at) VALUES(?,?,?,?,?,?)",
                       (org_id, name, "oidc", json.dumps(cfg, sort_keys=True), "active", core.clock.now()))
            core.audit.record(tx, org_id, actor, "federation.provider.register", name, {"issuer": issuer, "client_id": client_id, "jit": bool(jit)})
        return self.get_provider(org_id, name)

    def _row(self, tx_or_db, org_id: str, name: Any):
        row = tx_or_db.one("SELECT * FROM federation_providers WHERE org_id=? AND name=?", (org_id, name)) if isinstance(name, str) else None
        if row is None:
            raise NotFound("provider not found")
        return row

    def get_provider(self, org_id: str, name: str) -> dict:
        row = self._row(self.core.db, org_id, name)
        cfg = json.loads(row["config"])
        pub = {k: v for k, v in cfg.items() if k != "client_secret_sealed"}
        pub.update({"name": row["name"], "kind": row["kind"], "state": row["state"], "org_id": org_id, "has_client_secret": bool(cfg["client_secret_sealed"])})
        return pub

    def list_providers(self, org_id: str) -> list[dict]:
        return [self.get_provider(org_id, r["name"]) for r in self.core.db.all("SELECT name FROM federation_providers WHERE org_id=? ORDER BY name", (org_id,))]

    def set_provider_state(self, org_id: str, name: str, state: str, *, actor: str) -> None:
        if state not in ("active", "disabled"):
            raise ValidationError("state must be active or disabled")
        with self.core.db.tx() as tx:
            cur = tx.execute("UPDATE federation_providers SET state=? WHERE org_id=? AND name=?", (state, org_id, name))
            if cur.rowcount == 0:
                raise NotFound("provider not found")
            self.core.audit.record(tx, org_id, actor, f"federation.provider.{state}", name, {})

    # ------------------------------------------------------------------ links
    def link(self, org_id: str, provider: str, subject: str, principal_id: str, *, actor: str) -> None:
        check_str(subject, "subject", max_len=255)
        with self.core.db.tx() as tx:
            self._link(tx, org_id, provider, subject, principal_id, actor=actor)

    def _link(self, tx, org_id: str, provider: str, subject: str, principal_id: str, *, actor: str) -> None:
        self._row(tx, org_id, provider)
        prow = self.core.principals.row(principal_id, tx)
        if prow is None or prow["org_id"] != org_id or prow["kind"] != "user" or prow["state"] == "deleted":
            raise NotFound("user not found")
        if tx.one("SELECT 1 FROM federation_links WHERE org_id=? AND provider=? AND subject=?", (org_id, provider, subject)):
            raise Conflict("subject is already linked")
        if tx.one("SELECT 1 FROM federation_links WHERE org_id=? AND provider=? AND principal_id=?", (org_id, provider, principal_id)):
            raise Conflict("user already has a link to this provider")
        tx.execute("INSERT INTO federation_links(org_id,provider,subject,principal_id,created_at) VALUES(?,?,?,?,?)",
                   (org_id, provider, subject, principal_id, self.core.clock.now()))
        self.core.audit.record(tx, org_id, actor, "federation.link", principal_id, {"provider": provider, "subject": subject})

    def unlink(self, org_id: str, provider: str, subject: str, *, actor: str) -> None:
        with self.core.db.tx() as tx:
            row = tx.one("SELECT principal_id FROM federation_links WHERE org_id=? AND provider=? AND subject=?", (org_id, provider, subject))
            if row is None:
                raise NotFound("link not found")
            tx.execute("DELETE FROM federation_links WHERE org_id=? AND provider=? AND subject=?", (org_id, provider, subject))
            self.core.audit.record(tx, org_id, actor, "federation.unlink", row["principal_id"], {"provider": provider, "subject": subject})

    def links(self, org_id: str, *, principal_id: str | None = None) -> list[dict]:
        sql, params = "SELECT * FROM federation_links WHERE org_id=?", [org_id]
        if principal_id:
            sql += " AND principal_id=?"
            params.append(principal_id)
        return [{"provider": r["provider"], "subject": r["subject"], "principal_id": r["principal_id"], "created_at": r["created_at"]}
                for r in self.core.db.all(sql + " ORDER BY provider, subject", params)]

    # ------------------------------------------------------------------ begin
    def begin(self, org_ref: str, provider: str) -> dict:
        core = self.core
        org = core.db.one("SELECT id, state FROM orgs WHERE id=? OR slug=?", (org_ref, org_ref)) if isinstance(org_ref, str) else None
        if org is None or org["state"] != "active":
            raise NotFound("provider not found")
        org_id = org["id"]
        state, nonce, verifier = random_secret(32), random_secret(24), random_secret(48)
        smac = core.vault.mac("fed-state", state)
        now = core.clock.now()
        with core.db.tx() as tx:
            row = self._row(tx, org_id, provider)
            if row["state"] != "active":
                raise NotFound("provider not found")
            cfg = json.loads(row["config"])
            tx.execute("DELETE FROM federation_states WHERE expires_at<?", (now - 3600,))
            pending = tx.agg("SELECT COUNT(*) AS n FROM federation_states WHERE org_id=? AND provider=? AND used_at IS NULL AND expires_at>?",
                             (org_id, provider, now))["n"]
            if pending >= MAX_PENDING_STATES:
                raise RateLimited("too many sign-in attempts in progress", retry_after=core.settings.federation_state_ttl)
            tx.execute("INSERT INTO federation_states(state_mac,org_id,provider,nonce,verifier_sealed,created_at,expires_at) VALUES(?,?,?,?,?,?,?)",
                       (smac, org_id, provider, nonce, core.vault.seal("fed-verifier", verifier.encode(), aad=smac.encode()), now,
                        now + core.settings.federation_state_ttl))
        q = {
            "response_type": "code", "client_id": cfg["client_id"], "redirect_uri": cfg["redirect_uri"], "scope": " ".join(cfg["scopes"]),
            "state": state, "nonce": nonce, "code_challenge": b64u_encode(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
        }
        sep = "&" if urlsplit(cfg["authorization_endpoint"]).query else "?"
        return {"authorization_url": cfg["authorization_endpoint"] + sep + urlencode(q, quote_via=quote), "state": state}

    # ------------------------------------------------------------------ callback
    def callback(self, org_ref: str, provider: str, *, state: Any, code: Any = None, error: Any = None, iss: Any = None,
                 ip: str | None = None, user_agent: str | None = None) -> dict:
        core = self.core
        org = core.db.one("SELECT id FROM orgs WHERE id=? OR slug=?", (org_ref, org_ref)) if isinstance(org_ref, str) else None
        org_id = org["id"] if org else "system"
        try:
            return self._callback(org_id, provider, state=state, code=code, error=error, iss=iss, ip=ip, user_agent=user_agent)
        except FederationError as exc:
            with core.db.tx() as tx:
                core.events.emit(tx, org_id, "federation_failure", ip=ip, detail={"provider": provider if isinstance(provider, str) else "?", "reason": exc.reason})
            core.metrics.inc("identity_federation_total", result="failure")
            raise

    def _callback(self, org_id: str, provider: Any, *, state: Any, code: Any, error: Any, iss: Any, ip: str | None, user_agent: str | None) -> dict:
        core = self.core
        if org_id == "system" or not isinstance(provider, str) or not isinstance(state, str) or not 16 <= len(state) <= 256:
            raise FederationError("bad_request")
        smac = core.vault.mac("fed-state", state)
        now = core.clock.now()
        bad: str | None = None
        with core.db.tx() as tx:  # claim the state atomically before anything else: one callback per state, success or not
            srow = tx.one("SELECT * FROM federation_states WHERE state_mac=?", (smac,))
            if srow is None or srow["used_at"] is not None or now >= srow["expires_at"]:
                raise FederationError("state_invalid")
            tx.execute("UPDATE federation_states SET used_at=? WHERE state_mac=? AND used_at IS NULL", (now, smac))
            prow = tx.one("SELECT * FROM federation_providers WHERE org_id=? AND name=?", (org_id, provider))
            if srow["org_id"] != org_id or srow["provider"] != provider:
                bad = "state_binding"
            elif prow is None or prow["state"] != "active":
                bad = "provider_unavailable"
            else:
                cfg = json.loads(prow["config"])
                verifier = core.vault.open("fed-verifier", bytes(srow["verifier_sealed"]), aad=smac.encode()).decode()
                nonce = srow["nonce"]
        if bad:  # raised after the commit so the burned state stays burned
            raise FederationError(bad)
        if iss is not None and (not isinstance(iss, str) or not consteq(iss, cfg["issuer"])):
            raise FederationError("issuer_mixup")
        if error is not None:
            raise FederationError("idp_error")
        if not isinstance(code, str) or not 1 <= len(code) <= 2048:
            raise FederationError("bad_code")
        # ---- token request (no database lock held)
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": cfg["redirect_uri"], "code_verifier": verifier}
        headers: dict[str, str] = {}
        if cfg["token_auth"] != "none":  # noqa: S105 (a protocol label, not a credential)
            secret = core.vault.open("fed-client-secret", base64.b64decode(cfg["client_secret_sealed"]), aad=f"{org_id}:{provider}".encode()).decode()
            if cfg["token_auth"] == "basic":  # noqa: S105 (a protocol label, not a credential)
                cred = f"{quote(cfg['client_id'], safe='')}:{quote(secret, safe='')}"
                headers["Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
            else:
                data.update({"client_id": cfg["client_id"], "client_secret": secret})
        else:
            data["client_id"] = cfg["client_id"]
        try:
            tok = self.transport.post_form(cfg["token_endpoint"], data, headers)
        except TransportError as exc:
            raise FederationError("token_endpoint_unreachable") from exc
        if not isinstance(tok.get("id_token"), str) or str(tok.get("token_type", "")).lower() != "bearer":
            raise FederationError("token_response_invalid")
        access = tok.get("access_token") if isinstance(tok.get("access_token"), str) else None
        claims = validate_id_token(tok["id_token"], cfg=cfg, keys=self._keys(org_id, provider, cfg), nonce=nonce, now=core.clock.now(),
                                   leeway=core.settings.clock_leeway, access_token=access, refetch=lambda: self._keys(org_id, provider, cfg, force=True))
        subject = claims.get(cfg["subject_claim"])
        if not isinstance(subject, str) or not 1 <= len(subject) <= 255:
            raise FederationError("missing_subject")
        return self._sign_in(org_id, provider, cfg, claims, subject, ip, user_agent)

    # ------------------------------------------------------------------ keys
    def _keys(self, org_id: str, provider: str, cfg: dict, *, force: bool = False) -> list[dict]:
        if cfg["jwks"]:
            return cfg["jwks"]
        now = self.core.clock.now()
        ck = (org_id, provider)
        cached = self._jwks.get(ck)
        if cached and not force and now - cached[0] < self.core.settings.federation_jwks_ttl:
            return cached[1]
        if cached and force and now - cached[0] < JWKS_REFETCH_MIN_INTERVAL:
            return cached[1]  # a flood of unknown kids cannot make us hammer the IdP
        try:
            doc = self.transport.get_json(cfg["jwks_uri"])
        except TransportError as exc:
            if cached:
                return cached[1]
            raise FederationError("jwks_unreachable") from exc
        keys = doc.get("keys")
        if not isinstance(keys, list) or len(keys) > MAX_JWKS_KEYS:
            raise FederationError("jwks_invalid")
        keys = [k for k in keys if isinstance(k, dict)]
        self._jwks[ck] = (now, keys)
        return keys

    # ------------------------------------------------------------------ account resolution
    def _sign_in(self, org_id: str, provider: str, cfg: dict, claims: dict, subject: str, ip: str | None, user_agent: str | None) -> dict:
        core = self.core
        created = False
        failure: FederationError | None = None
        result: dict | None = None
        with core.db.tx() as tx:
            if not core.orgs.is_operational(org_id, tx):
                failure = FederationError("org_inactive")
            else:
                link = tx.one("SELECT principal_id FROM federation_links WHERE org_id=? AND provider=? AND subject=?", (org_id, provider, subject))
                pid = link["principal_id"] if link else None
                if pid is None:
                    pid, created, failure = self._resolve_new(tx, org_id, provider, cfg, claims, subject)
                if failure is None:
                    cur = core.principals.row(pid, tx) if isinstance(pid, str) else None
                    if cur is None or cur["org_id"] != org_id or cur["kind"] != "user" or cur["state"] != "active":
                        failure = FederationError("account_inactive")
                    else:
                        sid = core.sessions.create(tx, cur, ip=ip, user_agent=user_agent, methods=["fed"])
                        srow = tx.one("SELECT * FROM sessions WHERE id=?", (sid,))
                        ts = core.tokens.issue_for_session(tx, srow, cur, amr=["fed"])
                        core.events.emit(tx, org_id, "login_success", principal_id=pid, ip=ip, detail={"federated": provider, "created": created})
                        core.metrics.inc("identity_federation_total", result="success")
                        result = ts.to_dict()
                        result["principal_id"] = pid
                        result["created"] = created
        if failure:
            raise failure
        if result is None:
            raise AssertionError("internal invariant violated")
        return result

    def _resolve_new(self, tx, org_id: str, provider: str, cfg: dict, claims: dict, subject: str) -> tuple[str | None, bool, FederationError | None]:
        core = self.core
        email = claims.get(cfg["email_claim"])
        email = email if isinstance(email, str) and 3 <= len(email) <= 254 and "@" in email else None
        verified = claims.get("email_verified") is True  # the string "true" is not accepted
        domain = email.rsplit("@", 1)[1].casefold() if email else None
        if cfg["link_by_verified_email"] and email and verified and domain in cfg["allowed_email_domains"]:
            rows = tx.all("SELECT id, state FROM principals WHERE org_id=? AND kind='user' AND lower(email)=? AND state<>'deleted'", (org_id, email.casefold()))
            if len(rows) == 1:
                if tx.one("SELECT 1 FROM federation_links WHERE org_id=? AND provider=? AND principal_id=?", (org_id, provider, rows[0]["id"])):
                    return None, False, FederationError("link_conflict")
                self._link(tx, org_id, provider, subject, rows[0]["id"], actor=f"federation:{provider}")
                return rows[0]["id"], False, None
            if len(rows) > 1:
                return None, False, FederationError("ambiguous_email")
        if not cfg["jit"]:
            return None, False, FederationError("no_link")
        if cfg["allowed_email_domains"] and (not email or not verified or domain not in cfg["allowed_email_domains"]):
            return None, False, FederationError("email_domain_not_allowed")
        raw_name = claims.get(cfg["username_claim"])
        if not isinstance(raw_name, str) or not raw_name:
            raw_name = email.split("@")[0] if email else None
        if not raw_name:
            return None, False, FederationError("no_username")
        username = re.sub(r"[^\w.@+\-]", "_", raw_name)[:128]
        display = claims.get(cfg["name_claim"])
        display = display[:200] if isinstance(display, str) and display.strip() and "\x00" not in display else username
        try:
            user = core.principals.create_federated_user(org_id, username, email=email if verified else None, display_name=display,
                                                         actor=f"federation:{provider}")
        except Conflict:
            return None, False, FederationError("username_conflict")  # never adopt an existing local account by name
        except ValidationError:
            return None, False, FederationError("invalid_profile")
        self._link(tx, org_id, provider, subject, user["id"], actor=f"federation:{provider}")
        return user["id"], True, None


__all__ = ["FederationService", "FederationError", "HttpTransport", "Transport", "TransportError", "validate_id_token"]
