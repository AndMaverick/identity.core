"""A local simulated OpenID Connect identity provider for federation tests.

It implements the Transport protocol in-process (token endpoint and JWKS) and can also be served over real
loopback HTTP (`serve`). Every failure mode a relying party must survive can be injected: wrong issuer or
audience, expired or future tokens, nonce mismatch, algorithm substitution, unknown or foreign keys, header
supplied keys, missing claims, replayed codes, oversize and non-JSON responses.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from identity_core.authn.federation import TransportError
from identity_core.crypto import jws


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Key:
    def __init__(self, alg: str, kid: str):
        self.alg, self.kid = alg, kid
        self.priv = rsa.generate_private_key(65537, 2048) if alg == "RS256" else jws.generate_private_key(alg)

    @property
    def jwk(self) -> dict:
        return jws.public_jwk(self.priv, kid=self.kid)

    def sign(self, header: dict, payload: dict) -> str:
        h = b64u(json.dumps(header, separators=(",", ":")).encode())
        p = b64u(json.dumps(payload, separators=(",", ":")).encode())
        signing_input = f"{h}.{p}".encode()
        if self.alg == "RS256":
            sig = self.priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        else:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

            if self.alg == "ES256":
                r, s = decode_dss_signature(self.priv.sign(signing_input, ec.ECDSA(hashes.SHA256())))
                sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            else:
                sig = self.priv.sign(signing_input)
        return f"{h}.{p}.{b64u(sig)}"


class SimIdP:
    def __init__(self, *, issuer: str = "https://idp.example", client_id: str = "rp-client", client_secret: str | None = "rp-secret",
                 redirect_uri: str = "https://app.test/callback", alg: str = "ES256", clock: Callable[[], float] = time.time):
        self.issuer, self.client_id, self.client_secret, self.redirect_uri = issuer, client_id, client_secret, redirect_uri
        self.clock = clock
        self.key = Key(alg, "idp-key-1")
        self.extra_keys: list[Key] = []
        self.codes: dict[str, dict] = {}
        self.used_codes: set[str] = set()
        self.requests: list[tuple[str, str, dict]] = []
        self.jwks_fetches = 0
        # injection hooks
        self.header_hook: Callable[[dict], dict] | None = None
        self.claims_hook: Callable[[dict], dict] | None = None
        self.sign_with: Key | None = None
        self.token_response_hook: Callable[[dict], dict] | None = None
        self.fail_token_endpoint = False
        self.fail_jwks = False

    # ------------------------------------------------------------ endpoints
    @property
    def authorization_endpoint(self) -> str:
        return self.issuer + "/authorize"

    @property
    def token_endpoint(self) -> str:
        return self.issuer + "/token"

    @property
    def jwks_uri(self) -> str:
        return self.issuer + "/jwks"

    def jwks(self) -> dict:
        return {"keys": [self.key.jwk] + [k.jwk for k in self.extra_keys]}

    # ------------------------------------------------------------ user agent step
    def login(self, authorization_url: str, **claims) -> tuple[str, str]:
        """Simulate the user authenticating at the IdP. Returns (code, state) as delivered to the redirect URI."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(authorization_url).query).items()}
        assert q["response_type"] == "code" and q["code_challenge_method"] == "S256" and q["client_id"] == self.client_id
        assert q["redirect_uri"] == self.redirect_uri and "openid" in q["scope"].split() and len(q["state"]) >= 16 and len(q["nonce"]) >= 16
        code = "code-" + b64u(hashlib.sha256(f"{q['state']}{len(self.codes)}".encode()).digest())[:20]
        self.codes[code] = {"challenge": q["code_challenge"], "nonce": q["nonce"], "claims": claims, "redirect_uri": q["redirect_uri"]}
        return code, q["state"]

    # ------------------------------------------------------------ Transport protocol
    def get_json(self, url: str) -> dict:
        self.requests.append(("GET", url, {}))
        if url != self.jwks_uri or self.fail_jwks:
            raise TransportError("jwks unavailable")
        self.jwks_fetches += 1
        return self.jwks()

    def post_form(self, url: str, data: dict, headers: dict) -> dict:
        self.requests.append(("POST", url, {"data": dict(data), "headers": dict(headers)}))
        if url != self.token_endpoint or self.fail_token_endpoint:
            raise TransportError("token endpoint unavailable")
        return self._token(data, headers)

    def _client_ok(self, data: dict, headers: dict) -> bool:
        if self.client_secret is None:
            return data.get("client_id") == self.client_id and "client_secret" not in data
        auth = headers.get("Authorization", "")
        if auth.startswith("Basic "):
            cid, _, sec = base64.b64decode(auth[6:]).decode().partition(":")
            return hmac.compare_digest(unquote(cid), self.client_id) and hmac.compare_digest(unquote(sec), self.client_secret)
        return data.get("client_id") == self.client_id and hmac.compare_digest(data.get("client_secret", ""), self.client_secret)

    def _token(self, data: dict, headers: dict) -> dict:
        if not self._client_ok(data, headers) or data.get("grant_type") != "authorization_code":
            raise TransportError("invalid_client")
        code = data.get("code", "")
        if code in self.used_codes:
            raise TransportError("invalid_grant: code already used")
        rec = self.codes.get(code)
        if rec is None or data.get("redirect_uri") != rec["redirect_uri"]:
            raise TransportError("invalid_grant")
        verifier = data.get("code_verifier", "")
        if b64u(hashlib.sha256(verifier.encode()).digest()) != rec["challenge"]:
            raise TransportError("invalid_grant: pkce")
        self.used_codes.add(code)
        access = "at-" + b64u(hashlib.sha256(code.encode()).digest())[:24]
        id_token = self.mint(nonce=rec["nonce"], access_token=access, **rec["claims"])
        out = {"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": id_token}
        return self.token_response_hook(out) if self.token_response_hook else out

    # ------------------------------------------------------------ token minting
    def mint(self, *, nonce: str | None = None, access_token: str | None = None, **claims) -> str:
        now = int(self.clock())
        base = {"iss": self.issuer, "aud": self.client_id, "sub": "idp-user-1", "iat": now, "nbf": now, "exp": now + 300, "nonce": nonce}
        base["preferred_username"] = "u-" + "".join(ch if ch.isalnum() else "_" for ch in str(claims.get("sub", base["sub"])))[:40]
        base.update(claims)
        base = {k: v for k, v in base.items() if v is not None}
        key = self.sign_with or self.key
        if access_token and "at_hash" not in base:
            d = (hashlib.sha512 if key.alg == "EdDSA" else hashlib.sha256)(access_token.encode()).digest()
            base["at_hash"] = b64u(d[: len(d) // 2])
        if self.claims_hook:
            base = self.claims_hook(base)
        header = {"alg": key.alg, "typ": "JWT", "kid": key.kid}
        if self.header_hook:
            header = self.header_hook(header)
        return key.sign(header, base)

    # ------------------------------------------------------------ real HTTP on loopback
    def serve(self, *, oversize: bool = False, non_json: bool = False, redirect_to: str | None = None, delay: float = 0.0):
        idp = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # noqa: D401
                pass

            def _send(self, status: int, body: bytes, ctype: str = "application/json", headers: dict | None = None):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _common(self) -> bool:
                if delay:
                    time.sleep(delay)
                if redirect_to:
                    self._send(302, b"", headers={"Location": redirect_to})
                    return True
                if oversize:
                    self._send(200, b'{"keys":[],"pad":"' + b"a" * 600_000 + b'"}')
                    return True
                if non_json:
                    self._send(200, b"<html></html>", "text/html")
                    return True
                return False

            def do_GET(self):
                if self._common():
                    return
                self._send(200, json.dumps(idp.jwks()).encode()) if self.path == "/jwks" else self._send(404, b"{}")

            def do_POST(self):
                if self._common():
                    return
                n = int(self.headers.get("Content-Length", "0"))
                data = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
                try:
                    self._send(200, json.dumps(idp._token(data, dict(self.headers))).encode())
                except TransportError as exc:
                    self._send(400, json.dumps({"error": str(exc)}).encode())

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
