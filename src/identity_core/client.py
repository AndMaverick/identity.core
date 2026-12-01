"""Python client for the identity.core HTTP API (standard library only).

Behaviour that matters for security and reliability:
  * credentials are only sent over https, or to a loopback address (explicit `allow_insecure=True` overrides, for lab use);
  * TLS certificates and host names are verified by default; redirects are never followed (a redirect cannot carry a token
    to another host);
  * responses are size-limited, timeouts are always set;
  * an expired access token is refreshed once and the request replayed (the refresh token rotates, so the client keeps the new one);
  * only idempotent GET requests are retried, and only for 429 and 503, honouring Retry-After within a bounded budget;
  * failures raise `ApiError` carrying the status, the machine-readable error code and the server's request id.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import ssl
import threading
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

LOOPBACK_NAMES = {"localhost"}
MAX_RESPONSE_BYTES = 8 * 1024 * 1024


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, request_id: str | None = None, body: Any = None, retry_after: float | None = None):
        super().__init__(f"{status} {code}: {message}" + (f" (request {request_id})" if request_id else ""))
        self.status, self.code, self.message, self.request_id, self.body, self.retry_after = status, code, message, request_id, body, retry_after


class TransportFailure(Exception):
    """The request did not complete (connection refused, timeout, TLS failure, oversized response)."""


class MfaRequired(Exception):
    def __init__(self, mfa_token: str, methods: list[str]):
        super().__init__("a second factor is required")
        self.mfa_token, self.methods = mfa_token, methods


def _is_loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class Client:
    def __init__(self, base_url: str, *, timeout: float = 10.0, allow_insecure: bool = False, ssl_context: ssl.SSLContext | None = None,
                 max_retries: int = 2, max_retry_wait: float = 10.0, sleep: Callable[[float], None] = time.sleep, user_agent: str = "identity-core-client/0.1"):
        u = urlsplit(base_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("base_url must be an http(s) URL")
        if u.scheme == "http" and not (allow_insecure or _is_loopback(u.hostname)):
            raise ValueError("refusing to send credentials over plain http to a non-loopback host; use https or allow_insecure=True")
        if u.username or u.password or u.query or u.fragment:
            raise ValueError("base_url must not carry credentials, a query or a fragment")
        self.scheme, self.host, self.port, self.prefix = u.scheme, u.hostname, u.port, u.path.rstrip("/")
        self.timeout, self.max_retries, self.max_retry_wait, self._sleep, self.user_agent = timeout, max_retries, max_retry_wait, sleep, user_agent
        self._ssl = ssl_context or ssl.create_default_context()
        self._lock = threading.RLock()
        self.access_token: str | None = None
        self.refresh_token: str | None = None
        self.org_slug: str | None = None
        self.org_id: str | None = None

    # ------------------------------------------------------------------ transport
    def _conn(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self._ssl)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def _once(self, method: str, path: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        c = self._conn()
        try:
            c.request(method, self.prefix + path, body, headers)
            r = c.getresponse()
            data = r.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise TransportFailure("response too large")
            return r.status, {k.lower(): v for k, v in r.getheaders()}, data
        except (OSError, http.client.HTTPException) as exc:
            raise TransportFailure(f"{type(exc).__name__}: {exc}") from exc
        finally:
            c.close()

    def request(self, method: str, path: str, *, json_body: Any = None, form: dict[str, str] | None = None, token: str | None | bool = True,
                basic: tuple[str, str] | None = None, query: dict[str, Any] | None = None, headers: dict[str, str] | None = None,
                _refreshed: bool = False) -> Any:
        if not path.startswith("/"):
            raise ValueError("path must start with /")
        if query:
            path += "?" + urlencode({k: v for k, v in query.items() if v is not None})
        h = {"Accept": "application/json", "User-Agent": self.user_agent, **(headers or {})}
        body = None
        if json_body is not None:
            body, h["Content-Type"] = json.dumps(json_body).encode(), "application/json"
        elif form is not None:
            body, h["Content-Type"] = urlencode(form).encode(), "application/x-www-form-urlencoded"
        used_token = None
        if basic:
            h["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        elif token is True:
            used_token = self.access_token
        elif isinstance(token, str):
            used_token = token
        if used_token:
            h["Authorization"] = f"Bearer {used_token}"
        attempts = 0
        while True:
            status, rh, data = self._once(method, path, body, h)
            retryable = method == "GET" and status in (429, 503) and attempts < self.max_retries
            if retryable:
                wait = _retry_after(rh.get("retry-after"))
                if wait is not None and wait <= self.max_retry_wait:
                    attempts += 1
                    self._sleep(wait)
                    continue
            break
        parsed: Any = None
        if data:
            try:
                parsed = json.loads(data)
            except ValueError:
                parsed = None
        if 300 <= status < 400:
            raise ApiError(status, "redirect_not_followed", "the server answered with a redirect, which this client never follows", rh.get("x-request-id"), {"location": rh.get("location")})
        if status >= 400:
            if status == 401 and token is True and self.refresh_token and not _refreshed and not path.startswith("/v1/auth/"):
                with self._lock:
                    if self.access_token == used_token:  # nobody refreshed while we waited
                        self.refresh()
                return self.request(method, path, json_body=json_body, form=form, token=True, headers=headers, _refreshed=True)
            err = parsed if isinstance(parsed, dict) else {}
            raise ApiError(status, str(err.get("error", "http_error")), str(err.get("message", "request failed"))[:500], err.get("request_id") or rh.get("x-request-id"), parsed,
                           _retry_after(rh.get("retry-after")))
        return parsed if data else None

    # ------------------------------------------------------------------ authentication
    def _adopt(self, tokens: dict) -> dict:
        self.access_token, self.refresh_token = tokens["access_token"], tokens.get("refresh_token")
        return tokens

    def login(self, org: str, username: str, password: str) -> dict:
        r = self.request("POST", "/v1/auth/login", json_body={"org": org, "username": username, "password": password}, token=None)
        if r.get("mfa_required"):
            raise MfaRequired(r["mfa_token"], r.get("mfa_methods", []))
        self.org_slug = org
        out = self._adopt(r)
        self.org_id = self.me()["principal"]["org_id"]
        return out

    def complete_mfa(self, mfa_token: str, *, code: str | None = None, recovery_code: str | None = None) -> dict:
        body = {"mfa_token": mfa_token, **({"code": code} if code else {}), **({"recovery_code": recovery_code} if recovery_code else {})}
        out = self._adopt(self.request("POST", "/v1/auth/mfa", json_body=body, token=None))
        self.org_id = self.me()["principal"]["org_id"]
        return out

    def refresh(self) -> dict:
        if not self.refresh_token:
            raise ApiError(401, "unauthenticated", "no refresh token held")
        try:
            return self._adopt(self.request("POST", "/v1/auth/refresh", json_body={"refresh_token": self.refresh_token}, token=None))
        except ApiError:
            self.access_token = self.refresh_token = None  # a rejected refresh token is dead: do not keep presenting it
            raise

    def logout(self) -> None:
        try:
            self.request("POST", "/v1/auth/logout")
        finally:
            self.access_token = self.refresh_token = None

    def me(self) -> dict:
        return self.request("GET", "/v1/me")

    # ------------------------------------------------------------------ organization-scoped helpers
    def _org(self, org_id: str | None) -> str:
        oid = org_id or self.org_id
        if not oid:
            raise ValueError("no organization: log in first or pass org_id")
        return f"/v1/orgs/{quote(oid, safe='')}"

    def _list(self, path: str, **query: Any) -> list[dict]:
        return self.request("GET", path, query=query)["items"]

    def iterate(self, path: str, *, page_size: int = 100, **query: Any):
        """Yield every item of a cursor-paginated collection."""
        after = None
        while True:
            page = self.request("GET", path, query={**query, "limit": page_size, "after": after})["items"]
            yield from page
            if len(page) < page_size:
                return
            after = page[-1]["id"]

    def users(self, org_id: str | None = None, **filters: Any) -> list[dict]:
        return self._list(self._org(org_id) + "/users", **filters)

    def create_user(self, username: str, password: str | None = None, *, org_id: str | None = None, **fields: Any) -> dict:
        return self.request("POST", self._org(org_id) + "/users", json_body={"username": username, **({"password": password} if password else {}), **fields})

    def set_user_state(self, user_id: str, state: str, *, org_id: str | None = None, reason: str = "") -> dict:
        return self.request("POST", self._org(org_id) + f"/users/{quote(user_id, safe='')}/state", json_body={"state": state, **({"reason": reason} if reason else {})})

    def create_group(self, name: str, *, org_id: str | None = None, **fields: Any) -> dict:
        return self.request("POST", self._org(org_id) + "/groups", json_body={"name": name, **fields})

    def add_group_member(self, group_id: str, member_id: str, *, org_id: str | None = None) -> dict:
        return self.request("POST", self._org(org_id) + f"/groups/{quote(group_id, safe='')}/members", json_body={"member_id": member_id})

    def create_role(self, name: str, permissions: list[str], *, org_id: str | None = None, **fields: Any) -> dict:
        return self.request("POST", self._org(org_id) + "/roles", json_body={"name": name, "permissions": permissions, **fields})

    def assign_role(self, subject: str, role: str, *, org_id: str | None = None, **fields: Any) -> dict:
        return self.request("POST", self._org(org_id) + "/assignments", json_body={"subject": subject, "role": role, **fields})

    def check(self, action: str, resource: str, *, subject: str | None = None, org_id: str | None = None, context: dict | None = None) -> dict:
        body: dict[str, Any] = {"action": action, "resource": resource}
        if subject:
            body["subject"] = subject
        if context:
            body["context"] = context
        return self.request("POST", self._org(org_id) + "/authz/check", json_body=body)

    def allowed(self, action: str, resource: str, **kw: Any) -> bool:
        return bool(self.check(action, resource, **kw)["allowed"])

    def audit(self, org_id: str | None = None, **filters: Any) -> list[dict]:
        return self._list(self._org(org_id) + "/audit", **filters)

    def verify_audit(self, org_id: str | None = None) -> dict:
        return self.request("GET", self._org(org_id) + "/audit/verify")

    def request_approval(self, kind: str, payload: dict, *, org_id: str | None = None, **fields: Any) -> dict:
        return self.request("POST", self._org(org_id) + "/approvals", json_body={"kind": kind, "payload": payload, **fields})

    def decide_approval(self, approval_id: str, decision: str, *, org_id: str | None = None, reason: str = "") -> dict:
        return self.request("POST", self._org(org_id) + f"/approvals/{quote(approval_id, safe='')}/decision", json_body={"decision": decision, **({"reason": reason} if reason else {})})

    # ------------------------------------------------------------------ OAuth client credentials
    def client_credentials(self, client_id: str, client_secret: str, *, scope: str = "") -> dict:
        return self.request("POST", "/v1/oauth/token", form={"grant_type": "client_credentials", **({"scope": scope} if scope else {})}, basic=(client_id, client_secret))

    def discovery(self) -> dict:
        return self.request("GET", "/.well-known/openid-configuration", token=None)

    def jwks(self) -> dict:
        return self.request("GET", "/.well-known/jwks.json", token=None)


def _retry_after(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        v = float(value)
    except ValueError:
        return None
    return v if 0 <= v < 86_400 else None
