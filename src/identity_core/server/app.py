"""The HTTP application: dispatch, authentication, error mapping, security headers, metrics, logs, trace context."""

from __future__ import annotations

import re
import secrets
import threading
import time
import traceback
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl

from ..admin.provisioning import ScimError
from ..authn.federation import FederationError
from ..authn.oauth import OAuthError
from ..errors import (
    AuthenticationError,
    IdentityError,
    NotFound,
    PermissionDenied,
    RateLimited,
    TokenError,
    ValidationError,
)
from ..util import consteq, loads_strict
from .framework import Ctx, JsonLogger, RateLimiter, Request, Response, Route, Router

if TYPE_CHECKING:
    from ..core import Core

MAX_BEARER = 4096
_BEARER = re.compile(rf"^[Bb][Ee][Aa][Rr][Ee][Rr] ([A-Za-z0-9\-._~+/]{{1,{MAX_BEARER}}}=*)$")
_TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
SECURITY_HEADERS = {
    "Cache-Control": "no-store", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}
PUBLIC_CACHEABLE = {"/.well-known/jwks.json": "public, max-age=300", "/.well-known/openid-configuration": "public, max-age=300"}


class App:
    def __init__(self, core: Core, *, logger: JsonLogger | None = None, router: Router | None = None):
        from . import routes_admin, routes_public, routes_scim  # noqa: F401  (registers routes on import)

        self.core = core
        s = core.settings
        from .routes import REGISTRY

        self.router = router or REGISTRY
        self.logger = logger or JsonLogger(level=s.log_level, clock=core.clock.now)
        self.limiter = RateLimiter(core.clock.now, limits={"general": s.rate_limit_per_minute, "auth": s.auth_rate_limit_per_minute,
                                                           "scim": s.rate_limit_per_minute})
        self._inflight = 0
        self._lock = threading.Lock()
        m = core.metrics
        m.describe("identity_http_requests_total", "HTTP requests by route template, method and status")
        m.describe("identity_http_request_seconds", "HTTP request duration by route template")
        m.describe("identity_http_in_flight", "Requests currently being handled")
        m.describe("identity_token_rejected_total", "Bearer tokens rejected, by internal reason")

    @property
    def draining(self) -> bool:
        return self.core.draining

    @property
    def inflight(self) -> int:
        return self._inflight

    # ------------------------------------------------------------------ entry point
    def handle(self, req: Request) -> Response:
        started = time.perf_counter()
        rid = secrets.token_hex(8)
        trace_id, parent = self._trace(req)
        span = secrets.token_hex(8)
        with self._lock:
            self._inflight += 1
            self.core.metrics.set("identity_http_in_flight", float(self._inflight))
        route: Route | None = None
        ctx: Ctx | None = None
        try:
            route, params, other_method = self.router.match(req.method, req.path)
            if route is None:
                resp = self._error(405 if other_method else 404, "method_not_allowed" if other_method else "not_found",
                                   "method not allowed" if other_method else "no such resource", rid)
                if other_method:
                    resp.headers["Allow"] = ", ".join(sorted({r.method for r in self.router.routes if r.regex.match(req.path)}))
            else:
                ctx = Ctx(self.core, req, route, params, rid)
                resp = self._dispatch(ctx)
        except Exception as exc:  # last resort: never leak internals
            resp = self._render_exception(exc, route, rid)
        finally:
            with self._lock:
                self._inflight -= 1
                self.core.metrics.set("identity_http_in_flight", float(self._inflight))
        self._finish(resp, req, route, ctx, rid, trace_id, span, started)
        return resp

    # ------------------------------------------------------------------ pipeline
    def _dispatch(self, ctx: Ctx) -> Response:
        req, route, core = ctx.req, ctx.route, self.core
        if self.draining and route.pattern not in ("/healthz", "/readyz"):
            return self._error(503, "unavailable", "server is shutting down", ctx.request_id, {"Connection": "close", "Retry-After": "1"})
        ok, wait = self.limiter.allow(route.limit, req.ip)
        if not ok:
            core.metrics.inc("identity_rate_limited_total", klass=route.limit)
            return self._render_exception(RateLimited("too many requests", retry_after=wait), route, ctx.request_id)
        try:
            self._parse_body(ctx)
            self._authenticate(ctx)
            out = route.handler(ctx)
        except Exception as exc:
            return self._render_exception(exc, route, ctx.request_id)
        return self._to_response(out, route)

    def _parse_body(self, ctx: Ctx) -> None:
        req, kind = ctx.req, ctx.route.body
        if kind == "none":
            return
        ctype = (req.header("content-type") or "").split(";")[0].strip().lower()
        if not req.body:
            if ctx.route.optional_body:
                ctx.body = {}
                return
            raise ValidationError("a request body is required")
        if kind == "json":
            allowed = ("application/json", "application/scim+json") if ctx.route.scim else ("application/json",)
            if ctype not in allowed:
                raise _Unsupported("Content-Type must be " + " or ".join(allowed))
            try:
                ctx.body = loads_strict(req.body)
            except (ValueError, UnicodeDecodeError, RecursionError) as exc:
                raise ValidationError("body is not valid JSON") from exc
            if not ctx.route.scim and not isinstance(ctx.body, dict):
                raise ValidationError("body must be a JSON object")
        elif kind == "form":
            if ctype != "application/x-www-form-urlencoded":
                raise _Unsupported("Content-Type must be application/x-www-form-urlencoded")
            try:
                pairs = parse_qsl(req.body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, max_num_fields=50)
            except (ValueError, UnicodeDecodeError) as exc:
                raise OAuthError("invalid_request", "malformed form body") from exc
            form: dict[str, str] = {}
            for k, v in pairs:
                if k in form:
                    raise OAuthError("invalid_request", f"parameter {k} must not be repeated")
                form[k] = v
            ctx.form = form
            ctx.body = form

    def _authenticate(self, ctx: Ctx) -> None:
        route, req, core = ctx.route, ctx.req, self.core
        if route.auth == "none":
            self._maybe_basic(ctx)
        elif route.auth == "operator":
            token = self._bearer(req)
            if not core.settings.operator_token or token is None or not consteq(token, core.settings.operator_token):
                core.metrics.inc("identity_token_rejected_total", reason="operator")
                raise _Unauthorized("operator credential required")
        elif route.auth == "bearer":
            token = self._bearer(req)
            if token is None:
                raise _Unauthorized("bearer token required")
            try:
                who = core.tokens.verify_access(token)
            except TokenError as exc:
                core.metrics.inc("identity_token_rejected_total", reason=exc.reason)
                raise _Unauthorized("invalid token") from exc
            ctx.who = who
            client = who.claims.get("client_id")
            if client and "api" not in who.scopes and not route.pattern.startswith(("/v1/oauth/userinfo",)):
                # Tokens issued to OAuth clients are limited by scope: the management API needs an explicit `api` scope.
                raise PermissionDenied("token scope does not permit this API")
            if "org" in route.params:
                self._bind_org(ctx)
            ctx.log_extra.update(principal=who.principal_id, org=who.org_id)
        elif route.auth == "scim":
            token = self._bearer(req)
            if token is None:
                raise _Unauthorized("provisioning credential required")
            try:
                ctx.scim = core.scim.authenticate(token, ip=req.ip)
            except AuthenticationError as exc:
                raise _Unauthorized("invalid provisioning credential") from exc
            ctx.org_id = ctx.scim["org_id"]
            ctx.log_extra.update(org=ctx.org_id)

    def _bind_org(self, ctx: Ctx) -> None:
        """The path organization must be the caller's own. Anything else looks exactly like a missing organization."""
        who, core = ctx.who, self.core
        if who is None:
            raise AssertionError("internal invariant violated")
        ref = ctx.params["org"]
        row = core.db.one("SELECT id FROM orgs WHERE id=? OR slug=?", (ref, ref))
        if row is None or row["id"] != who.org_id:
            if row is not None:
                with core.db.tx() as tx:
                    core.events.emit(tx, who.org_id, "cross_tenant_attempt", principal_id=who.principal_id, ip=ctx.req.ip,
                                     detail={"route": ctx.route.pattern})
            raise NotFound("no such resource")
        ctx.org_id = row["id"]

    def _maybe_basic(self, ctx: Ctx) -> None:
        """HTTP Basic client credentials for the OAuth endpoints (RFC 6749 2.3.1)."""
        import base64
        from urllib.parse import unquote_plus

        h = ctx.req.header("authorization")
        if h is None or not h.lower().startswith("basic "):
            return
        try:
            cid, _, sec = base64.b64decode(h[6:].strip(), validate=True).decode("utf-8").partition(":")
        except (ValueError, UnicodeDecodeError) as exc:
            raise OAuthError("invalid_client", "malformed Basic credentials", status=401) from exc
        ctx.basic = (unquote_plus(cid), unquote_plus(sec))

    @staticmethod
    def _bearer(req: Request) -> str | None:
        h = req.header("authorization")
        if h is None:
            return None
        m = _BEARER.match(h)
        return m.group(1) if m else None

    # ------------------------------------------------------------------ rendering
    def _to_response(self, out: Any, route: Route) -> Response:
        if isinstance(out, Response):
            return out
        ctype = "application/scim+json" if route.scim else "application/json"
        if isinstance(out, tuple):
            status, obj = out[0], out[1]
            headers = out[2] if len(out) > 2 else None
            if obj is None:
                return Response(status, b"", dict(headers or {}))
            return Response.json(status, obj, headers, ctype)
        return Response.json(200, out, None, ctype)

    def _error(self, status: int, code: str, message: str, rid: str, headers: dict | None = None) -> Response:
        return Response.json(status, {"error": code, "message": message, "request_id": rid}, headers)

    def _render_exception(self, exc: Exception, route: Route | None, rid: str) -> Response:
        scim = route is not None and route.scim
        oauth = route is not None and route.pattern.startswith("/v1/oauth/") and route.pattern != "/v1/oauth/userinfo" and route.pattern != "/v1/oauth/authorize"
        if isinstance(exc, ScimError):
            return Response.json(exc.status, exc.to_dict(), None, "application/scim+json")
        if isinstance(exc, _Unsupported):
            return self._error(415, "unsupported_media_type", str(exc), rid)
        if isinstance(exc, _Unauthorized):
            if scim:
                return Response.json(401, ScimError(401, None, str(exc)).to_dict(), {"WWW-Authenticate": 'Bearer realm="scim"'}, "application/scim+json")
            return self._error(401, "unauthenticated", str(exc), rid, {"WWW-Authenticate": 'Bearer realm="identity.core"'})
        if isinstance(exc, OAuthError):
            h = {"WWW-Authenticate": 'Basic realm="oauth"'} if exc.status == 401 else {}
            body = {"error": exc.code, "error_description": str(exc)}
            return Response.json(exc.status, body, h)
        if isinstance(exc, FederationError):
            return self._error(401, "federation_failed", "federated sign-in failed", rid)
        if isinstance(exc, TokenError):
            return self._error(401, "invalid_token", "invalid token", rid, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
        if isinstance(exc, RateLimited):
            retry = max(1, int(exc.retry_after + 0.999))
            if scim:
                return Response.json(429, ScimError(429, None, "too many requests").to_dict(), {"Retry-After": str(retry)}, "application/scim+json")
            code = "invalid_request" if oauth else exc.code
            return self._error(429, code, str(exc), rid, {"Retry-After": str(retry)})
        if isinstance(exc, IdentityError):
            if scim:
                return Response.json(exc.status, ScimError(exc.status, None, str(exc)).to_dict(), None, "application/scim+json")
            body = exc.to_dict()
            body["request_id"] = rid
            return Response.json(exc.status, body)
        # Anything else is a bug or an infrastructure fault: log it with context, tell the client nothing.
        self.logger.log("error", "unhandled_exception", request_id=rid, route=route.pattern if route else None, error=type(exc).__name__,
                        trace="".join(traceback.format_exception_only(type(exc), exc)).strip()[:500])
        self.core.metrics.inc("identity_unhandled_errors_total")
        if scim:
            return Response.json(500, ScimError(500, None, "internal error").to_dict(), None, "application/scim+json")
        return self._error(500, "internal_error", "internal error", rid)

    @staticmethod
    def _trace(req: Request) -> tuple[str, str | None]:
        m = _TRACEPARENT.match(req.header("traceparent") or "")
        if m and m.group(1) != "0" * 32 and m.group(2) != "0" * 16:
            return m.group(1), m.group(2)
        return secrets.token_hex(16), None

    def _finish(self, resp: Response, req: Request, route: Route | None, ctx: Ctx | None, rid: str, trace_id: str, span: str, started: float) -> None:
        dur = time.perf_counter() - started
        template = route.pattern if route else "unmatched"
        resp.headers.update(SECURITY_HEADERS)
        if self.core.settings.issuer.startswith("https://"):
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        if req.path in PUBLIC_CACHEABLE and resp.status == 200:
            resp.headers["Cache-Control"] = PUBLIC_CACHEABLE[req.path]
            resp.headers.pop("Pragma", None)
        resp.headers["X-Request-Id"] = rid
        resp.headers["traceparent"] = f"00-{trace_id}-{span}-01"
        m = self.core.metrics
        m.inc("identity_http_requests_total", route=template, method=req.method, status=str(resp.status))
        m.observe("identity_http_request_seconds", dur, route=template)
        self.logger.log("info" if resp.status < 500 else "error", "request", request_id=rid, trace_id=trace_id, span_id=span, method=req.method,
                        route=template, status=resp.status, duration_ms=round(dur * 1000, 2), ip=req.ip, bytes=len(resp.body),
                        **(ctx.log_extra if ctx else {}))


class _Unauthorized(Exception):
    pass


class _Unsupported(ValidationError):
    pass
