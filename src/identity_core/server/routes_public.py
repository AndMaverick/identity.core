"""Unauthenticated and credential-presenting endpoints: health, discovery, login, token, OAuth, federation."""

from __future__ import annotations

from typing import Any

from ..authn.oauth import OAuthError
from ..errors import PermissionDenied
from ..util import consteq
from .framework import Ctx, Response
from .routes import REGISTRY as R


# ------------------------------------------------------------------ operations
@R.add("GET", "/healthz", auth="none")
def healthz(ctx: Ctx) -> Any:
    return {"status": "ok"}


@R.add("GET", "/readyz", auth="none")
def readyz(ctx: Ctx) -> Any:
    core = ctx.core
    checks = {"core": core.ready, "database": False, "signing_key": False}
    try:
        checks["database"] = core.db.agg("SELECT 1 AS x")["x"] == 1
        checks["signing_key"] = bool(core.keyring.signing_key())
    except Exception:  # noqa: S110  (readiness reports failure, it does not raise)  # nosec B110
        pass
    ready = all(checks.values()) and not ctx.core.draining
    return (200 if ready else 503), {"status": "ready" if ready else "not_ready", "checks": checks}


@R.add("GET", "/metrics", auth="none")
def metrics(ctx: Ctx) -> Any:
    s = ctx.core.settings
    if not s.metrics_public:
        h = ctx.req.header("authorization") or ""
        token = h[7:] if h.lower().startswith("bearer ") else ""
        if not s.operator_token or not consteq(token, s.operator_token):
            raise PermissionDenied("operator credential required")
    return Response(200, ctx.core.metrics.render().encode(), {}, "text/plain; version=0.0.4; charset=utf-8")


@R.add("GET", "/.well-known/openid-configuration", auth="none")
def discovery(ctx: Ctx) -> Any:
    return ctx.core.oauth.discovery()


@R.add("GET", "/.well-known/jwks.json", auth="none")
def jwks(ctx: Ctx) -> Any:
    return ctx.core.keyring.jwks()


# ------------------------------------------------------------------ first-party authentication
@R.add("POST", "/v1/auth/login", auth="none", limit="auth", body="json")
def login(ctx: Ctx) -> Any:
    ctx.only("org", "username", "password")
    r = ctx.core.auth.login(ctx.field("org", str), ctx.field("username", str), ctx.field("password", str), ip=ctx.req.ip,
                            user_agent=(ctx.req.header("user-agent") or "")[:256])
    return r.to_dict()


@R.add("POST", "/v1/auth/mfa", auth="none", limit="auth", body="json")
def mfa(ctx: Ctx) -> Any:
    ctx.only("mfa_token", "code", "recovery_code")
    r = ctx.core.auth.complete_mfa(ctx.field("mfa_token", str), code=ctx.field("code", str, required=False),
                                   recovery_code=ctx.field("recovery_code", str, required=False), ip=ctx.req.ip,
                                   user_agent=(ctx.req.header("user-agent") or "")[:256])
    return r.to_dict()


@R.add("POST", "/v1/auth/refresh", auth="none", limit="auth", body="json")
def refresh(ctx: Ctx) -> Any:
    ctx.only("refresh_token")
    return ctx.core.auth.refresh(ctx.field("refresh_token", str), ip=ctx.req.ip).to_dict()


@R.add("POST", "/v1/auth/logout")
def logout(ctx: Ctx) -> Any:
    who = ctx.who
    if who is None:
        raise AssertionError("internal invariant violated")
    if who.session_id:
        ctx.core.auth.logout(who.session_id, actor=who.principal_id)
    return 204, None


@R.add("POST", "/v1/auth/recovery/request", auth="none", limit="auth", body="json")
def recovery_request(ctx: Ctx) -> Any:
    ctx.only("org", "identifier")
    ctx.core.recovery.request(ctx.field("org", str), ctx.field("identifier", str), ip=ctx.req.ip)
    return 202, {"status": "accepted"}  # identical whether or not the account exists


@R.add("POST", "/v1/auth/recovery/complete", auth="none", limit="auth", body="json")
def recovery_complete(ctx: Ctx) -> Any:
    ctx.only("token", "new_password")
    out = ctx.core.recovery.complete(ctx.field("token", str), ctx.field("new_password", str), ip=ctx.req.ip)
    return {"status": "ok", "mfa_required_on_next_login": out["mfa_required_on_next_login"]}


# ------------------------------------------------------------------ OAuth 2.0 / OpenID Connect
@R.add("GET", "/v1/oauth/authorize")
def authorize(ctx: Ctx) -> Any:
    """The caller is an authenticated user (bearer token from the login API); this server ships no login page.
    A hosting application calls this and follows the redirect. `Accept: application/json` returns it as data."""
    who, q = ctx.who, ctx.req
    if who is None:
        raise AssertionError("internal invariant violated")
    allowed = {"client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method", "nonce"}
    extra = set(q.query) - allowed
    if extra:
        raise OAuthError("invalid_request", f"unsupported parameters: {sorted(extra)}")
    p = {k: q.q1(k) for k in allowed}
    if p["client_id"] is None or p["redirect_uri"] is None:
        raise OAuthError("invalid_request", "client_id and redirect_uri are required")
    out = ctx.core.oauth.authorize(who, client_id=p["client_id"], redirect_uri=p["redirect_uri"], response_type=p["response_type"] or "code",
                                   scope=p["scope"] or "", state=p["state"], code_challenge=p["code_challenge"],
                                   code_challenge_method=p["code_challenge_method"], nonce=p["nonce"])
    if "application/json" in (q.header("accept") or ""):
        return {"redirect": out["redirect"]}
    return Response.redirect(out["redirect"])


@R.add("POST", "/v1/oauth/token", auth="none", limit="auth", body="form")
def token(ctx: Ctx) -> Any:
    cid, secret = ctx.basic if ctx.basic else (None, None)
    if ctx.basic and "client_secret" in ctx.form:
        raise OAuthError("invalid_request", "use one client authentication method")
    out = ctx.core.oauth.token(ctx.form, client_id=cid, client_secret=secret, ip=ctx.req.ip)
    return 200, out, {"Cache-Control": "no-store", "Pragma": "no-cache"}


@R.add("POST", "/v1/oauth/revoke", auth="none", limit="auth", body="form")
def revoke(ctx: Ctx) -> Any:
    cid, secret = ctx.basic if ctx.basic else (ctx.form.get("client_id"), ctx.form.get("client_secret"))
    ctx.core.oauth.revoke(ctx.form.get("token"), client_id=cid, client_secret=secret)
    return 200, {}


@R.add("POST", "/v1/oauth/introspect", auth="none", limit="auth", body="form")
def introspect(ctx: Ctx) -> Any:
    cid, secret = ctx.basic if ctx.basic else (ctx.form.get("client_id"), ctx.form.get("client_secret"))
    return ctx.core.oauth.introspect(ctx.form.get("token"), client_id=cid, client_secret=secret)


@R.add("GET", "/v1/oauth/userinfo")
def userinfo(ctx: Ctx) -> Any:
    if ctx.who is None:
        raise AssertionError("internal invariant violated")
    return ctx.core.oauth.userinfo(ctx.who)


# ------------------------------------------------------------------ federation (relying party)
def _fed_org(ctx: Ctx) -> tuple[str, str]:
    return ctx.params["org"], ctx.params["provider"]


@R.add("GET", "/v1/federation/{org}/{provider}/login", auth="none", limit="auth")
def fed_login(ctx: Ctx) -> Any:
    org, prov = _fed_org(ctx)
    out = ctx.core.federation.begin(org, prov)
    if "application/json" in (ctx.req.header("accept") or ""):
        return out
    return Response.redirect(out["authorization_url"])


@R.add("GET", "/v1/federation/{org}/{provider}/callback", auth="none", limit="auth")
def fed_callback(ctx: Ctx) -> Any:
    org, prov = _fed_org(ctx)
    q = ctx.req
    for name in ("state", "code", "error", "iss"):
        q.q1(name)  # repeated parameters are refused
    out = ctx.core.federation.callback(org, prov, state=q.q1("state"), code=q.q1("code"), error=q.q1("error"), iss=q.q1("iss"), ip=q.ip,
                                       user_agent=(q.header("user-agent") or "")[:256])
    return 200, out, {"Cache-Control": "no-store", "Pragma": "no-cache"}


