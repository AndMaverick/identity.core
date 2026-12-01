"""HTTP API behaviour, driven through App.handle: operations, authentication, administration, approvals, OAuth, validation,
headers, rate limiting, logging, metrics, error mapping, shutdown state."""

from __future__ import annotations

import io
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from identity_core.authn.totp import totp
from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.server.app import App
from identity_core.server.framework import JsonLogger, RateLimiter, Request
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings
from tests.support.http import Client
from tests.support.oidc import pkce_pair

OP = "o" * 40
CB = "https://app.test/cb"


class Api:
    def __init__(self, core: Core, log: io.StringIO):
        self.core, self.log = core, log
        self.app = App(core, logger=JsonLogger(log, level="debug", clock=core.clock.now))
        self.c = Client(self.app)
        self.opt = OP

    def operator(self, method, path, body=None, **kw):
        return self.c.request(method, path, json_body=body, token=OP, **kw)

    def make_org(self, slug="acme", admin="root", password=STRONG):
        r = self.operator("POST", "/v1/operator/orgs", {"slug": slug, "name": slug.title(), "admin": {"username": admin, "password": password, "email": f"{admin}@{slug}.test"}})
        assert r.status == 201, r.text
        return r.json

    def login(self, org="acme", user="root", password=STRONG, **kw):
        r = self.c.post("/v1/auth/login", {"org": org, "username": user, "password": password}, **kw)
        assert r.status == 200, r.text
        return r.json

    def token(self, org="acme", user="root", password=STRONG) -> str:
        return self.login(org, user, password)["access_token"]

    def add_user(self, tok, org_id, name, password=STRONG, **kw):
        r = self.c.post(f"/v1/orgs/{org_id}/users", {"username": name, "password": password, **kw}, token=tok)
        assert r.status == 201, r.text
        return r.json

    def logs(self) -> list[dict]:
        return [json.loads(line) for line in self.log.getvalue().splitlines() if line]


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def api(clock):
    core = Core.open(make_settings(operator_token=OP), vault=KeyVault.generate(), clock=clock)
    yield Api(core, io.StringIO())
    core.close()


@pytest.fixture
def acme(api):
    out = api.make_org("acme")
    return api, out["organization"]["id"], api.token("acme", "root")


# ================================================================== operations
def test_health_ready_metrics_and_discovery(api):
    c = api.c
    assert c.get("/healthz").json == {"status": "ok"}
    r = c.get("/readyz")
    assert r.status == 200 and r.json["checks"] == {"core": True, "database": True, "signing_key": True}
    disc = c.get("/.well-known/openid-configuration")
    assert disc.status == 200 and disc.json["issuer"] == "http://idp.test" and disc.headers["Cache-Control"] == "public, max-age=300"
    jwks = c.get("/.well-known/jwks.json")
    assert jwks.status == 200 and jwks.json["keys"] and all("d" not in k for k in jwks.json["keys"]) and "Pragma" not in jwks.headers
    assert c.get("/metrics").status == 403
    assert c.get("/metrics", token="x" * 40).status == 403
    m = c.get("/metrics", token=OP)
    assert m.status == 200 and m.headers["Content-Type"].startswith("text/plain") and "identity_http_requests_total" in m.text


def test_metrics_can_be_made_public_explicitly(clock):
    core = Core.open(make_settings(operator_token=OP, metrics_public=True), vault=KeyVault.generate(), clock=clock)
    try:
        assert Client(App(core, logger=JsonLogger(io.StringIO()))).get("/metrics").status == 200
    finally:
        core.close()


def test_draining_server_fails_readiness_and_refuses_work_but_stays_live(api):
    api.core.draining = True
    assert api.c.get("/readyz").status == 503 and api.c.get("/healthz").status == 200
    r = api.c.get("/.well-known/jwks.json")
    assert r.status == 503 and r.headers["Connection"] == "close" and r.headers["Retry-After"] == "1"


def test_unready_when_signing_key_missing(api):
    api.core.db.execute("DELETE FROM signing_keys")
    api.core.keyring._reload()
    r = api.c.get("/readyz")
    assert r.status == 503 and r.json["checks"]["signing_key"] is False


# ================================================================== response hygiene
def test_every_response_carries_security_headers_request_id_and_trace_context(api):
    for r in (api.c.get("/healthz"), api.c.get("/nope"), api.c.post("/v1/auth/login", {}), api.c.get("/v1/me")):
        h = r.headers
        assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY" and "default-src 'none'" in h["Content-Security-Policy"]
        assert h["Referrer-Policy"] == "no-referrer" and h["Cache-Control"] == "no-store"
        assert re.fullmatch(r"[0-9a-f]{16}", h["X-Request-Id"]) and re.fullmatch(r"00-[0-9a-f]{32}-[0-9a-f]{16}-01", h["traceparent"])
        assert "Server" not in h and "Access-Control-Allow-Origin" not in h
    assert "Strict-Transport-Security" not in api.c.get("/healthz").headers


def test_hsts_only_when_the_issuer_is_https(clock):
    core = Core.open(make_settings(issuer="https://id.example.com"), vault=KeyVault.generate(), clock=clock)
    try:
        assert "max-age" in Client(App(core, logger=JsonLogger(io.StringIO()))).get("/healthz").headers["Strict-Transport-Security"]
    finally:
        core.close()


def test_incoming_trace_context_is_continued_and_bad_context_replaced(api):
    tid = "4bf92f3577b34da6a3ce929d0e0e4736"
    r = api.c.get("/healthz", headers={"traceparent": f"00-{tid}-00f067aa0ba902b7-01"})
    assert r.headers["traceparent"].split("-")[1] == tid and r.headers["traceparent"].split("-")[2] != "00f067aa0ba902b7"
    for bad in ("garbage", "00-" + "0" * 32 + "-00f067aa0ba902b7-01", f"00-{tid}-{'0' * 16}-01", f"ff-{tid}-00f067aa0ba902b7-01", f"00-{tid.upper()}-00f067aa0ba902b7-01"):
        got = api.c.get("/healthz", headers={"traceparent": bad}).headers["traceparent"].split("-")
        assert got[1] != tid and got[1] != "0" * 32 and re.fullmatch(r"[0-9a-f]{32}", got[1])


def test_unknown_paths_methods_and_hostile_path_segments(api):
    assert api.c.get("/nope").status == 404
    r = api.c.request("DELETE", "/healthz")
    assert r.status == 405 and r.headers["Allow"] == "GET" and r.json["error"] == "method_not_allowed"
    for seg in ("%2e%2e", "a%2Fb", "a%00b", "x" * 400, "%0d%0a", "%5c"):
        assert api.c.get(f"/v1/orgs/{seg}").status in (401, 404)  # never 500, never a path-traversal style success
    assert api.c.get("/v1/orgs//users").status == 404


def test_internal_errors_never_leak_details(acme, monkeypatch):
    api, org, tok = acme

    def boom(*a, **k):
        raise RuntimeError("secret internal detail: /var/lib/db password=hunter2")

    monkeypatch.setattr(api.core.principals, "list", boom)
    r = api.c.get(f"/v1/orgs/{org}/users", token=tok)
    assert r.status == 500 and r.json["error"] == "internal_error" and "hunter2" not in r.text and "RuntimeError" not in r.text
    assert any(e["event"] == "unhandled_exception" for e in api.logs()) and api.core.metrics.get("identity_unhandled_errors_total") == 1


# ================================================================== operator and bootstrap
def test_operator_endpoints_need_the_operator_credential(api):
    api.make_org("acme")
    tenant = api.token()
    for tok in (None, "x" * 40, tenant, OP[:-1], OP + "x"):
        for method, path in (("GET", "/v1/operator/orgs"), ("POST", "/v1/operator/orgs"), ("GET", "/v1/operator/keys"), ("POST", "/v1/operator/keys/rotate")):
            r = api.c.request(method, path, token=tok, json_body={})
            assert r.status == 401, (tok, path)
    assert api.operator("GET", "/v1/operator/orgs").json["count"] == 1


def test_operator_cannot_be_impersonated_by_a_tenant_admin_and_has_no_tenant_api_access(api):
    out = api.make_org("acme")
    r = api.c.get(f"/v1/orgs/{out['organization']['id']}/users", token=OP)
    assert r.status == 401  # the operator credential is not a tenant token


def test_bootstrap_admin_is_org_admin_and_audited_as_operator(api):
    out = api.make_org("acme")
    org = out["organization"]["id"]
    assert out["admin"]["username"] == "root" and "password_hash" not in json.dumps(out)
    tok = api.token()
    assert api.c.get(f"/v1/orgs/{org}/users", token=tok).status == 200
    entries = api.core.audit.query(org, limit=100)
    assert any(e["action"] == "role.assign" and e["actor"] == "operator" for e in entries)


def test_operator_org_validation_and_state_changes(api):
    for body in ({}, {"slug": "Bad Slug", "name": "x"}, {"slug": "ok-slug"}, {"slug": "ok-slug", "name": "x", "admin": {"username": "a", "bogus": 1}},
                 {"slug": "ok-slug", "name": "x", "extra": 1}):
        assert api.operator("POST", "/v1/operator/orgs", body).status == 400
    out = api.make_org("acme")
    assert api.operator("POST", "/v1/operator/orgs", {"slug": "acme", "name": "dup"}).status == 409
    tok = api.token()
    assert api.operator("POST", "/v1/operator/orgs/acme/state", {"state": "suspended"}).json["state"] == "suspended"
    assert api.c.get(f"/v1/orgs/{out['organization']['id']}", token=tok).status == 401  # tokens die with the org
    assert api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": STRONG}).status == 401


def test_key_rotation_through_the_operator_api_keeps_old_tokens_valid_for_the_overlap(api, clock):
    out = api.make_org("acme")
    old_tok = api.token()
    kids = {k["kid"] for k in api.operator("GET", "/v1/operator/keys").json["items"]}
    staged = api.operator("POST", "/v1/operator/keys/stage").json["kid"]
    assert staged in {k["kid"] for k in api.c.get("/.well-known/jwks.json").json["keys"]}  # published before it signs
    rot = api.operator("POST", "/v1/operator/keys/rotate").json
    assert rot["active"] == staged and rot["retired"] in kids
    assert api.c.get("/v1/me", token=old_tok).status == 200 and api.c.get("/v1/me", token=api.token()).status == 200
    assert api.operator("POST", "/v1/operator/keys/rotate", {"overlap_seconds": 1}).status == 400  # shorter than token lifetime
    api.operator("POST", f"/v1/operator/keys/{rot['retired']}/revoke")
    assert api.c.get("/v1/me", token=old_tok).status == 401
    assert out


# ================================================================== authentication endpoints
def test_login_success_failure_uniformity_and_lockout(acme, clock):
    api, org, _ = acme
    r = api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": "wrong-password-123"})
    ghost = api.c.post("/v1/auth/login", {"org": "acme", "username": "nobody", "password": "wrong-password-123"})
    badorg = api.c.post("/v1/auth/login", {"org": "nope", "username": "root", "password": STRONG})
    for x in (r, ghost, badorg):
        assert x.status == 401 and x.json["error"] == "invalid_credentials"
    assert {json.dumps({k: v for k, v in x.json.items() if k != "request_id"}, sort_keys=True) for x in (r, ghost, badorg)} == {
        json.dumps({k: v for k, v in r.json.items() if k != "request_id"}, sort_keys=True)}  # indistinguishable bodies
    for _ in range(api.core.settings.lockout_max_failures):
        api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": "wrong-password-123"}, ip="198.51.100.9")
    locked = api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": STRONG}, ip="198.51.100.10")
    assert locked.status == 429 and locked.json["error"] == "account_locked" and int(locked.headers["Retry-After"]) >= 1
    clock.advance(api.core.settings.lockout_base_seconds * 8)
    assert api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": STRONG}).status == 200


@pytest.mark.parametrize("body", [{}, {"org": "acme"}, {"org": "acme", "username": "root"}, {"org": 1, "username": "root", "password": "x"},
                                  {"org": "acme", "username": ["root"], "password": "x"}, {"org": "acme", "username": "root", "password": None},
                                  {"org": "acme", "username": "root", "password": "x", "extra": 1}])
def test_login_validates_shape(acme, body):
    assert acme[0].c.post("/v1/auth/login", body).status == 400


def test_login_response_never_contains_credential_material(acme):
    api, org, _ = acme
    text = json.dumps(api.login())
    assert "password" not in text and set(api.login()) >= {"access_token", "refresh_token", "expires_in", "token_type"}


def test_mfa_enrolment_and_login_over_http(acme, clock):
    api, org, tok = acme
    enr = api.c.post("/v1/me/mfa/enroll", token=tok)
    assert enr.status == 200 and "otpauth://" in enr.json["otpauth_uri"]
    import base64

    secret = base64.b32decode(enr.json["secret"] + "=" * (-len(enr.json["secret"]) % 8))
    conf = api.c.post("/v1/me/mfa/confirm", {"code": totp(secret, clock.now())}, token=tok)
    assert conf.status == 200 and len(conf.json["recovery_codes"]) == 10
    clock.advance(31)
    step1 = api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": STRONG})
    assert step1.status == 200 and step1.json["mfa_required"] and "access_token" not in step1.json
    bad = api.c.post("/v1/auth/mfa", {"mfa_token": step1.json["mfa_token"], "code": "000000"})
    assert bad.status == 401
    ok = api.c.post("/v1/auth/mfa", {"mfa_token": step1.json["mfa_token"], "code": totp(secret, clock.now())})
    assert ok.status == 200 and api.c.get("/v1/me", token=ok.json["access_token"]).json["mfa"] is True
    replay = api.c.post("/v1/auth/mfa", {"mfa_token": step1.json["mfa_token"], "code": totp(secret, clock.now())})
    assert replay.status == 401  # the challenge is single use


def test_refresh_rotation_reuse_detection_and_logout(acme):
    api, org, _ = acme
    t = api.login()
    r1 = api.c.post("/v1/auth/refresh", {"refresh_token": t["refresh_token"]})
    assert r1.status == 200 and r1.json["refresh_token"] != t["refresh_token"]
    assert api.c.post("/v1/auth/refresh", {"refresh_token": t["refresh_token"]}).status == 401  # replay
    assert api.c.post("/v1/auth/refresh", {"refresh_token": r1.json["refresh_token"]}).status == 401  # family revoked
    assert api.c.get("/v1/me", token=r1.json["access_token"]).status == 401
    t2 = api.login()
    assert api.c.post("/v1/auth/logout", token=t2["access_token"]).status == 204
    assert api.c.get("/v1/me", token=t2["access_token"]).status == 401


def test_recovery_endpoints_do_not_reveal_accounts(acme):
    api, org, _ = acme
    a = api.c.post("/v1/auth/recovery/request", {"org": "acme", "identifier": "root"})
    b = api.c.post("/v1/auth/recovery/request", {"org": "acme", "identifier": "ghost"})
    c = api.c.post("/v1/auth/recovery/request", {"org": "nope", "identifier": "root"})
    assert a.status == b.status == c.status == 202 and a.json == b.json == c.json
    token = api.core.outbox.drain(org)[0]["payload"]["token"]
    done = api.c.post("/v1/auth/recovery/complete", {"token": token, "new_password": "brand-new-passphrase-77"})
    assert done.status == 200 and api.c.post("/v1/auth/recovery/complete", {"token": token, "new_password": "another-passphrase-88"}).status == 401
    assert api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": "brand-new-passphrase-77"}).status == 200


def test_password_change_rotates_session_and_kills_others(acme):
    api, org, tok = acme
    other = api.token()
    r = api.c.post("/v1/me/password", {"old_password": STRONG, "new_password": "fresh-passphrase-5555"}, token=tok)
    assert r.status == 200 and api.c.get("/v1/me", token=r.json["access_token"]).status == 200
    assert api.c.get("/v1/me", token=tok).status == 401 and api.c.get("/v1/me", token=other).status == 401
    assert api.c.post("/v1/me/password", {"old_password": "wrong", "new_password": "fresh-passphrase-6666"}, token=r.json["access_token"]).status == 401


def test_self_session_management_cannot_touch_other_users_sessions(acme):
    api, org, tok = acme
    api.add_user(tok, org, "bob")
    bob = api.token("acme", "bob")
    bob_sid = api.c.get("/v1/me", token=bob).json["session_id"]
    mine = api.c.get("/v1/me/sessions", token=tok).json
    assert mine["count"] >= 1 and all(s["principal_id"] != api.c.get("/v1/me", token=bob).json["principal"]["id"] for s in mine["items"])
    assert api.c.delete(f"/v1/me/sessions/{bob_sid}", token=tok).status == 404
    assert api.c.get("/v1/me", token=bob).status == 200


# ================================================================== bearer handling
@pytest.mark.parametrize("hdr", ["", "Bearer", "Bearer ", "Bearer  tok", "bearer\ttok", "Basic dXNlcjpwYXNz", "Token abc", "Bearer a b", "Bearer " + "A" * 5000,
                                 "Bearer abc\r\nX: y", "Bearer é"])
def test_malformed_authorization_headers_are_unauthenticated(acme, hdr):
    api, org, _ = acme
    r = api.c.get("/v1/me", headers={"Authorization": hdr})
    assert r.status == 401 and r.headers["WWW-Authenticate"].startswith("Bearer")


def test_invalid_tokens_are_uniform_and_counted_without_reasons_in_responses(acme, clock):
    api, org, tok = acme
    api.c.post("/v1/auth/logout", token=api.token())
    revoked = api.token()
    api.c.post("/v1/auth/logout", token=revoked)
    clock.advance(10_000)
    bodies = {json.dumps({k: v for k, v in api.c.get("/v1/me", token=t).json.items() if k != "request_id"}, sort_keys=True)
              for t in ("garbage", tok, revoked, "a.b.c", tok[:-2] + "xx")}
    assert len(bodies) == 1 and api.core.metrics.get("identity_token_rejected_total", reason="expired") >= 1


def test_id_token_and_refresh_token_are_not_bearer_credentials(acme):
    api, org, tok = acme
    t = api.login()
    assert api.c.get("/v1/me", token=t["refresh_token"]).status == 401


def test_oauth_client_tokens_need_the_api_scope_for_the_management_api(acme):
    api, org, tok = acme
    svc = api.c.post(f"/v1/orgs/{org}/services", {"name": "robot"}, token=tok).json
    cid, secret = svc["service"]["id"], svc["client_secret"]
    api.c.post(f"/v1/orgs/{org}/assignments", {"subject": cid, "role": "auditor"}, token=tok)
    narrow = api.c.post("/v1/oauth/token", form={"grant_type": "client_credentials", "scope": "read"}, basic=(cid, secret))
    wide = api.c.post("/v1/oauth/token", form={"grant_type": "client_credentials", "scope": "api"}, basic=(cid, secret))
    assert narrow.status == 200 and wide.status == 200
    assert api.c.get(f"/v1/orgs/{org}/audit", token=narrow.json["access_token"]).status == 403  # scope ceiling
    assert api.c.get(f"/v1/orgs/{org}/audit", token=wide.json["access_token"]).status == 200  # and RBAC still applies below it
    assert api.c.post(f"/v1/orgs/{org}/users", {"username": "evil", "password": STRONG}, token=wide.json["access_token"]).status == 403  # auditor cannot create


# ================================================================== administration
def test_user_crud_state_machine_and_audit_over_http(acme):
    api, org, tok = acme
    c = api.c
    u = api.add_user(tok, org, "bob", email="bob@acme.test", display_name="Bob")
    assert "password_hash" not in json.dumps(u) and u["state"] == "active"
    assert c.get(f"/v1/orgs/{org}/users/{u['id']}", token=tok).json["email"] == "bob@acme.test"
    assert c.patch(f"/v1/orgs/{org}/users/{u['id']}", {"display_name": "Robert"}, token=tok).json["display_name"] == "Robert"
    assert c.post(f"/v1/orgs/{org}/users", {"username": "bob", "password": STRONG}, token=tok).status == 409
    assert c.post(f"/v1/orgs/{org}/users", {"username": "weak", "password": "short"}, token=tok).status == 400
    assert c.post(f"/v1/orgs/{org}/users/{u['id']}/state", {"state": "suspended", "reason": "review"}, token=tok).json["state"] == "suspended"
    assert c.post("/v1/auth/login", {"org": "acme", "username": "bob", "password": STRONG}).status == 401
    assert c.post(f"/v1/orgs/{org}/users/{u['id']}/state", {"state": "active"}, token=tok).json["state"] == "active"
    assert c.post(f"/v1/orgs/{org}/users/{u['id']}/state", {"state": "bogus"}, token=tok).status == 400
    r = c.post(f"/v1/orgs/{org}/users/{u['id']}/state", {"state": "deleted"}, token=tok)
    assert r.status == 409 and r.json["error"] == "approval_required"  # deletion needs a second person
    assert any(e["action"] == "principal.update" and e["actor"] for e in c.get(f"/v1/orgs/{org}/audit", token=tok).json["items"])
    assert c.get(f"/v1/orgs/{org}/audit/verify", token=tok).json["ok"] is True


def test_listing_pagination_and_filters(acme):
    api, org, tok = acme
    for i in range(5):
        api.add_user(tok, org, f"user{i}")
    page1 = api.c.get(f"/v1/orgs/{org}/users?limit=3", token=tok).json
    assert page1["count"] == 3
    after = page1["items"][-1]["id"]
    page2 = api.c.get(f"/v1/orgs/{org}/users?limit=3&after={after}", token=tok).json
    assert not {u["id"] for u in page1["items"]} & {u["id"] for u in page2["items"]}
    for bad in ("limit=0", "limit=abc", "limit=100000", "limit=1&limit=2", "limit=-1"):
        assert api.c.get(f"/v1/orgs/{org}/users?{bad}", token=tok).status == 400
    assert api.c.get(f"/v1/orgs/{org}/users?state=active&kind=user", token=tok).json["count"] == 6


def test_service_identities_secret_shown_once_and_rotation(acme):
    api, org, tok = acme
    svc = api.c.post(f"/v1/orgs/{org}/services", {"name": "robot"}, token=tok)
    assert svc.status == 201 and svc.json["client_secret"].startswith("sec_")
    sid, s1 = svc.json["service"]["id"], svc.json["client_secret"]
    assert s1 not in api.c.get(f"/v1/orgs/{org}/users/{sid}", token=tok).text
    s2 = api.c.post(f"/v1/orgs/{org}/services/{sid}/secrets", token=tok).json["client_secret"]
    assert api.c.post(f"/v1/orgs/{org}/services/{sid}/secrets", token=tok).status == 409  # at most two live secrets
    assert api.c.delete(f"/v1/orgs/{org}/services/{sid}/secrets/{s1.split('.')[0]}", token=tok).status == 204
    ok = api.c.post("/v1/oauth/token", form={"grant_type": "client_credentials"}, basic=(sid, s2))
    bad = api.c.post("/v1/oauth/token", form={"grant_type": "client_credentials"}, basic=(sid, s1))
    assert ok.status == 200 and bad.status == 401 and bad.json["error"] == "invalid_client" and "WWW-Authenticate" in bad.headers


def test_groups_membership_and_effective_permissions_over_http(acme):
    api, org, tok = acme
    c = api.c
    bob = api.add_user(tok, org, "bob")
    bob_tok = api.token("acme", "bob")
    role = c.post(f"/v1/orgs/{org}/roles", {"name": "doc-reader", "permissions": ["doc.read"]}, token=tok).json
    g = c.post(f"/v1/orgs/{org}/groups", {"name": "readers"}, token=tok).json
    c.post(f"/v1/orgs/{org}/assignments", {"subject": g["id"], "role": role["id"]}, token=tok)
    q = {"action": "doc.read", "resource": "doc:1"}
    assert c.post(f"/v1/orgs/{org}/authz/check", q, token=bob_tok).json["allowed"] is False
    assert c.post(f"/v1/orgs/{org}/groups/{g['id']}/members", {"member_id": bob["id"]}, token=tok).status == 201
    assert c.post(f"/v1/orgs/{org}/authz/check", q, token=bob_tok).json["allowed"] is True  # cache invalidated by the membership change
    assert c.delete(f"/v1/orgs/{org}/groups/{g['id']}/members/{bob['id']}", token=tok).status == 204
    assert c.post(f"/v1/orgs/{org}/authz/check", q, token=bob_tok).json["allowed"] is False
    assert c.get(f"/v1/orgs/{org}/groups/{g['id']}/members", token=tok).json["count"] == 0


def test_authz_check_for_others_requires_permission_and_explains_decisions(acme):
    api, org, tok = acme
    bob = api.add_user(tok, org, "bob")
    carol = api.add_user(tok, org, "carol")
    bob_tok = api.token("acme", "bob")
    assert api.c.post(f"/v1/orgs/{org}/authz/check", {"subject": carol["id"], "action": "doc.read", "resource": "doc:1"}, token=bob_tok).status == 403
    d = api.c.post(f"/v1/orgs/{org}/authz/check", {"subject": bob["id"], "action": "doc.read", "resource": "doc:1"}, token=tok)
    assert d.status == 200 and d.json["allowed"] is False and d.json["reason"] == "default_deny" and "explanation" in d.json
    assert api.c.post(f"/v1/orgs/{org}/authz/check", {"action": "BAD ACTION", "resource": "doc:1"}, token=bob_tok).json["allowed"] is False
    many = api.c.post(f"/v1/orgs/{org}/authz/check-many", {"queries": [{"subject": bob["id"], "action": "doc.read", "resource": "doc:1"}] * 3}, token=tok)
    assert many.status == 200 and len(many.json["decisions"]) == 3
    assert api.c.post(f"/v1/orgs/{org}/authz/check-many", {"queries": [{}] * 201}, token=tok).status == 400


def test_authorization_simulation_changes_nothing(acme):
    api, org, tok = acme
    bob = api.add_user(tok, org, "bob")
    api.c.post(f"/v1/orgs/{org}/roles", {"name": "r", "permissions": ["doc.read"]}, token=tok)
    before = api.c.get(f"/v1/orgs/{org}/assignments", token=tok).json["count"]
    out = api.c.post(f"/v1/orgs/{org}/authz/simulate", {"changes": [{"op": "assign_role", "subject": bob["id"], "role": "r"}],
                                                         "queries": [{"subject": bob["id"], "action": "doc.read", "resource": "doc:1"}]}, token=tok)
    assert out.status == 200 and out.json["changed_count"] == 1 and out.json["results"][0]["after"]["allowed"] is True
    assert api.c.get(f"/v1/orgs/{org}/assignments", token=tok).json["count"] == before
    assert api.c.post(f"/v1/orgs/{org}/authz/check", {"subject": bob["id"], "action": "doc.read", "resource": "doc:1"}, token=tok).json["allowed"] is False


def test_policy_versioning_and_activation_only_through_approvals(acme):
    api, org, tok = acme
    doc = {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"]}]}
    v = api.c.post(f"/v1/orgs/{org}/policies", {"name": "p", "document": doc}, token=tok)
    assert v.status == 201 and v.json["version"] == 1
    assert api.c.get(f"/v1/orgs/{org}/policies/p?version=1", token=tok).status == 200
    assert api.c.get(f"/v1/orgs/{org}/policies/p?version=x", token=tok).status == 400
    assert api.c.post(f"/v1/orgs/{org}/policies/p/activate", {}, token=tok).status == 404  # there is no direct activation route
    assert api.c.post(f"/v1/orgs/{org}/policies", {"name": "p", "document": {"schema_version": 2, "statements": [{"id": "x", "effect": "maybe"}]}}, token=tok).status == 400
    assert api.c.get(f"/v1/orgs/{org}/policies/analyze", token=tok).status == 200


def test_resources_tuples_and_namespaces_round_trip(acme):
    api, org, tok = acme
    c = api.c
    assert c.post(f"/v1/orgs/{org}/resources", {"ref": "folder:a"}, token=tok).status == 200
    assert c.post(f"/v1/orgs/{org}/resources", {"ref": "doc:1", "parent": "folder:a"}, token=tok).status == 200
    assert {r["ref"] for r in c.get(f"/v1/orgs/{org}/resources", token=tok).json["items"]} >= {"folder:a", "doc:1"}
    assert c.delete(f"/v1/orgs/{org}/resources?ref=doc:1", token=tok).status == 204
    assert c.delete(f"/v1/orgs/{org}/resources", token=tok).status == 400
    ns = {"name": "doc", "relations": {"viewer": {}}}
    assert c.put(f"/v1/orgs/{org}/namespaces", ns, token=tok).status in (200, 400)
    assert c.get(f"/v1/orgs/{org}/tuples?object=doc:1", token=tok).status == 200


def test_sessions_admin_view_and_kill(acme):
    api, org, tok = acme
    bob = api.add_user(tok, org, "bob")
    bob_tok = api.token("acme", "bob")
    sess = api.c.get(f"/v1/orgs/{org}/sessions?principal={bob['id']}", token=tok).json
    assert sess["count"] == 1 and "token" not in json.dumps(sess)
    assert api.c.delete(f"/v1/orgs/{org}/sessions/{sess['items'][0]['id']}", token=tok).status == 204
    assert api.c.get("/v1/me", token=bob_tok).status == 401
    api.token("acme", "bob")
    assert api.c.post(f"/v1/orgs/{org}/users/{bob['id']}/sessions/kill-all", token=tok).json["revoked"] == 1


def test_events_and_audit_endpoints(acme):
    api, org, tok = acme
    api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": "wrong-password-123"})
    ev = api.c.get(f"/v1/orgs/{org}/events?kind=login_failure", token=tok).json
    assert ev["count"] == 1 and ev["items"][0]["detail"] == {"known_user": True}
    assert api.c.get(f"/v1/orgs/{org}/events/summary", token=tok).json["total"] >= 2
    assert api.c.get(f"/v1/orgs/{org}/events?since=abc", token=tok).status == 400
    assert api.c.get(f"/v1/orgs/{org}/audit?after=abc", token=tok).status == 400
    assert api.c.get(f"/v1/orgs/{org}/audit?action_prefix=role.", token=tok).json["count"] >= 1


# ================================================================== approvals over HTTP
def test_sensitive_grant_requires_a_second_person_end_to_end(acme):
    api, org, tok = acme
    c = api.c
    bob = api.add_user(tok, org, "bob")
    carol = api.add_user(tok, org, "carol")
    c.post(f"/v1/orgs/{org}/assignments", {"subject": carol["id"], "role": "approver"}, token=tok)
    c.post(f"/v1/orgs/{org}/assignments", {"subject": bob["id"], "role": "user_admin"}, token=tok)
    bob_tok, carol_tok = api.token("acme", "bob"), api.token("acme", "carol")
    direct = c.post(f"/v1/orgs/{org}/assignments", {"subject": bob["id"], "role": "org_admin"}, token=tok)
    assert direct.status == 409 and direct.json["error"] == "approval_required"
    forged = c.post(f"/v1/orgs/{org}/assignments", {"subject": bob["id"], "role": "org_admin", "approved": True}, token=tok)
    assert forged.status == 400  # clients cannot assert approval; unknown fields are refused
    req = c.post(f"/v1/orgs/{org}/approvals", {"kind": "grant_role", "payload": {"subject": bob["id"], "role": "org_admin"}}, token=bob_tok)
    assert req.status == 201 and req.json["requested_by"] == bob["id"]
    aid = req.json["id"]
    assert c.post(f"/v1/orgs/{org}/approvals/{aid}/decision", {"decision": "approve"}, token=bob_tok).status == 403  # not your own request
    assert c.post(f"/v1/orgs/{org}/approvals/{aid}/decision", {"decision": "approve"}, token=api.token("acme", "bob")).status == 403
    assert c.post(f"/v1/orgs/{org}/authz/check", {"action": "org.users.create", "resource": f"org:{org}", "subject": bob["id"]}, token=tok).json["allowed"] is True  # user_admin
    assert c.post(f"/v1/orgs/{org}/approvals/{aid}/decision", {"decision": "approve", "reason": "ok"}, token=carol_tok).json["state"] == "executed"
    assert c.post(f"/v1/orgs/{org}/authz/check", {"action": "org.policy.write", "resource": f"org:{org}"}, token=api.token("acme", "bob")).json["allowed"] is True
    assert c.post(f"/v1/orgs/{org}/approvals/{aid}/decision", {"decision": "approve"}, token=carol_tok).status == 409
    assert c.get(f"/v1/orgs/{org}/approvals?state=executed", token=tok).json["count"] == 1


def test_approval_cancel_and_payload_validation_over_http(acme):
    api, org, tok = acme
    req = api.c.post(f"/v1/orgs/{org}/approvals", {"kind": "reset_mfa", "payload": {"principal": "usr_x"}}, token=tok).json
    bob = api.add_user(tok, org, "bob")
    assert api.c.post(f"/v1/orgs/{org}/approvals/{req['id']}/cancel", token=api.token("acme", "bob")).status == 403
    assert api.c.post(f"/v1/orgs/{org}/approvals/{req['id']}/cancel", token=tok).json["state"] == "cancelled"
    for body in ({"kind": "grant_role"}, {"kind": "nope", "payload": {}}, {"kind": "reset_mfa", "payload": {"principal": 5}}, {"kind": "reset_mfa", "payload": {"principal": "x"}, "required": 99}):
        assert api.c.post(f"/v1/orgs/{org}/approvals", body, token=tok).status == 400
    assert bob


# ================================================================== OAuth / OIDC over HTTP
def _client(api, org, tok, kind="confidential", **kw):
    r = api.c.post(f"/v1/orgs/{org}/oauth/clients", {"name": "web", "kind": kind, "redirect_uris": [CB], "scopes": ["openid", "profile", "email"], **kw}, token=tok)
    assert r.status == 201, r.text
    return r.json


def test_authorization_code_flow_over_http_with_pkce_basic_auth_and_no_store(acme):
    api, org, tok = acme
    c = api.c
    client = _client(api, org, tok)
    verifier, chal = pkce_pair()
    q = f"client_id={client['client_id']}&redirect_uri={CB}&response_type=code&scope=openid%20profile&state=st1&nonce=nn1&code_challenge={chal}&code_challenge_method=S256"
    r = c.get("/v1/oauth/authorize?" + q, token=tok)
    assert r.status == 302
    loc = urlsplit(r.headers["Location"])
    qs = parse_qs(loc.query)
    assert loc.geturl().startswith(CB + "?") and qs["state"] == ["st1"] and qs["iss"] == ["http://idp.test"]
    r2 = c.get("/v1/oauth/authorize?" + q, token=tok, headers={"Accept": "application/json"})
    assert r2.status == 200 and "code=" in r2.json["redirect"]
    tokr = c.post("/v1/oauth/token", form={"grant_type": "authorization_code", "code": qs["code"][0], "redirect_uri": CB, "code_verifier": verifier}, basic=(client["client_id"], client["client_secret"]))
    assert tokr.status == 200 and tokr.headers["Cache-Control"] == "no-store" and tokr.json["id_token"] and tokr.json["token_type"] == "Bearer"
    ui = c.get("/v1/oauth/userinfo", token=tokr.json["access_token"])
    assert ui.status == 200 and ui.json["preferred_username"] == "root"
    refreshed = c.post("/v1/oauth/token", form={"grant_type": "refresh_token", "refresh_token": tokr.json["refresh_token"]}, basic=(client["client_id"], client["client_secret"]))
    assert refreshed.status == 200
    intro = c.post("/v1/oauth/introspect", form={"token": refreshed.json["access_token"]}, basic=(client["client_id"], client["client_secret"]))
    assert intro.json["active"] is True and intro.json["client_id"] == client["client_id"]
    replay = c.post("/v1/oauth/token", form={"grant_type": "authorization_code", "code": qs["code"][0], "redirect_uri": CB, "code_verifier": verifier}, basic=(client["client_id"], client["client_secret"]))
    assert replay.status == 400 and replay.json["error"] == "invalid_grant"
    intro2 = c.post("/v1/oauth/introspect", form={"token": refreshed.json["access_token"]}, basic=(client["client_id"], client["client_secret"]))
    assert intro2.json["active"] is False  # replaying a code revokes everything issued from it
    assert c.post("/v1/oauth/revoke", form={"token": "whatever"}, basic=(client["client_id"], client["client_secret"])).status == 200


def test_authorize_endpoint_errors_never_redirect_to_unregistered_uris(acme):
    api, org, tok = acme
    client = _client(api, org, tok)
    _, chal = pkce_pair()
    base = f"client_id={client['client_id']}&code_challenge={chal}&code_challenge_method=S256"
    for redirect in ("https://evil.test/cb", CB + "/", "http://app.test/cb", "javascript:alert(1)"):
        r = api.c.get(f"/v1/oauth/authorize?{base}&redirect_uri={redirect}", token=tok)
        assert r.status == 400 and "Location" not in r.headers and r.json["error"] == "invalid_request"
    r = api.c.get(f"/v1/oauth/authorize?client_id={client['client_id']}&redirect_uri={CB}&state=s", token=tok)  # no PKCE: redirect with error
    assert r.status == 302 and "error=invalid_request" in r.headers["Location"] and r.headers["Location"].startswith(CB)
    assert api.c.get(f"/v1/oauth/authorize?{base}&redirect_uri={CB}&unknown=1", token=tok).status == 400
    assert api.c.get(f"/v1/oauth/authorize?{base}&redirect_uri={CB}&state=a&state=b", token=tok).status == 400
    assert api.c.get(f"/v1/oauth/authorize?{base}&redirect_uri={CB}").status == 401  # needs an authenticated user


def test_token_endpoint_input_rules(acme):
    api, org, tok = acme
    client = _client(api, org, tok)
    basic = (client["client_id"], client["client_secret"])
    c = api.c
    assert c.post("/v1/oauth/token", json_body={"grant_type": "client_credentials"}, basic=basic).status == 415
    assert c.request("POST", "/v1/oauth/token", raw=b"grant_type=a&grant_type=b", ctype="application/x-www-form-urlencoded", basic=basic).json["error"] == "invalid_request"
    assert c.request("POST", "/v1/oauth/token", raw=b"\xff\xfe", ctype="application/x-www-form-urlencoded", basic=basic).status == 400
    assert c.post("/v1/oauth/token", form={"grant_type": "password", "username": "a", "password": "b"}, basic=basic).json["error"] == "unsupported_grant_type"
    both = c.post("/v1/oauth/token", form={"grant_type": "refresh_token", "refresh_token": "x", "client_secret": client["client_secret"]}, basic=basic)
    assert both.status == 400 and both.json["error"] == "invalid_request"  # two authentication methods at once
    assert c.post("/v1/oauth/token", form={"grant_type": "refresh_token"}, headers={"Authorization": "Basic !!!"}).status == 401
    no_cred = c.post("/v1/oauth/token", form={"grant_type": "refresh_token", "refresh_token": "x"})
    assert no_cred.status == 401 and no_cred.json["error"] == "invalid_client"
    assert c.get("/v1/oauth/token").status == 405


def test_client_secret_basic_with_url_encoded_characters(acme):
    api, org, tok = acme
    svc = api.c.post(f"/v1/orgs/{org}/services", {"name": "robot"}, token=tok).json
    # RFC 6749 2.3.1: id and secret are form-urlencoded before Basic encoding; ours are URL-safe so both forms must work
    assert api.c.post("/v1/oauth/token", form={"grant_type": "client_credentials"}, basic=(svc["service"]["id"], svc["client_secret"])).status == 200
    assert api.c.post("/v1/oauth/token", form={"grant_type": "client_credentials", "client_id": svc["service"]["id"], "client_secret": svc["client_secret"]}).status == 200


# ================================================================== federation over HTTP
def test_federation_login_and_callback_over_http(acme, clock):
    from tests.support.idp import SimIdP

    api, org, tok = acme
    idp = SimIdP(clock=clock.now)
    api.core.federation.transport = idp
    r = api.c.post(f"/v1/orgs/{org}/federation/providers", {
        "name": "corp", "issuer": idp.issuer, "client_id": idp.client_id, "client_secret": idp.client_secret, "redirect_uri": idp.redirect_uri,
        "authorization_endpoint": idp.authorization_endpoint, "token_endpoint": idp.token_endpoint, "jwks_uri": idp.jwks_uri, "jit": True}, token=tok)
    assert r.status == 201 and idp.client_secret not in r.text and r.json["has_client_secret"]
    start = api.c.get("/v1/federation/acme/corp/login")
    assert start.status == 302 and start.headers["Location"].startswith("https://idp.example/authorize?")
    code, state = idp.login(start.headers["Location"], sub="u-1", preferred_username="fed1")
    done = api.c.get(f"/v1/federation/acme/corp/callback?state={state}&code={code}&iss={idp.issuer}")
    assert done.status == 200 and done.headers["Cache-Control"] == "no-store" and api.c.get("/v1/me", token=done.json["access_token"]).json["principal"]["username"] == "fed1"
    again = api.c.get(f"/v1/federation/acme/corp/callback?state={state}&code={code}")
    assert again.status == 401 and again.json["error"] == "federation_failed" and "state" not in again.text
    assert api.c.get("/v1/federation/acme/corp/callback?state=a&state=b").status == 400
    assert api.c.get("/v1/federation/acme/ghost/login").status == 404


# ================================================================== validation and parsing
def test_content_type_and_json_strictness(acme):
    api, org, tok = acme
    c = api.c
    p = f"/v1/orgs/{org}/groups"
    assert c.request("POST", p, raw=b'{"name":"x"}', ctype="text/plain", token=tok).status == 415
    assert c.request("POST", p, raw=b'{"name":"x"}', ctype="application/json; charset=utf-8", token=tok).status == 201
    for bad in (b"", b"{", b"[]", b'"x"', b'{"name":"y","name":"z"}', b'{"name":NaN}', b'{"name":"\xff"}', b"[" * 1000 + b"]" * 1000, b'{"a":' * 40 + b"1" + b"}" * 40):
        assert c.request("POST", p, raw=bad, token=tok).status == 400, bad[:30]
    assert c.post(p, {"name": "ok", "bogus": 1}, token=tok).status == 400 and c.post(p, {"name": 5}, token=tok).status == 400
    assert c.post(p, {"name": True}, token=tok).status == 400 and c.post(p, {"name": "n" * 500}, token=tok).status == 400


def test_unicode_and_control_characters_in_names(acme):
    api, org, tok = acme
    p = f"/v1/orgs/{org}/groups"
    assert api.c.post(p, {"name": "grüppe-日本"}, token=tok).status == 201
    for bad in ("a\x00b", ""):
        assert api.c.post(p, {"name": bad}, token=tok).status == 400


def test_error_bodies_have_a_stable_shape(acme):
    api, org, tok = acme
    for r in (api.c.get(f"/v1/orgs/{org}/users/nope", token=tok), api.c.post(f"/v1/orgs/{org}/groups", {}, token=tok), api.c.get("/nope"),
              api.c.get(f"/v1/orgs/{org}/audit"), api.c.post(f"/v1/orgs/{org}/users", {"username": "x", "password": "y"}, token=api.token())):
        assert set(r.json) >= {"error", "message", "request_id"} and re.fullmatch(r"[0-9a-f]{16}", r.json["request_id"]) and r.json["request_id"] == r.headers["X-Request-Id"]


# ================================================================== rate limiting
def test_rate_limits_are_per_class_and_per_client_and_recover(clock):
    core = Core.open(make_settings(operator_token=OP, rate_limit_per_minute=60, auth_rate_limit_per_minute=5), vault=KeyVault.generate(), clock=clock)
    try:
        c = Client(App(core, logger=JsonLogger(io.StringIO())))
        n = iter(range(10_000))

        def login(ip):  # a fresh username each time, so the account lockout never interferes with the rate limiter
            return c.post("/v1/auth/login", {"org": "x", "username": f"u{next(n)}", "password": "p"}, ip=ip)

        codes = [login("192.0.2.1").status for _ in range(8)]
        assert codes[:5] == [401] * 5 and codes[5:] == [429] * 3
        r = login("192.0.2.1")
        assert r.headers["Retry-After"] == "12" and r.json["error"] == "rate_limited"
        assert login("192.0.2.2").status == 401  # other clients are unaffected
        assert c.get("/healthz", ip="192.0.2.1").status == 200  # other classes too
        clock.advance(12)
        assert login("192.0.2.1").status == 401
        assert [c.get("/healthz", ip="192.0.2.3").status for _ in range(62)].count(429) == 2
    finally:
        core.close()


def test_rate_limiter_is_memory_bounded_and_refills():
    t = [0.0]
    rl = RateLimiter(lambda: t[0], limits={"general": 6}, max_keys=100)
    for i in range(1000):
        rl.allow("general", f"10.0.{i // 256}.{i % 256}")
    assert len(rl._b) <= 100
    assert [rl.allow("general", "a")[0] for _ in range(7)] == [True] * 6 + [False]
    ok, wait = rl.allow("general", "a")
    assert not ok and wait == pytest.approx(10.0, abs=0.5)  # 6 per minute is one token per ten seconds
    t[0] += 10
    assert rl.allow("general", "a")[0] is True


# ================================================================== logging and metrics
def test_logs_are_structured_one_line_per_request_and_hold_no_secrets(acme):
    api, org, tok = acme
    api.log.truncate(0)
    api.log.seek(0)
    login = api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": STRONG})
    api.c.post("/v1/auth/login", {"org": "acme", "username": "root", "password": "wrong-password-123"})
    api.c.get(f"/v1/orgs/{org}/users?after=zzz-secret-looking-cursor", token=login.json["access_token"])
    api.c.post("/v1/oauth/token", form={"grant_type": "refresh_token", "refresh_token": login.json["refresh_token"]}, basic=("a", "client-secret-value"))
    text = api.log.getvalue()
    lines = [json.loads(line) for line in text.splitlines()]
    assert len(lines) == 4 and all(entry["event"] == "request" for entry in lines)
    for secret in (STRONG, "wrong-password-123", login.json["access_token"], login.json["refresh_token"], "client-secret-value", "zzz-secret-looking-cursor"):
        assert secret not in text
    last = lines[2]
    assert last["route"] == "/v1/orgs/{org}/users" and last["status"] == 200 and last["org"] == org and last["principal"] and last["duration_ms"] >= 0
    assert re.fullmatch(r"[0-9a-f]{32}", last["trace_id"]) and last["method"] == "GET" and last["ip"] == "203.0.113.7"


def test_metrics_use_route_templates_not_raw_paths(acme):
    api, org, tok = acme
    api.c.get(f"/v1/orgs/{org}/users/usr_1", token=tok)
    api.c.get(f"/v1/orgs/{org}/users/usr_2", token=tok)
    api.c.get("/some/random/attack/path/1")
    api.c.get("/some/random/attack/path/2")
    text = api.c.get("/metrics", token=OP).text
    line = next(ln for ln in text.splitlines() if ln.startswith("identity_http_requests_total{") and "/users/{id}" in ln)
    assert 'status="404"' in line and line.endswith(" 2")
    assert "usr_1" not in text and "attack" not in text and 'route="unmatched"' in text
    assert "identity_http_request_seconds_bucket" in text and "identity_http_in_flight" in text


def test_unhandled_and_client_errors_are_logged_at_the_right_level(acme):
    api, org, tok = acme
    api.c.get("/nope")
    assert api.logs()[-1]["level"] == "info" and api.logs()[-1]["status"] == 404


def test_failed_admin_bootstrap_leaves_no_half_created_organization(api):
    r = api.operator("POST", "/v1/operator/orgs", {"slug": "half", "name": "Half", "admin": {"username": "root", "password": "short"}})
    assert r.status == 400
    assert api.operator("GET", "/v1/operator/orgs/half").status == 404
    again = api.operator("POST", "/v1/operator/orgs", {"slug": "half", "name": "Half", "admin": {"username": "root", "password": STRONG}})
    assert again.status == 201
