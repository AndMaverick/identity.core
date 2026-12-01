"""Generated negative-authorization matrix. Every tenant and operator route is derived from the live router, so a route added
later is covered automatically and must satisfy the same rules. Actors that must never get through are tried on every route."""

from __future__ import annotations

import io
import re

import pytest

from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings
from tests.test_api import OP, Api

PLACEHOLDER = re.compile(r"\{(\w+)\}")
# Routes where any authenticated member of the organisation is served (permission is decided inside, per object), or that
# are non-mutating queries. Everything else under /v1/orgs/{org} needs an explicit permission, so a user with no roles gets 403.
SELF_SCOPED = {
    ("GET", "/v1/orgs/{org}"),
    ("POST", "/v1/orgs/{org}/authz/check"),
    ("POST", "/v1/orgs/{org}/authz/check-many"),
}
# Object-level checks happen inside the service after the object is looked up, so a made-up id answers 404 instead of 403.
# Each of these has a dedicated test below that uses a real object.
OBJECT_LEVEL = {
    ("POST", "/v1/orgs/{org}/delegations"),
    ("POST", "/v1/orgs/{org}/approvals/{id}/decision"),
    ("POST", "/v1/orgs/{org}/approvals/{id}/cancel"),
}
READ_ONLY_POSTS = {
    ("POST", "/v1/orgs/{org}/authz/check"),
    ("POST", "/v1/orgs/{org}/authz/check-many"),
    ("POST", "/v1/orgs/{org}/authz/expand"),
    ("POST", "/v1/orgs/{org}/authz/simulate"),
}


@pytest.fixture(scope="module")
def world():
    clock = FakeClock()
    core = Core.open(make_settings(operator_token=OP, rate_limit_per_minute=100_000, auth_rate_limit_per_minute=100_000), vault=KeyVault.generate(), clock=clock)
    api = Api(core, io.StringIO())
    a = api.make_org("acme")["organization"]["id"]
    b = api.make_org("beta", admin="boss")["organization"]["id"]
    root = api.token("acme", "root")
    api.add_user(root, a, "plain")
    expired = api.token("acme", "plain")
    clock.advance(core.settings.access_ttl + 5)  # everything issued before this point is now expired
    root = api.token("acme", "root")
    for name in ("audit", "gone", "revoked", "idt"):
        api.add_user(root, a, name)
    users = {u["username"]: u["id"] for u in api.c.get(f"/v1/orgs/{a}/users", token=root).json["items"]}
    api.c.post(f"/v1/orgs/{a}/assignments", {"subject": users["audit"], "role": "auditor"}, token=root)
    actors = {
        "admin": root,
        "expired": expired,
        "other_tenant_admin": api.token("beta", "boss"),
        "no_role": api.token("acme", "plain"),
        "auditor": api.token("acme", "audit"),
    }
    actors["suspended"] = api.token("acme", "gone")
    api.c.post(f"/v1/orgs/{a}/users/{users['gone']}/state", {"state": "suspended"}, token=root)
    actors["logged_out"] = (lo := api.token("acme", "revoked"))
    assert api.c.post("/v1/auth/logout", token=lo).status in (200, 204)
    actors["id_token_as_bearer"] = _id_token(api, a, root, api.token("acme", "idt"))
    svc = api.c.post(f"/v1/orgs/{a}/services", {"name": "bot"}, token=root).json
    cc = api.c.post("/v1/oauth/token", form={"grant_type": "client_credentials"}, basic=(svc["service"]["id"], svc["client_secret"]))
    actors["client_without_api_scope"] = cc.json["access_token"]
    yield api, a, b, actors
    core.close()


def _id_token(api: Api, org: str, admin: str, user_token: str) -> str:
    """A genuine, correctly signed OIDC id token for a real user, obtained through the authorization code flow."""
    from urllib.parse import parse_qs, urlsplit

    from tests.support.oidc import pkce_pair

    cb = "https://app.test/cb"
    client = api.c.post(f"/v1/orgs/{org}/oauth/clients", {"name": "web", "kind": "confidential", "redirect_uris": [cb], "scopes": ["openid"]}, token=admin).json
    verifier, chal = pkce_pair()
    r = api.c.get(f"/v1/oauth/authorize?client_id={client['client_id']}&redirect_uri={cb}&response_type=code&scope=openid&code_challenge={chal}&code_challenge_method=S256", token=user_token)
    code = parse_qs(urlsplit(r.headers["Location"]).query)["code"][0]
    t = api.c.post("/v1/oauth/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": cb, "code_verifier": verifier}, basic=(client["client_id"], client["client_secret"]))
    assert t.status == 200 and t.json["id_token"].count(".") == 2
    return t.json["id_token"]


def fill(pattern: str, org: str) -> str:
    return PLACEHOLDER.sub(lambda m: org if m.group(1) == "org" else "nonexistent", pattern)


def routes(prefix: str):
    from identity_core.server import routes_admin, routes_public, routes_scim  # noqa: F401  (importing registers the routes)
    from identity_core.server.routes import REGISTRY

    return [(r.method, r.pattern) for r in REGISTRY.routes if r.pattern.startswith(prefix)]


TENANT = routes("/v1/orgs/{org}")
OPERATOR = routes("/v1/operator")


def call(api: Api, method: str, path: str, token: str | None):
    body = {} if method in ("POST", "PUT", "PATCH") else None
    return api.c.request(method, path, json_body=body, token=token)


def test_matrix_covers_the_whole_router(world):
    assert len(TENANT) >= 70 and len(OPERATOR) >= 8
    from identity_core.server.routes import REGISTRY

    assert {r.auth for r in REGISTRY.routes} == {"none", "bearer", "operator", "scim"}


@pytest.mark.parametrize("actor", ["anonymous", "garbage", "expired", "logged_out", "suspended", "id_token_as_bearer"])
@pytest.mark.parametrize(("method", "pattern"), TENANT)
def test_unauthenticated_and_invalid_credentials_never_reach_a_handler(world, actor, method, pattern):
    api, a, _, actors = world
    tok = {"anonymous": None, "garbage": "x.y.z"}.get(actor, actors.get(actor))
    r = call(api, method, fill(pattern, a), tok)
    assert r.status == 401, (actor, r.text)
    assert r.headers["WWW-Authenticate"].startswith("Bearer")
    assert r.json["error"] == "unauthenticated"


@pytest.mark.parametrize(("method", "pattern"), TENANT)
def test_client_tokens_without_api_scope_are_refused_everywhere(world, method, pattern):
    api, a, _, actors = world
    r = call(api, method, fill(pattern, a), actors["client_without_api_scope"])
    assert r.status == 403, r.text


@pytest.mark.parametrize(("method", "pattern"), TENANT)
def test_other_tenant_administrators_see_a_uniform_not_found(world, method, pattern):
    api, a, _, actors = world
    r = call(api, method, fill(pattern, a), actors["other_tenant_admin"])
    ghost = call(api, method, fill(pattern, "org_doesnotexist0000000000000"), actors["other_tenant_admin"])
    assert r.status == 404 and ghost.status == 404
    assert r.json["error"] == ghost.json["error"] and r.json["message"] == ghost.json["message"]  # no existence oracle


@pytest.mark.parametrize(("method", "pattern"), [t for t in TENANT if t not in SELF_SCOPED | OBJECT_LEVEL])
def test_users_without_roles_are_forbidden(world, method, pattern):
    api, a, _, actors = world
    r = call(api, method, fill(pattern, a), actors["no_role"])
    assert r.status == 403, (r.status, r.text)


@pytest.mark.parametrize(("method", "pattern"), [t for t in TENANT if t[0] != "GET" and t not in READ_ONLY_POSTS | OBJECT_LEVEL and "/approvals" not in t[1]])
def test_read_only_roles_cannot_mutate(world, method, pattern):
    api, a, _, actors = world
    r = call(api, method, fill(pattern, a), actors["auditor"])
    assert r.status == 403, (r.status, r.text)


@pytest.mark.parametrize(("method", "pattern"), TENANT)
def test_administrators_are_never_refused_by_the_gate_or_crash(world, method, pattern):
    api, a, _, actors = world
    if pattern.endswith("/sessions/{id}") or pattern.endswith("/kill-all"):
        pytest.skip("destructive to the shared admin session; covered in test_api")
    r = call(api, method, fill(pattern, a), actors["admin"])
    assert r.status not in (401, 403) and r.status < 500, (r.status, r.text)


@pytest.mark.parametrize(("method", "pattern"), OPERATOR)
@pytest.mark.parametrize("actor", ["anonymous", "garbage", "admin", "other_tenant_admin", "wrong_operator"])
def test_operator_routes_reject_everything_but_the_operator_secret(world, actor, method, pattern):
    api, a, _, actors = world
    tok = {"anonymous": None, "garbage": "x.y.z", "wrong_operator": "p" * 40}.get(actor, actors.get(actor))
    r = call(api, method, fill(pattern, a), tok)
    assert r.status in (401, 403), (actor, r.status, r.text)
    assert r.status == (401 if tok is None else 403) or r.status == 401


@pytest.mark.parametrize(("method", "pattern"), [t for t in OPERATOR if "housekeeping" not in t[1] and "rotate" not in t[1] and "/stage" not in t[1]])
def test_operator_secret_is_accepted_and_never_crashes(world, method, pattern):
    api, a, _, _ = world
    r = call(api, method, fill(pattern, a), OP)
    assert r.status not in (401, 403) and r.status < 500, (r.status, r.text)


def test_object_level_checks_with_real_objects(world):
    api, a, _, actors = world
    c = api.c
    req = c.post(f"/v1/orgs/{a}/approvals", {"kind": "reset_mfa", "payload": {"principal": "usr_x"}}, token=actors["admin"]).json
    for who in ("no_role", "auditor"):
        assert c.post(f"/v1/orgs/{a}/approvals/{req['id']}/decision", {"decision": "approve"}, token=actors[who]).status == 403
        assert c.post(f"/v1/orgs/{a}/approvals/{req['id']}/cancel", token=actors[who]).status == 403
    # nobody can delegate a permission they do not hold
    me = c.get("/v1/me", token=actors["no_role"]).json["principal"]["id"]
    d = {"delegatee": me, "actions": ["org.users.create"], "scope": f"org:{a}", "ttl_seconds": 600}
    assert c.post(f"/v1/orgs/{a}/delegations", d, token=actors["no_role"]).status in (400, 403)
    # delegating on someone else's behalf needs the explicit permission
    assert c.post(f"/v1/orgs/{a}/delegations", {**d, "delegator": "usr_other"}, token=actors["no_role"]).status == 403
    assert c.post(f"/v1/orgs/{a}/delegations", {**d, "delegator": "usr_other"}, token=actors["auditor"]).status == 403
    c.post(f"/v1/orgs/{a}/approvals/{req['id']}/cancel", token=actors["admin"])


def test_cross_tenant_probing_is_recorded_against_the_prober(world):
    api, a, b, actors = world
    before = api.c.get(f"/v1/orgs/{b}/events?kind=cross_tenant_attempt", token=actors["other_tenant_admin"]).json["count"]
    call(api, "GET", f"/v1/orgs/{a}/users", actors["other_tenant_admin"])
    after = api.c.get(f"/v1/orgs/{b}/events?kind=cross_tenant_attempt", token=actors["other_tenant_admin"]).json["count"]
    assert after == before + 1
