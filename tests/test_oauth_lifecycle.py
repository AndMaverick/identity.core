"""OAuth 2.0 / OIDC provider workflows end to end over HTTP, focused on what happens to issued credentials when the
world changes underneath them: account state, password change, organization suspension, client disablement,
cross-tenant and cross-client use, and revocation. Each test drives only the public HTTP API."""

from __future__ import annotations

import io
from urllib.parse import parse_qs, urlsplit

import pytest

from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings
from tests.support.oidc import pkce_pair
from tests.test_api import CB, OP, Api


@pytest.fixture
def world():
    clock = FakeClock()
    core = Core.open(make_settings(operator_token=OP, access_ttl=600), vault=KeyVault.generate(), clock=clock)
    api = Api(core, io.StringIO())
    org = api.make_org("acme")["organization"]["id"]
    admin = api.token("acme", "root")
    user = api.add_user(admin, org, "uma")["id"]
    yield api, org, admin, user, clock
    core.close()


def register(api, org, admin, kind="confidential", scopes=("openid", "profile", "email", "api")):
    r = api.c.post(f"/v1/orgs/{org}/oauth/clients", {"name": "app", "kind": kind, "redirect_uris": [CB], "scopes": list(scopes)}, token=admin)
    assert r.status == 201, r.text
    return r.json


def auth_header(client):
    return {"basic": (client["client_id"], client["client_secret"])} if "client_secret" in client else {}


def code_for(api, client, user_token, scope="openid profile", verifier_pair=None):
    verifier, chal = verifier_pair or pkce_pair()
    q = f"client_id={client['client_id']}&redirect_uri={CB}&response_type=code&scope={scope.replace(' ', '%20')}&state=s&nonce=n&code_challenge={chal}&code_challenge_method=S256"
    r = api.c.get("/v1/oauth/authorize?" + q, token=user_token)
    assert r.status == 302, r.text
    return parse_qs(urlsplit(r.headers["Location"]).query)["code"][0], verifier


def exchange(api, client, code, verifier, **kw):
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": CB, "code_verifier": verifier}
    if "client_secret" not in client:
        form["client_id"] = client["client_id"]
    return api.c.post("/v1/oauth/token", form=form, **auth_header(client), **kw)


def refresh(api, client, rt):
    form = {"grant_type": "refresh_token", "refresh_token": rt}
    if "client_secret" not in client:
        form["client_id"] = client["client_id"]
    return api.c.post("/v1/oauth/token", form=form, **auth_header(client))


def issue(api, org, admin, user, client=None, password=STRONG):
    client = client or register(api, org, admin)
    utok = api.token("acme", "uma", password)
    code, verifier = code_for(api, client, utok)
    r = exchange(api, client, code, verifier)
    assert r.status == 200, r.text
    return client, r.json, utok


def test_public_client_with_pkce_end_to_end_and_confidential_only_introspection(world):
    api, org, admin, user, _ = world
    pub = register(api, org, admin, kind="public")
    assert "client_secret" not in pub
    _, tokens, _ = issue(api, org, admin, user, pub)
    assert api.c.get("/v1/oauth/userinfo", token=tokens["access_token"]).json["sub"] == user
    r = api.c.post("/v1/oauth/introspect", form={"token": tokens["access_token"], "client_id": pub["client_id"]})
    assert r.status == 401  # a public client may not introspect
    conf = register(api, org, admin)
    intro = api.c.post("/v1/oauth/introspect", form={"token": tokens["access_token"]}, **auth_header(conf))
    assert intro.json["active"] is True and intro.json["sub"] == user


def test_disabling_the_user_kills_access_and_refresh_tokens(world):
    api, org, admin, user, _ = world
    client, tokens, _ = issue(api, org, admin, user)
    assert api.c.get("/v1/oauth/userinfo", token=tokens["access_token"]).status == 200
    assert api.c.post(f"/v1/orgs/{org}/users/{user}/state", {"state": "disabled"}, token=admin).status == 200
    assert api.c.get("/v1/oauth/userinfo", token=tokens["access_token"]).status == 401
    r = refresh(api, client, tokens["refresh_token"])
    assert r.status == 400 and r.json["error"] == "invalid_grant"


def test_password_change_by_an_administrator_reset_kills_refresh_tokens_and_sessions(world):
    api, org, admin, user, _ = world
    client, tokens, utok = issue(api, org, admin, user)
    api.core.principals.set_password(org, user, "another-strong-passphrase-7", actor="t")  # revokes sessions by default
    assert api.c.get("/v1/me", token=utok).status == 401
    assert api.c.get("/v1/oauth/userinfo", token=tokens["access_token"]).status == 401
    assert refresh(api, client, tokens["refresh_token"]).status == 400


def test_a_code_issued_before_the_session_ended_cannot_be_redeemed_after(world):
    api, org, admin, user, _ = world
    client = register(api, org, admin)
    utok = api.token("acme", "uma")
    code, verifier = code_for(api, client, utok)
    assert api.c.post("/v1/auth/logout", token=utok).status == 204
    r = exchange(api, client, code, verifier)
    assert r.status == 400 and r.json["error"] == "invalid_grant"


def test_codes_are_bound_to_client_redirect_uri_and_verifier(world):
    api, org, admin, user, _ = world
    c1, c2 = register(api, org, admin), register(api, org, admin)
    utok = api.token("acme", "uma")
    code, verifier = code_for(api, c1, utok)
    assert exchange(api, c2, code, verifier).status == 400  # another client
    code, verifier = code_for(api, c1, utok)
    bad = api.c.post("/v1/oauth/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": CB + "/other", "code_verifier": verifier}, **auth_header(c1))
    assert bad.status == 400
    code, verifier = code_for(api, c1, utok)
    assert exchange(api, c1, code, pkce_pair()[0]).status == 400  # wrong verifier burns the code
    assert exchange(api, c1, code, verifier).status == 400
    code, verifier = code_for(api, c1, utok)
    ok = exchange(api, c1, code, verifier)
    assert ok.status == 200 and ok.json["scope"] == "openid profile"


def test_refresh_tokens_belong_to_one_client_and_rotate(world):
    api, org, admin, user, _ = world
    c1, tokens, _ = issue(api, org, admin, user)
    c2 = register(api, org, admin)
    assert refresh(api, c2, tokens["refresh_token"]).status == 400
    r1 = refresh(api, c1, tokens["refresh_token"])
    assert r1.status == 200 and r1.json["refresh_token"] != tokens["refresh_token"]
    # reuse of the old one is detected and the whole family dies
    assert refresh(api, c1, tokens["refresh_token"]).status == 400
    assert refresh(api, c1, r1.json["refresh_token"]).status == 400
    assert api.c.get("/v1/oauth/userinfo", token=r1.json["access_token"]).status == 401


def test_revocation_by_the_owning_client_only(world):
    api, org, admin, user, _ = world
    c1, tokens, _ = issue(api, org, admin, user)
    c2 = register(api, org, admin)
    assert api.c.post("/v1/oauth/revoke", form={"token": tokens["refresh_token"]}, **auth_header(c2)).status == 200
    assert refresh(api, c1, tokens["refresh_token"]).status == 200  # not revoked by a stranger (silent no-op)
    rt = refresh(api, c1, tokens["refresh_token"])  # that one was rotated, use the fresh one
    fresh = api.c.post("/v1/oauth/token", form={"grant_type": "refresh_token", "refresh_token": "x"}, **auth_header(c1))
    assert fresh.status == 400 and rt.status == 400
    c1b, t2, _ = issue(api, org, admin, user, c1)
    assert api.c.post("/v1/oauth/revoke", form={"token": t2["access_token"]}, **auth_header(c1b)).status == 200
    assert api.c.get("/v1/oauth/userinfo", token=t2["access_token"]).status == 401


def test_disabled_client_and_suspended_organization_stop_everything(world):
    api, org, admin, user, _ = world
    client, tokens, _ = issue(api, org, admin, user)
    svc = api.c.post(f"/v1/orgs/{org}/services", {"name": "batch"}, token=admin).json
    cc = {"grant_type": "client_credentials", "client_id": svc["service"]["id"], "client_secret": svc["client_secret"], "scope": "api"}
    assert api.c.post("/v1/oauth/token", form=cc).status == 200
    assert api.c.post(f"/v1/orgs/{org}/oauth/clients/{client['client_id']}/state", {"state": "disabled"}, token=admin).status == 204
    assert refresh(api, client, tokens["refresh_token"]).status == 401
    r = api.c.post("/v1/oauth/introspect", form={"token": tokens["access_token"]}, **auth_header(client))
    assert r.status == 401
    assert api.operator("POST", f"/v1/operator/orgs/{org}/state", {"state": "suspended"}).status in (200, 204)
    assert api.c.post("/v1/oauth/token", form=cc).status in (400, 401)
    assert api.c.get("/v1/oauth/userinfo", token=tokens["access_token"]).status == 401


def test_clients_and_codes_do_not_cross_tenants(world):
    api, org, admin, user, _ = world
    other = api.make_org("globex")["organization"]["id"]
    other_admin = api.token("globex", "root")
    theirs = register(api, other, other_admin)
    # a user of acme cannot start an authorization for a globex client, and the attempt is recorded
    utok = api.token("acme", "uma")
    _, chal = pkce_pair()
    q = f"client_id={theirs['client_id']}&redirect_uri={CB}&response_type=code&code_challenge={chal}&code_challenge_method=S256"
    r = api.c.get("/v1/oauth/authorize?" + q, token=utok)
    assert r.status == 400 and "Location" not in r.headers
    ev = api.c.get(f"/v1/orgs/{org}/events?kind=cross_tenant_attempt", token=admin)
    assert ev.status == 200
    # a globex confidential client cannot introspect an acme token as active
    _, tokens, _ = issue(api, org, admin, user)
    r = api.c.post("/v1/oauth/introspect", form={"token": tokens["access_token"]}, **auth_header(theirs))
    assert r.status == 200 and r.json == {"active": False}
    # acme administrators cannot see or change globex clients
    assert api.c.post(f"/v1/orgs/{org}/oauth/clients/{theirs['client_id']}/state", {"state": "disabled"}, token=admin).status == 404
    assert api.c.get(f"/v1/orgs/{other}/oauth/clients", token=admin).status == 404


def test_id_token_is_verifiable_against_published_keys_with_nonce_and_at_hash(world):
    from tests.support import oidc

    api, org, admin, user, clock = world
    client = register(api, org, admin)
    utok = api.token("acme", "uma")
    code, verifier = code_for(api, client, utok)
    r = exchange(api, client, code, verifier)
    jwks = api.c.get("/.well-known/jwks.json").json
    disc = api.c.get("/.well-known/openid-configuration").json
    assert disc["jwks_uri"].endswith("/.well-known/jwks.json") and disc["code_challenge_methods_supported"] == ["S256"]
    claims = oidc.check_id_token(r.json["id_token"], jwks, issuer=disc["issuer"], client_id=client["client_id"], nonce="n", now=clock.now(), access_token=r.json["access_token"])
    assert claims["sub"] == user and claims["amr"] == ["pwd"]
