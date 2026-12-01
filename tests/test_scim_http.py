"""SCIM 2.0 provisioning end to end over the HTTP API: credential issuance by an administrator, the identity
provider's calls with that credential, and the effect on authentication and authorization. Also tenant isolation
of the SCIM surface and the shape of SCIM error documents."""

from __future__ import annotations

import io

import pytest

from identity_core.admin.provisioning import GROUP_SCHEMA, PATCH_SCHEMA, USER_SCHEMA
from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings
from tests.test_api import OP, Api

S = "/scim/v2"


@pytest.fixture
def api():
    core = Core.open(make_settings(operator_token=OP), vault=KeyVault.generate(), clock=FakeClock())
    yield Api(core, io.StringIO())
    core.close()

ERR = "urn:ietf:params:scim:api:messages:2.0:Error"
JSON = "application/scim+json"


def U(name, /, **kw):
    return {"schemas": [USER_SCHEMA], "userName": name, **kw}


def P(*ops):
    return {"schemas": [PATCH_SCHEMA], "Operations": list(ops)}


class Two:
    """Two tenants, each with an administrator and its own provisioning credential."""

    def __init__(self, api: Api):
        self.api = api
        self.a = api.make_org("acme")["organization"]["id"]
        self.b = api.make_org("globex")["organization"]["id"]
        self.admin_a = api.token("acme", "root")
        self.admin_b = api.token("globex", "root")
        self.tok_a = self._cred(self.a, self.admin_a)
        self.tok_b = self._cred(self.b, self.admin_b)

    def _cred(self, org, admin):
        r = self.api.c.post(f"/v1/orgs/{org}/provisioning/tokens", {"name": "idp"}, token=admin)
        assert r.status == 201, r.text
        return r.json["token"]

    def req(self, method, path, body=None, *, token=None, **kw):
        return self.api.c.request(method, S + path, json_body=body, token=token or self.tok_a, **kw)


@pytest.fixture
def two(api):
    return Two(api)


def activate(api, two, uid):
    """SCIM creates users pending (no credential). An administrator sets a password and activates the account."""
    api.core.principals.set_password(two.a, uid, STRONG, actor="t", revoke_sessions=False)
    r = api.c.post(f"/v1/orgs/{two.a}/users/{uid}/state", {"state": "active"}, token=two.admin_a)
    assert r.status == 200, r.text


def is_error(r, status, scim_type=None):
    assert r.status == status, r.text
    assert r.headers["Content-Type"].startswith(JSON)
    assert r.json["schemas"] == [ERR] and r.json["status"] == str(status)
    if scim_type:
        assert r.json["scimType"] == scim_type


def test_discovery_endpoints_describe_exactly_what_is_supported(two):
    spc = two.req("GET", "/ServiceProviderConfig")
    assert spc.status == 200 and spc.headers["Content-Type"].startswith(JSON)
    j = spc.json
    assert j["patch"]["supported"] and j["etag"]["supported"] and j["filter"]["supported"]
    assert not j["bulk"]["supported"] and not j["sort"]["supported"] and not j["changePassword"]["supported"]
    assert {r["name"] for r in two.req("GET", "/ResourceTypes").json["Resources"]} == {"User", "Group"}
    assert len(two.req("GET", "/Schemas").json["Resources"]) == 2


def test_user_lifecycle_create_get_replace_patch_deactivate_delete(two):
    r = two.req("POST", "/Users", U("jdoe", name={"givenName": "Jane", "familyName": "Doe"}, emails=[{"value": "jdoe@acme.test", "primary": True}], externalId="ext-1"))
    assert r.status == 201 and r.headers["ETag"] and r.headers["Location"].endswith("/scim/v2/Users/" + r.json["id"])
    uid, etag = r.json["id"], r.headers["ETag"]
    assert r.json["userName"] == "jdoe" and r.json["externalId"] == "ext-1"
    assert "password" not in r.json
    assert two.req("GET", f"/Users/{uid}").json["userName"] == "jdoe"
    # listing and filtering
    lst = two.req("GET", '/Users?filter=userName eq "jdoe"')
    assert lst.json["totalResults"] == 1 and lst.json["Resources"][0]["id"] == uid
    assert two.req("GET", '/Users?filter=userName eq "nobody"').json["totalResults"] == 0
    # stale If-Match is refused; the current one is accepted
    stale = two.req("PATCH", f"/Users/{uid}", P({"op": "replace", "path": "displayName", "value": "J"}), headers={"If-Match": 'W/"0"'})
    is_error(stale, 412)
    ok = two.req("PATCH", f"/Users/{uid}", P({"op": "replace", "path": "displayName", "value": "Jane D"}), headers={"If-Match": etag})
    assert ok.status == 200 and ok.json["displayName"] == "Jane D" and ok.headers["ETag"] != etag
    put = two.req("PUT", f"/Users/{uid}", U("jdoe", displayName="Jane Doe"), headers={"If-Match": ok.headers["ETag"]})
    assert put.status == 200 and put.json["displayName"] == "Jane Doe"
    # userName is immutable
    is_error(two.req("PUT", f"/Users/{uid}", U("renamed")), 400, "mutability")
    # deactivate then delete
    off = two.req("PATCH", f"/Users/{uid}", P({"op": "replace", "path": "active", "value": False}))
    assert off.json["active"] is False
    assert two.req("DELETE", f"/Users/{uid}").status == 204
    is_error(two.req("GET", f"/Users/{uid}"), 404)
    is_error(two.req("DELETE", f"/Users/{uid}"), 404)


def test_duplicate_username_is_a_uniqueness_conflict(two):
    assert two.req("POST", "/Users", U("dup")).status == 201
    is_error(two.req("POST", "/Users", U("DUP")), 409, "uniqueness")


def test_deprovisioning_over_scim_ends_the_users_access_immediately(two, api):
    r = two.req("POST", "/Users", U("carol", emails=[{"value": "carol@acme.test", "primary": True}]))
    uid = r.json["id"]
    # give the provisioned user a password through the administrator, then sign in
    activate(api, two, uid)
    tok = api.token("acme", "carol")
    assert api.c.get("/v1/me", token=tok).status == 200
    off = two.req("PATCH", f"/Users/{uid}", P({"op": "replace", "path": "active", "value": False}))
    assert off.status == 200 and off.json["active"] is False
    assert api.c.get("/v1/me", token=tok).status == 401  # the access token died with the account state
    bad = api.c.post("/v1/auth/login", {"org": "acme", "username": "carol", "password": STRONG})
    assert bad.status == 401
    # reactivation is possible, and it does not resurrect the old token
    assert two.req("PATCH", f"/Users/{uid}", P({"op": "replace", "path": "active", "value": True})).json["active"] is True
    assert api.c.get("/v1/me", token=tok).status == 401


def test_scim_delete_revokes_sessions_and_tombstones(two, api):
    uid = two.req("POST", "/Users", U("dave")).json["id"]
    activate(api, two, uid)
    tok = api.token("acme", "dave")
    assert two.req("DELETE", f"/Users/{uid}").status == 204
    assert api.c.get("/v1/me", token=tok).status == 401
    assert api.c.post("/v1/auth/login", {"org": "acme", "username": "dave", "password": STRONG}).status == 401
    # the name can be provisioned again as a new account
    assert two.req("POST", "/Users", U("dave")).json["id"] != uid


def test_group_lifecycle_membership_and_effect_on_authorization(two, api):
    uid = two.req("POST", "/Users", U("erin")).json["id"]
    activate(api, two, uid)
    role = api.c.post(f"/v1/orgs/{two.a}/roles", {"name": "reader", "permissions": ["doc.read"]}, token=two.admin_a).json
    g = two.req("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "readers", "members": [{"value": uid}]})
    assert g.status == 201 and g.json["members"][0]["value"] == uid
    gid = g.json["id"]
    assert api.c.post(f"/v1/orgs/{two.a}/assignments", {"subject": gid, "role": role["id"]}, token=two.admin_a).status == 201
    chk = {"subject": uid, "action": "doc.read", "resource": "doc:1"}
    assert api.c.post(f"/v1/orgs/{two.a}/authz/check", chk, token=two.admin_a).json["allowed"] is True
    # removing the member through PATCH takes the permission away
    two.req("PATCH", f"/Groups/{gid}", P({"op": "remove", "path": f'members[value eq "{uid}"]'}))
    assert two.req("GET", f"/Groups/{gid}").json.get("members", []) == []
    assert api.c.post(f"/v1/orgs/{two.a}/authz/check", chk, token=two.admin_a).json["allowed"] is False
    # adding again, then PUT with an empty member list
    two.req("PATCH", f"/Groups/{gid}", P({"op": "add", "path": "members", "value": [{"value": uid}]}))
    assert api.c.post(f"/v1/orgs/{two.a}/authz/check", chk, token=two.admin_a).json["allowed"] is True
    two.req("PUT", f"/Groups/{gid}", {"schemas": [GROUP_SCHEMA], "displayName": "readers", "members": []})
    assert api.c.post(f"/v1/orgs/{two.a}/authz/check", chk, token=two.admin_a).json["allowed"] is False
    assert two.req("GET", '/Groups?filter=displayName eq "readers"').json["totalResults"] == 1
    assert two.req("DELETE", f"/Groups/{gid}").status == 204
    is_error(two.req("GET", f"/Groups/{gid}"), 404)


def test_pagination(two):
    for i in range(7):
        assert two.req("POST", "/Users", U(f"u{i}")).status == 201
    page = two.req("GET", "/Users?startIndex=3&count=2").json
    assert page["totalResults"] == 8 and page["startIndex"] == 3 and page["itemsPerPage"] == 2 and len(page["Resources"]) == 2
    assert two.req("GET", "/Users?count=0").json["itemsPerPage"] == 0
    is_error(two.req("GET", "/Users?startIndex=abc"), 400)


# ------------------------------------------------------------------------------------------ tenant isolation
def test_credentials_are_confined_to_their_own_organization(two):
    mine = two.req("POST", "/Users", U("alice")).json["id"]
    theirs = two.req("POST", "/Users", U("alice"), token=two.tok_b)  # same name in another tenant is fine
    assert theirs.status == 201
    other = theirs.json["id"]
    for method, path, body in (("GET", f"/Users/{other}", None), ("PUT", f"/Users/{other}", U("alice")),
                               ("PATCH", f"/Users/{other}", P({"op": "replace", "path": "active", "value": False})),
                               ("DELETE", f"/Users/{other}", None)):
        is_error(two.req(method, path, body), 404)
    assert two.req("GET", f"/Users/{mine}", token=two.tok_b).status == 404
    # nothing leaks through listing or filtering either
    ids = {u["id"] for u in two.req("GET", "/Users").json["Resources"]}
    assert mine in ids and other not in ids
    assert two.req("GET", '/Users?filter=userName eq "alice"').json["totalResults"] == 1
    # the other tenant's user is untouched
    assert two.req("GET", f"/Users/{other}", token=two.tok_b).json["active"] is not None


def test_group_membership_cannot_reach_across_tenants(two):
    foreign = two.req("POST", "/Users", U("mallory"), token=two.tok_b).json["id"]
    gid = two.req("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "staff"}).json["id"]
    r = two.req("PATCH", f"/Groups/{gid}", P({"op": "add", "path": "members", "value": [{"value": foreign}]}))
    assert r.status in (400, 404, 409), r.text
    assert two.req("GET", f"/Groups/{gid}").json.get("members", []) == []
    r2 = two.req("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "staff2", "members": [{"value": foreign}]})
    assert r2.status in (400, 404, 409), r2.text
    gb = two.req("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "b-only"}, token=two.tok_b).json["id"]
    is_error(two.req("GET", f"/Groups/{gb}"), 404)
    is_error(two.req("DELETE", f"/Groups/{gb}"), 404)


def test_a_user_in_one_tenant_cannot_be_made_a_member_of_a_group_by_id_guessing(two, api):
    uid = two.req("POST", "/Users", U("zoe")).json["id"]
    gb = two.req("POST", "/Groups", {"schemas": [GROUP_SCHEMA], "displayName": "b"}, token=two.tok_b).json["id"]
    r = two.req("PATCH", f"/Groups/{gb}", P({"op": "add", "path": "members", "value": [{"value": uid}]}), token=two.tok_b)
    assert r.status in (400, 404, 409), r.text
    row = api.core.db.all("SELECT * FROM group_members WHERE group_id=?", (gb,))
    assert row == []


# ------------------------------------------------------------------------------------------ credentials
def test_credential_failures_are_uniform_and_use_scim_error_documents(two, api):
    r0 = api.c.request("GET", S + "/Users")
    is_error(r0, 401)
    assert "Bearer" in r0.headers.get("WWW-Authenticate", "")
    for tok in ("prv_nope.secret", "garbage", two.tok_a + "x", two.tok_a.split(".")[0] + ".wrong"):
        r = two.req("GET", "/Users", token=tok)
        is_error(r, 401)
    # an administrator's access token and a SCIM credential are not interchangeable
    is_error(two.req("GET", "/Users", token=two.admin_a), 401)
    assert api.c.get("/v1/me", token=two.tok_a).status == 401
    assert api.c.get(f"/v1/orgs/{two.a}/users", token=two.tok_a).status == 401
    # a wrong secret for a real credential id is recorded as a security event
    ev = api.c.get(f"/v1/orgs/{two.a}/events?type=provisioning_denied", token=two.admin_a)
    assert ev.status == 200 and ev.json["count"] >= 1


def test_revoked_credential_stops_working_and_other_credentials_do_not(two, api):
    second = api.c.post(f"/v1/orgs/{two.a}/provisioning/tokens", {"name": "second"}, token=two.admin_a).json
    assert two.req("GET", "/Users", token=second["token"]).status == 200
    first_id = two.tok_a.split(".")[0]
    assert api.c.delete(f"/v1/orgs/{two.a}/provisioning/tokens/{first_id}", token=two.admin_a).status == 204
    is_error(two.req("GET", "/Users"), 401)
    assert two.req("GET", "/Users", token=second["token"]).status == 200
    # a credential of another organization cannot be revoked by this administrator
    other_id = two.tok_b.split(".")[0]
    assert api.c.delete(f"/v1/orgs/{two.a}/provisioning/tokens/{other_id}", token=two.admin_a).status == 404
    assert two.req("GET", "/Users", token=two.tok_b).status == 200


def test_suspended_organization_rejects_its_credential(two, api):
    assert api.operator("POST", f"/v1/operator/orgs/{two.a}/state", {"state": "suspended"}).status == 200
    is_error(two.req("GET", "/Users"), 401)
    assert two.req("GET", "/Users", token=two.tok_b).status == 200


def test_unsupported_features_are_refused_not_ignored(two):
    is_error(two.req("GET", "/Users?attributes=userName"), 400)
    is_error(two.req("GET", "/Users?sortBy=userName"), 400)
    is_error(two.req("GET", '/Users?filter=userName gt "a"'), 400, "invalidFilter")
    is_error(two.req("GET", "/Users?filter=((("), 400, "invalidFilter")
    assert two.req("POST", "/Bulk", {}).status == 404


def test_body_rules_on_the_scim_surface(two):
    is_error(two.req("POST", "/Users", {"userName": "x"}), 400)  # schemas are required
    is_error(two.req("POST", "/Users", {"schemas": ["urn:wrong"], "userName": "x"}), 400)
    is_error(two.req("POST", "/Users", U("x" * 500)), 400)
    is_error(two.req("POST", "/Users", [1, 2]), 400)
    r = two.api.c.request("POST", S + "/Users", raw=b"{not json", token=two.tok_a, ctype=JSON)
    is_error(r, 400)
    r = two.api.c.request("POST", S + "/Users", raw=b"{}", token=two.tok_a, ctype="text/plain")
    assert r.status in (400, 415)
    too_many = P(*[{"op": "replace", "path": "displayName", "value": "x"}] * 101)
    uid = two.req("POST", "/Users", U("many")).json["id"]
    is_error(two.req("PATCH", f"/Users/{uid}", too_many), 400)
    is_error(two.req("PATCH", f"/Users/{uid}", P({"op": "replace", "path": "userName", "value": "other"})), 400)
    is_error(two.req("PATCH", f"/Users/{uid}", P({"op": "nonsense", "path": "displayName", "value": "x"})), 400)


def test_provisioned_state_is_audited_under_the_credential_identity(two, api):
    two.req("POST", "/Users", U("audited"))
    rows = api.c.get(f"/v1/orgs/{two.a}/audit", token=two.admin_a).json["items"]
    cred_id = two.tok_a.split(".")[0]
    assert any(r["actor"] == f"scim:{cred_id}" for r in rows)
    assert api.c.get(f"/v1/orgs/{two.a}/audit/verify", token=two.admin_a).json["ok"] is True
