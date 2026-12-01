"""SCIM 2.0 provisioning: credentials, users, groups, filters, patch semantics, isolation, and error documents."""

from __future__ import annotations

import pytest

from identity_core.admin.provisioning import (
    GROUP_SCHEMA,
    PATCH_SCHEMA,
    USER_FILTERS,
    USER_SCHEMA,
    ScimError,
    parse_filter,
)
from identity_core.errors import AuthenticationError, NotFound, StateError, TokenError, ValidationError
from tests.conftest import STRONG
from tests.support.idp import SimIdP

BASE = "https://id.example/scim/v2"


def U(user_name="jdoe", /, **kw) -> dict:
    return {"schemas": [USER_SCHEMA], "userName": user_name, **kw}


def G(group_name="eng", /, **kw) -> dict:
    return {"schemas": [GROUP_SCHEMA], "displayName": group_name, **kw}


def P(*ops) -> dict:
    return {"schemas": [PATCH_SCHEMA], "Operations": list(ops)}


class Env:
    def __init__(self, core, world):
        self.core, self.w, self.a, self.b = core, world, world.a, world.b
        self.s = core.scim
        self.tok = self.s.create_token(self.a, "okta", actor="t")
        self.auth = self.s.authenticate(self.tok["token"])
        self.act = f"scim:{self.tok['id']}"

    def create(self, user_name="jdoe", /, provider=None, **kw):
        return self.s.user_create(self.a, U(user_name, **kw), provider=provider, actor=self.act, base=BASE)

    def patch(self, uid, *ops, **kw):
        return self.s.user_patch(self.a, uid, P(*ops), actor=self.act, base=BASE, **kw)

    def gcreate(self, name="eng", **kw):
        return self.s.group_create(self.a, G(name, **kw), actor=self.act, base=BASE)


@pytest.fixture
def env(core, world):
    return Env(core, world)


def err(fn, *a, **kw) -> ScimError:
    with pytest.raises(ScimError) as ei:
        fn(*a, **kw)
    return ei.value


# ================================================================== credentials
def test_credentials_authenticate_and_are_org_scoped(env, core):
    assert env.auth == {"org_id": env.a, "token_id": env.tok["id"], "provider": None}
    other = core.scim.create_token(env.b, "other", actor="t")
    assert core.scim.authenticate(other["token"])["org_id"] == env.b
    listing = core.scim.list_tokens(env.a)
    assert len(listing) == 1 and "token" not in listing[0] and listing[0]["last_used_at"] == core.clock.now()
    raw = env.tok["token"].split(".")[1]
    assert raw not in str([dict(r) for r in core.db.all("SELECT * FROM provisioning_tokens")])


@pytest.mark.parametrize("mut", [lambda t: t[:-1], lambda t: t + "x", lambda t: t.split(".")[0], lambda t: "prv_x." + t.split(".")[1],
                                 lambda t: "", lambda t: None, lambda t: 5, lambda t: "." * 3, lambda t: t * 30])
def test_bad_credentials_are_rejected_uniformly(env, mut):
    with pytest.raises(AuthenticationError) as e:
        env.s.authenticate(mut(env.tok["token"]))
    assert str(e.value) == "invalid provisioning credential"


def test_revoked_credential_and_wrong_secret_for_real_id_are_security_events(env, core):
    with pytest.raises(AuthenticationError):
        env.s.authenticate(env.tok["id"] + ".wrong")
    env.s.revoke_token(env.a, env.tok["id"], actor="t")
    with pytest.raises(AuthenticationError):
        env.s.authenticate(env.tok["token"])
    ev = core.events.query(env.a, kind="provisioning_denied")
    assert len(ev) == 2 and ev[0]["detail"]["prv"] == env.tok["id"]
    with pytest.raises(NotFound):
        env.s.revoke_token(env.a, env.tok["id"], actor="t")
    with pytest.raises(NotFound):
        env.s.revoke_token(env.b, env.tok["id"], actor="t")


def test_suspended_org_credential_is_dead(env, core):
    core.orgs.set_state(env.a, "suspended")
    with pytest.raises(AuthenticationError):
        env.s.authenticate(env.tok["token"])


def test_credential_limits_and_provider_binding_validation(env, core):
    with pytest.raises(NotFound):
        env.s.create_token(env.a, "x", provider="ghost", actor="t")
    with pytest.raises(ValidationError):
        env.s.create_token(env.a, "", actor="t")
    for i in range(9):
        env.s.create_token(env.a, f"t{i}", actor="t")
    with pytest.raises(StateError):
        env.s.create_token(env.a, "one-too-many", actor="t")
    with pytest.raises(NotFound):
        env.s.create_token("org_nope", "x", actor="t")


def test_discovery_documents_are_truthful(env):
    spc = env.s.service_provider_config()
    assert spc["patch"]["supported"] and not spc["bulk"]["supported"] and not spc["sort"]["supported"] and not spc["changePassword"]["supported"]
    assert spc["filter"]["maxResults"] == 200 and spc["etag"]["supported"]
    assert {r["id"] for r in env.s.resource_types()["Resources"]} == {"User", "Group"}
    assert {s["id"] for s in env.s.schemas()["Resources"]} == {USER_SCHEMA, GROUP_SCHEMA}


# ================================================================== users
def test_create_user_with_full_attributes(env, core):
    doc = env.create("jdoe", externalId="ext-1", emails=[{"value": "x@corp.test", "primary": False}, {"value": "j@corp.test", "primary": True}],
                     name={"givenName": "Jane", "familyName": "Doe"})
    assert doc["userName"] == "jdoe" and doc["externalId"] == "ext-1" and doc["emails"] == [{"value": "j@corp.test", "type": "work", "primary": True}]
    assert doc["displayName"] == "Jane Doe" and doc["active"] is True and doc["meta"]["location"] == f"{BASE}/Users/{doc['id']}"
    assert doc["meta"]["version"].startswith('W/"') and doc["meta"]["created"].endswith("Z")
    row = core.principals.get(env.a, doc["id"])
    assert row["state"] == "pending" and not row["has_password"]  # unbound credential: awaiting invitation
    assert core.outbox.pending() == 1
    assert any(e["action"] == "principal.create.user" and e["actor"] == env.act for e in core.audit.query(env.a, limit=50))


def test_user_create_validation(env):
    cases = [
        ({"userName": "x"}, "invalidSyntax"), ({"schemas": ["wrong"], "userName": "x"}, "invalidSyntax"), (None, "invalidSyntax"), ([], "invalidSyntax"),
        (U(""), "invalidValue"), (U("bad name"), "invalidValue"), (U(None), "invalidValue"), (U("x" * 200), "invalidValue"),
        (U("ok", externalId=""), "invalidValue"), (U("ok", externalId=5), "invalidValue"), (U("ok", active="yes"), "invalidValue"),
        (U("ok", emails="a@b.c"), "invalidValue"), (U("ok", emails=[{"value": "no-at"}]), "invalidValue"), (U("ok", emails=[5]), "invalidValue"),
        (U("ok", emails=[{"value": "a@b.c"}] * 21), "invalidValue"),
    ]
    for body, typ in cases:
        e = err(env.s.user_create, env.a, body, provider=None, actor=env.act)
        assert e.status == 400 and e.scim_type == typ, (body, e.scim_type)
    assert env.s.users_list(env.a)["totalResults"] == 0


def test_uniqueness_is_reported_in_scim_terms(env):
    env.create("jdoe", externalId="e1")
    for name, ext in (("jdoe", None), ("JDOE", None), ("other", "e1")):
        e = err(env.s.user_create, env.a, U(name, **({"externalId": ext} if ext else {})), provider=None, actor=env.act)
        assert e.status == 409 and e.scim_type == "uniqueness"


def test_bound_credential_links_the_external_id_and_activates_immediately(env, core):
    idp = SimIdP(clock=core.clock.now)
    core.federation.transport = idp
    core.federation.register_provider(env.a, "corp", issuer=idp.issuer, client_id=idp.client_id, client_secret=idp.client_secret, redirect_uri=idp.redirect_uri,
                                      authorization_endpoint=idp.authorization_endpoint, token_endpoint=idp.token_endpoint, jwks_uri=idp.jwks_uri, actor="t")
    tok = core.scim.create_token(env.a, "bound", provider="corp", actor="t")
    auth = core.scim.authenticate(tok["token"])
    assert auth["provider"] == "corp"
    doc = core.scim.user_create(env.a, U("kim", externalId="idp-kim"), provider=auth["provider"], actor="scim:x", base=BASE)
    assert core.principals.get(env.a, doc["id"])["state"] == "active" and doc["active"]
    assert core.federation.links(env.a) == [{"provider": "corp", "subject": "idp-kim", "principal_id": doc["id"], "created_at": core.clock.now()}]
    assert core.outbox.pending() == 0
    out = core.federation.callback  # the provisioned user can sign in through the provider by subject == externalId
    b = core.federation.begin("acme", "corp")
    code, state = idp.login(b["authorization_url"], sub="idp-kim")
    assert out("acme", "corp", state=state, code=code)["principal_id"] == doc["id"]
    assert core.federation.links(env.a)[0]["principal_id"] == doc["id"] and len(core.principals.list(env.a)) == 1


def test_create_inactive_and_deactivate_reactivate_cycle(env, core):
    d = env.create("kim", active=False)
    assert d["active"] is False and core.principals.get(env.a, d["id"])["state"] == "disabled"
    assert core.outbox.pending() == 0  # no invitation for an account provisioned inactive
    # a never-credentialed disabled account cannot be activated: it must be invited, not silently enabled
    e = err(env.patch, d["id"], {"op": "replace", "path": "active", "value": True})
    assert e.status == 409 and e.scim_type == "mutability"
    d2 = env.create("lee", externalId="e2")
    d2 = env.patch(d2["id"], {"op": "replace", "path": "active", "value": False})
    assert d2["active"] is False
    core.principals.set_password(env.a, d2["id"], STRONG, actor="t", revoke_sessions=False)
    assert env.patch(d2["id"], {"op": "replace", "path": "active", "value": True})["active"] is True


def test_deactivation_kills_sessions_and_tokens(env, core, world):
    u = world.user(env.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    env.patch(u["id"], {"op": "replace", "path": "active", "value": False})
    with pytest.raises(TokenError):
        core.tokens.verify_access(ts.access_token)
    with pytest.raises(TokenError):
        core.auth.refresh(ts.refresh_token)


def test_administrative_suspension_cannot_be_lifted_by_the_idp(env, core, world):
    u = world.user(env.a, "alice")
    core.principals.transition(env.a, u["id"], "suspended", actor="secops", reason="compromise")
    e = err(env.patch, u["id"], {"op": "replace", "path": "active", "value": True})
    assert e.status == 409 and core.principals.get(env.a, u["id"])["state"] == "suspended"
    assert env.s.user_get(env.a, u["id"])["active"] is False
    assert env.patch(u["id"], {"op": "replace", "path": "active", "value": False})["active"] is False  # deactivating a suspended account is fine
    assert core.principals.get(env.a, u["id"])["state"] == "disabled"


def test_get_list_filter_and_paging(env):
    ids = [env.create(f"user{i:02d}", externalId=f"e{i}", emails=[{"value": f"user{i:02d}@corp.test"}])["id"] for i in range(7)]
    env.patch(ids[3], {"op": "replace", "path": "active", "value": False})
    allr = env.s.users_list(env.a, base=BASE)
    assert allr["totalResults"] == 7 and allr["itemsPerPage"] == 7 and allr["startIndex"] == 1 and allr["schemas"][0].endswith("ListResponse")
    page = env.s.users_list(env.a, start_index=3, count=2)
    assert [r["userName"] for r in page["Resources"]] == ["user02", "user03"] and page["totalResults"] == 7 and page["startIndex"] == 3
    assert env.s.users_list(env.a, count=0)["Resources"] == [] and env.s.users_list(env.a, start_index=99)["Resources"] == []
    assert env.s.users_list(env.a, count=10**6)["itemsPerPage"] == 7
    q = lambda f: [r["userName"] for r in env.s.users_list(env.a, filter=f)["Resources"]]  # noqa: E731
    assert q('userName eq "USER05"') == ["user05"] and q('externalId eq "e1"') == ["user01"] and q('emails.value eq "USER02@corp.test"') == ["user02"]
    assert q('userName sw "user0"') == [f"user0{i}" for i in range(7)] and q('userName co "r06"') == ["user06"] and q("active eq false") == ["user03"]
    assert q('userName sw "user0" and active eq true and externalId pr') == [f"user0{i}" for i in (0, 1, 2, 4, 5, 6)]
    assert q('displayName ne "user00"') != [] and "user00" not in q('displayName ne "user00"') and q("emails pr") and q('id eq "' + ids[1] + '"') == ["user01"]
    assert env.s.user_get(env.a, ids[2], base=BASE)["userName"] == "user02"


@pytest.mark.parametrize("flt", [
    "userName", "userName eq", "userName eq user", 'userName gt "a"', 'password eq "x"', 'userName eq "a" or userName eq "b"', 'not (userName eq "a")',
    'emails[type eq "work"] pr', 'userName eq "a"; DROP TABLE principals', 'userName eq "a\\"', "x" * 600, 'a eq "1" and ' * 6 + 'userName eq "x"',
    "active co true", 'userName pr "x"', 5,
])
def test_invalid_filters_are_rejected_with_scim_types(env, flt):
    e = err(env.s.users_list, env.a, filter=flt)
    assert e.status == 400 and e.scim_type in ("invalidFilter", "tooMany")


def test_filter_values_cannot_inject_sql_or_wildcards(env):
    env.create("alpha")
    env.create("be_ta")
    assert [r["userName"] for r in env.s.users_list(env.a, filter='userName eq "x\' OR \'1\'=\'1"')["Resources"]] == []
    assert [r["userName"] for r in env.s.users_list(env.a, filter='userName co "%"')["Resources"]] == []  # % is literal, not a wildcard
    assert [r["userName"] for r in env.s.users_list(env.a, filter='userName co "e_t"')["Resources"]] == ["be_ta"]
    assert [r["userName"] for r in env.s.users_list(env.a, filter='userName co "a_p"')["Resources"]] == []  # _ is literal, not "any character"
    assert [r["userName"] for r in env.s.users_list(env.a, filter='userName co "_lph_"')["Resources"]] == []
    sql, params = parse_filter('userName eq "a" and externalId pr', USER_FILTERS)
    assert '"a"' not in sql and "'a'" not in sql and params == ["a"]


@pytest.mark.parametrize("kw", [{"start_index": "abc"}, {"count": "x"}, {"start_index": [1]}])
def test_paging_parameters_are_validated(env, kw):
    assert err(env.s.users_list, env.a, **kw).scim_type == "invalidValue"


def test_replace_updates_mutable_attributes_and_rejects_immutable_changes(env):
    d = env.create("jdoe", externalId="e1")
    out = env.s.user_replace(env.a, d["id"], U("JDoe", externalId="e1", displayName="J. Doe", emails=[{"value": "new@corp.test"}], active=True),
                             actor=env.act, base=BASE)
    assert out["displayName"] == "J. Doe" and out["emails"][0]["value"] == "new@corp.test" and out["userName"] == "jdoe"
    for body in (U("other"), U("jdoe", externalId="changed")):
        e = err(env.s.user_replace, env.a, d["id"], body, actor=env.act)
        assert e.status == 400 and e.scim_type == "mutability"
    assert env.s.user_get(env.a, d["id"])["displayName"] == "J. Doe"  # failed replace changed nothing
    kept = env.s.user_replace(env.a, d["id"], U("jdoe"), actor=env.act)  # omitted attributes are unchanged
    assert kept["externalId"] == "e1" and kept["displayName"] == "J. Doe"


def test_patch_operations(env):
    d = env.create("jdoe", externalId="e1", emails=[{"value": "a@corp.test"}])
    out = env.patch(d["id"], {"op": "Replace", "path": "displayName", "value": "Jane"}, {"op": "add", "path": "emails", "value": [{"value": "b@corp.test", "primary": True}]})
    assert out["displayName"] == "Jane" and out["emails"][0]["value"] == "b@corp.test"
    out = env.patch(d["id"], {"op": "replace", "value": {"name": {"givenName": "Jane", "familyName": "Roe"}, "active": True}})
    assert out["displayName"] == "Jane Roe"
    out = env.patch(d["id"], {"op": "replace", "path": "name.formatted", "value": "J R"}, {"op": "replace", "path": 'emails[type eq "work"].value', "value": "c@corp.test"})
    assert out["displayName"] == "J R" and out["emails"][0]["value"] == "c@corp.test"
    out = env.patch(d["id"], {"op": "replace", "path": f"{USER_SCHEMA}:displayName", "value": "Schema Prefixed"})
    assert out["displayName"] == "Schema Prefixed"
    out = env.patch(d["id"], {"op": "remove", "path": "displayName"})
    assert out["displayName"] == "jdoe"


@pytest.mark.parametrize("op,typ", [
    ({"op": "replace", "path": "userName", "value": "other"}, "mutability"), ({"op": "replace", "path": "externalId", "value": "x"}, "mutability"),
    ({"op": "remove", "path": "userName"}, "mutability"), ({"op": "remove", "path": "emails"}, "mutability"),
    ({"op": "replace", "path": "password", "value": "x"}, "invalidPath"), ({"op": "replace", "path": "roles", "value": []}, "invalidPath"),
    ({"op": "replace", "path": "active", "value": "false"}, "invalidValue"), ({"op": "replace", "path": "displayName", "value": 5}, "invalidValue"),
    ({"op": "replace", "path": "emails", "value": [{"value": "bad"}]}, "invalidValue"), ({"op": "remove"}, "noTarget"),
    ({"op": "move", "path": "active"}, "invalidSyntax"), ({"path": "active"}, "invalidSyntax"), ({"op": "replace", "value": "x"}, "invalidValue"),
    ({"op": "replace", "path": 5, "value": 1}, "invalidPath"),
])
def test_patch_errors(env, op, typ):
    d = env.create("jdoe", externalId="e1", emails=[{"value": "a@corp.test"}])
    e = err(env.patch, d["id"], op)
    assert e.status in (400, 409) and e.scim_type == typ, (op, e.scim_type)
    assert env.s.user_get(env.a, d["id"])["displayName"] == "jdoe"


def test_patch_is_atomic_all_operations_or_none(env):
    d = env.create("jdoe")
    e = err(env.patch, d["id"], {"op": "replace", "path": "displayName", "value": "Changed"}, {"op": "replace", "path": "userName", "value": "nope"})
    assert e.scim_type == "mutability" and env.s.user_get(env.a, d["id"])["displayName"] == "jdoe"
    assert err(env.s.user_patch, env.a, d["id"], P(), actor=env.act).scim_type == "invalidSyntax"
    assert err(env.s.user_patch, env.a, d["id"], P(*[{"op": "add", "path": "displayName", "value": "x"}] * 101), actor=env.act).scim_type == "invalidSyntax"
    assert err(env.s.user_patch, env.a, d["id"], {"schemas": [PATCH_SCHEMA]}, actor=env.act).scim_type == "invalidSyntax"


def test_etags_and_if_match(env):
    d = env.create("jdoe")
    v1 = d["meta"]["version"]
    out = env.patch(d["id"], {"op": "replace", "path": "displayName", "value": "A"}, if_match=v1)
    v2 = out["meta"]["version"]
    assert v1 != v2
    e = err(env.patch, d["id"], {"op": "replace", "path": "displayName", "value": "B"}, if_match=v1)
    assert e.status == 412 and e.scim_type == "invalidVers"
    assert env.patch(d["id"], {"op": "replace", "path": "displayName", "value": "B"}, if_match="*")["displayName"] == "B"
    assert err(env.s.user_delete, env.a, d["id"], actor=env.act, if_match=v1).status == 412
    assert env.s.user_get(env.a, d["id"], base=BASE)["meta"]["version"] != v2


def test_delete_tombstones_the_account_and_revokes_everything(env, core, world):
    u = world.user(env.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    env.s.user_delete(env.a, u["id"], actor=env.act)
    assert core.principals.get(env.a, u["id"])["state"] == "deleted"
    with pytest.raises(TokenError):
        core.tokens.verify_access(ts.access_token)
    for fn in (lambda: env.s.user_get(env.a, u["id"]), lambda: env.s.user_delete(env.a, u["id"], actor=env.act),
               lambda: env.patch(u["id"], {"op": "replace", "path": "active", "value": True})):
        assert err(fn).status == 404
    assert env.s.users_list(env.a)["totalResults"] == 0
    env.create("alice")  # the username is free again after tombstoning


def test_tenant_isolation_for_every_user_operation(env, core, world):
    theirs = world.user(env.b, "mallory")
    for fn in (lambda: env.s.user_get(env.a, theirs["id"]), lambda: env.s.user_delete(env.a, theirs["id"], actor=env.act),
               lambda: env.patch(theirs["id"], {"op": "replace", "path": "active", "value": False}),
               lambda: env.s.user_replace(env.a, theirs["id"], U("mallory"), actor=env.act)):
        assert err(fn).status == 404
    assert core.principals.get(env.b, theirs["id"])["state"] == "active"
    assert env.s.users_list(env.a)["totalResults"] == 0
    svc, _ = core.principals.create_service(env.a, "robot")
    assert err(env.s.user_get, env.a, svc["id"]).status == 404  # service identities are not SCIM users
    for bad in (None, 5, [], "x" * 1000):
        assert err(env.s.user_get, env.a, bad).status == 404


# ================================================================== groups
def test_group_lifecycle_with_members(env, core, world):
    a, b = world.user(env.a, "alice"), world.user(env.a, "bob")
    g = env.gcreate("Eng", externalId="g-1", members=[{"value": a["id"]}])
    assert g["displayName"] == "Eng" and g["externalId"] == "g-1" and g["members"] == [
        {"value": a["id"], "type": "User", "$ref": f"{BASE}/Users/{a['id']}"}]
    out = env.s.group_patch(env.a, g["id"], P({"op": "add", "path": "members", "value": [{"value": b["id"]}]}), actor=env.act, base=BASE)
    assert {m["value"] for m in out["members"]} == {a["id"], b["id"]}
    out = env.s.group_patch(env.a, g["id"], P({"op": "remove", "path": f'members[value eq "{a["id"]}"]'}), actor=env.act, base=BASE)
    assert [m["value"] for m in out["members"]] == [b["id"]]
    out = env.s.group_patch(env.a, g["id"], P({"op": "replace", "path": "members", "value": [{"value": a["id"]}]}), actor=env.act, base=BASE)
    assert [m["value"] for m in out["members"]] == [a["id"]]
    out = env.s.group_patch(env.a, g["id"], P({"op": "remove", "path": "members", "value": [{"value": a["id"]}]}, {"op": "add", "path": "members", "value": [{"value": b["id"]}]}),
                            actor=env.act, base=BASE)
    assert [m["value"] for m in out["members"]] == [b["id"]]
    out = env.s.group_patch(env.a, g["id"], P({"op": "remove", "path": "members"}), actor=env.act, base=BASE)
    assert out["members"] == []
    assert core.groups.effective_groups(a["id"])[0] == set() and any(e["action"] == "group.member.add" and e["actor"] == env.act for e in core.audit.query(env.a, limit=100))


def test_group_rename_replace_and_delete(env, world):
    a = world.user(env.a, "alice")
    g = env.gcreate("Eng", members=[{"value": a["id"]}])
    out = env.s.group_replace(env.a, g["id"], G("Engineering", members=[]), actor=env.act, base=BASE)
    assert out["displayName"] == "Engineering" and out["members"] == []
    out = env.s.group_patch(env.a, g["id"], P({"op": "replace", "path": "displayName", "value": "Eng2"}), actor=env.act)
    assert out["displayName"] == "Eng2"
    out = env.s.group_patch(env.a, g["id"], P({"op": "replace", "value": {"displayName": "Eng3"}}), actor=env.act)
    assert out["displayName"] == "Eng3"
    assert env.s.groups_list(env.a, filter='displayName eq "eng3"')["totalResults"] == 1 and env.s.groups_list(env.a, filter='displayName sw "x"')["totalResults"] == 0
    env.s.group_delete(env.a, g["id"], actor=env.act)
    assert err(env.s.group_get, env.a, g["id"]).status == 404 and env.s.groups_list(env.a)["totalResults"] == 0


def test_group_errors_and_nesting_rules(env, world):
    g1, g2 = env.gcreate("one"), env.gcreate("two")
    assert err(env.s.group_create, env.a, G("one"), actor=env.act).scim_type == "uniqueness"
    for body in (G(None), {"schemas": [GROUP_SCHEMA]}, G("x", members=[{"value": 5}]), G("x", members=["u"]), G("x", members="no"), G("x", externalId=5), {"displayName": "x"}):
        assert err(env.s.group_create, env.a, body, actor=env.act).status == 400
    out = env.s.group_patch(env.a, g1["id"], P({"op": "add", "path": "members", "value": [{"value": g2["id"], "type": "Group"}]}), actor=env.act, base=BASE)
    assert out["members"][0]["type"] == "Group"
    e = err(env.s.group_patch, env.a, g2["id"], P({"op": "add", "path": "members", "value": [{"value": g1["id"]}]}), actor=env.act)
    assert e.status == 400 and "cycle" in e.detail  # nesting cycles are refused
    for op, typ in (({"op": "replace", "path": "externalId", "value": "x"}, "mutability"), ({"op": "replace", "path": "foo", "value": "x"}, "invalidPath"),
                    ({"op": "remove", "path": "displayName"}, "invalidValue"), ({"op": "add", "path": "members", "value": [{"value": "usr_nope"}]}, None)):
        e = err(env.s.group_patch, env.a, g1["id"], P(op), actor=env.act)
        assert (e.scim_type == typ) if typ else e.status == 404


def test_group_membership_cannot_cross_tenants(env, world, core):
    theirs = world.user(env.b, "mallory")
    g = env.gcreate("eng")
    e = err(env.s.group_patch, env.a, g["id"], P({"op": "add", "path": "members", "value": [{"value": theirs["id"]}]}), actor=env.act)
    assert e.status == 404 and env.s.group_get(env.a, g["id"])["members"] == []
    other_group = core.groups.create(env.b, "theirs", actor="t")
    assert err(env.s.group_get, env.a, other_group["id"]).status == 404
    assert err(env.s.group_delete, env.a, other_group["id"], actor=env.act).status == 404
    assert err(env.s.group_replace, env.a, other_group["id"], G("x"), actor=env.act).status == 404
    assert core.groups.get(env.b, other_group["id"])["name"] == "theirs"


def test_group_patch_is_atomic_and_idempotent(env, world):
    a = world.user(env.a, "alice")
    g = env.gcreate("eng")
    e = err(env.s.group_patch, env.a, g["id"], P({"op": "add", "path": "members", "value": [{"value": a["id"]}]}, {"op": "add", "path": "members", "value": [{"value": "usr_ghost"}]}), actor=env.act)
    assert e.status == 404 and env.s.group_get(env.a, g["id"])["members"] == []
    add = P({"op": "add", "path": "members", "value": [{"value": a["id"]}]})
    env.s.group_patch(env.a, g["id"], add, actor=env.act)
    assert len(env.s.group_patch(env.a, g["id"], add, actor=env.act)["members"]) == 1  # adding an existing member is a no-op
    rm = P({"op": "remove", "path": f'members[value eq "{a["id"]}"]'})
    env.s.group_patch(env.a, g["id"], rm, actor=env.act)
    assert env.s.group_patch(env.a, g["id"], rm, actor=env.act)["members"] == []  # removing a non-member is a no-op


def test_deleted_users_leave_groups(env, world):
    a = world.user(env.a, "alice")
    g = env.gcreate("eng", members=[{"value": a["id"]}])
    env.s.user_delete(env.a, a["id"], actor=env.act)
    assert env.s.group_get(env.a, g["id"])["members"] == []


def test_scim_membership_changes_invalidate_cached_authorization(env, core, world):
    a = world.user(env.a, "alice")
    core.authz_repo.create_role(env.a, "readers", ["doc.read"], actor="t")
    g = env.gcreate("eng")
    core.authz_repo.assign_role(env.a, g["id"], "readers", actor="t")
    assert not core.authorizer.check(env.a, a["id"], "doc.read", "doc:1").allowed
    env.s.group_patch(env.a, g["id"], P({"op": "add", "path": "members", "value": [{"value": a["id"]}]}), actor=env.act)
    assert core.authorizer.check(env.a, a["id"], "doc.read", "doc:1").allowed
    env.s.group_patch(env.a, g["id"], P({"op": "remove", "path": "members"}), actor=env.act)
    assert not core.authorizer.check(env.a, a["id"], "doc.read", "doc:1").allowed


def test_scim_error_documents():
    e = ScimError(409, "uniqueness", "taken")
    assert e.to_dict() == {"schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": "409", "detail": "taken", "scimType": "uniqueness"}
    assert "scimType" not in ScimError(404, None, "nope").to_dict()
