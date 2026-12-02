"""Regression tests for the defects confirmed during the Round IV independent security review (docs/REVIEW.md).

Every test here failed against commit 922fcca and passes after the matching fix. Each is named after its defect id.
They are written as attacks: an actor with a deliberately limited role tries to reach more than it was given.
"""

from __future__ import annotations

import io
import json
import os
import socket
import stat
from types import SimpleNamespace

import pytest

from identity_core.authz.repo import ApprovalGrant
from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings
from tests.test_api import OP, Api
from tests.test_oauth_lifecycle import code_for, exchange, register

GRANT = ApprovalGrant("test-capability")


@pytest.fixture
def env():
    clock = FakeClock()
    core = Core.open(make_settings(operator_token=OP), vault=KeyVault.generate(), clock=clock)
    api = Api(core, io.StringIO())
    org = api.make_org("acme")["organization"]["id"]
    root = api.token("acme", "root")
    ns = SimpleNamespace(api=api, core=core, org=org, root=root, clock=clock)

    def member(name: str, *roles: str, perms: list[str] | None = None) -> SimpleNamespace:
        u = core.principals.create_user(org, name, password=STRONG)
        if perms is not None:
            core.authz_repo.create_role(org, f"{name}_role", perms, actor="test")
            roles = (*roles, f"{name}_role")
        for r in roles:
            core.authz_repo.assign_role(org, u["id"], r, actor="test", approved=GRANT)
        return SimpleNamespace(id=u["id"], name=name, token=api.token("acme", name))

    ns.member = member
    ns.url = lambda tail="": f"/v1/orgs/{org}{tail}"
    yield ns
    core.close()


def allowed(env, who, action: str) -> bool:
    return env.core.authorizer.check_uncached(env.org, who.id, action, f"org:{env.org}").allowed


# ---------------------------------------------------------------------------------------------------------------------
# R4-01 (high): an OAuth client's refresh token could be replayed at the first-party refresh endpoint, which dropped the
# client binding and the `api` scope requirement, turning a consented `openid` grant into full management API access.
def test_r4_01_client_refresh_token_cannot_be_used_at_the_first_party_endpoint(env):
    api = env.api
    uma = env.member("uma")
    client = register(api, env.org, env.root, scopes=("openid", "profile"))
    code, verifier = code_for(api, client, uma.token)
    r = exchange(api, client, code, verifier)
    assert r.status == 200, r.text
    scoped = r.json
    assert api.c.get("/v1/me", token=scoped["access_token"]).status == 403  # the client token cannot call the management API
    replay = api.c.post("/v1/auth/refresh", {"refresh_token": scoped["refresh_token"]})
    assert replay.status == 401, replay.text
    # and the client's own refresh path still works, so the refusal did not burn or break the grant
    ok = api.c.post("/v1/oauth/token", form={"grant_type": "refresh_token", "refresh_token": scoped["refresh_token"]},
                    basic=(client["client_id"], client["client_secret"]))
    assert ok.status == 200, ok.text
    assert api.c.get("/v1/me", token=ok.json["access_token"]).status == 403


def test_r4_01_first_party_refresh_token_still_works_and_is_refused_at_the_client_endpoint(env):
    api = env.api
    env.member("uma")
    login = api.login("acme", "uma", STRONG)
    assert api.c.post("/v1/auth/refresh", {"refresh_token": login["refresh_token"]}).status == 200
    client = register(api, env.org, env.root)
    r = api.c.post("/v1/oauth/token", form={"grant_type": "refresh_token", "refresh_token": login["refresh_token"]},
                   basic=(client["client_id"], client["client_secret"]))
    assert r.status == 400


# ---------------------------------------------------------------------------------------------------------------------
# R4-02 (high): a holder of org.roles.create and org.roles.assign could mint a role with any permissions, leave it
# non-sensitive, and assign it to themselves: the approval gate only looked at the sensitive flag the creator chose.
def test_r4_02_role_manager_cannot_grant_permissions_it_does_not_hold(env):
    mallory = env.member("mallory", perms=["org.roles.create", "org.roles.assign", "org.roles.read", "org.roles.update"])
    c = env.api.c
    made = c.post(env.url("/roles"), {"name": "super", "permissions": ["org.*"]}, token=mallory.token)
    assert made.status in (201, 403), made.text
    if made.status == 201:
        grant = c.post(env.url("/assignments"), {"subject": mallory.id, "role": "super"}, token=mallory.token)
        assert grant.status == 409 and grant.json["error"] == "approval_required", grant.text
    assert not allowed(env, mallory, "org.audit.read")
    assert not allowed(env, mallory, "org.users.create")
    assert c.get(env.url("/audit"), token=mallory.token).status == 403


def test_r4_02_editing_a_role_cannot_add_permissions_the_editor_does_not_hold(env):
    mallory = env.member("mallory", perms=["org.roles.update", "org.roles.read"])
    c = env.api.c
    r = c.request("PATCH", env.url(f"/roles/{mallory.name}_role"), json_body={"permissions": ["org.roles.update", "org.roles.read", "org.*"]}, token=mallory.token)
    assert r.status == 409 and r.json["error"] == "approval_required", r.text
    assert not allowed(env, mallory, "org.audit.read")


def test_r4_02_granting_what_you_hold_needs_no_approval(env):
    mgr = env.member("mgr", perms=["org.roles.assign", "org.roles.read", "org.audit.read", "org.users.read"])
    uma = env.member("uma")
    reader = env.core.authz_repo.create_role(env.org, "reader", ["org.audit.read"], actor="test")
    r = env.api.c.post(env.url("/assignments"), {"subject": uma.id, "role": reader["name"]}, token=mgr.token)
    assert r.status == 201, r.text
    # a wildcard held by the actor covers a narrower grant; a narrower holding does not cover a wildcard
    covered = env.core.authz_repo.create_role(env.org, "users_wild", ["org.users.*"], actor="test")
    assert env.api.c.post(env.url("/assignments"), {"subject": uma.id, "role": covered["name"]}, token=mgr.token).status == 409
    assert env.api.c.post(env.url("/assignments"), {"subject": uma.id, "role": covered["name"]}, token=env.root).status == 201


def test_r4_02_the_approval_workflow_remains_the_way_to_grant_above_your_own(env):
    mgr = env.member("mgr", perms=["org.roles.assign", "org.roles.read", "org.approvals.request", "org.approvals.read"])
    approver = env.member("appr", "approver")
    uma = env.member("uma")
    big = env.core.authz_repo.create_role(env.org, "big", ["org.audit.read", "org.users.*"], actor="test")
    c = env.api.c
    assert c.post(env.url("/assignments"), {"subject": uma.id, "role": big["name"]}, token=mgr.token).status == 409
    req = c.post(env.url("/approvals"), {"kind": "grant_role", "payload": {"subject": uma.id, "role": big["name"]}}, token=mgr.token)
    assert req.status == 201, req.text
    done = c.post(env.url(f"/approvals/{req.json['id']}/decision"), {"decision": "approve"}, token=approver.token)
    assert done.status == 200 and done.json["state"] == "executed", done.text
    assert allowed(env, uma, "org.audit.read")


# ---------------------------------------------------------------------------------------------------------------------
# R4-03 (high): a holder of org.tuples.write could define a ReBAC namespace named "org" whose actions map the
# administration actions onto a relation, write a tuple naming themselves, and obtain those actions with no approval.
def test_r4_03_rebac_cannot_define_the_administration_resource_type(env):
    mallory = env.member("mallory", perms=["org.tuples.write", "org.tuples.read"])
    c = env.api.c
    ns = c.request("PUT", env.url("/namespaces"), json_body={"name": "org", "relations": {"owner": {}},
                                                              "actions": {"org.audit.read": {"allow": "owner"}, "org.users.create": {"allow": "owner"}}},
                   token=mallory.token)
    assert ns.status == 400, ns.text
    c.post(env.url("/tuples/write"), {"writes": [{"object": f"org:{env.org}", "relation": "owner", "subject": mallory.id}]}, token=mallory.token)
    assert not allowed(env, mallory, "org.audit.read")
    assert c.get(env.url("/audit"), token=mallory.token).status == 403


def test_r4_03_ordinary_namespaces_are_unaffected(env):
    r = env.api.c.request("PUT", env.url("/namespaces"), json_body={"name": "doc", "relations": {"viewer": {}}, "actions": {"doc.read": {"allow": "viewer"}}}, token=env.root)
    assert r.status == 200, r.text


# ---------------------------------------------------------------------------------------------------------------------
# R4-04 (high): user_admin (org.users.*) could change an organization administrator's e-mail address and then use the
# anonymous recovery flow to have the reset token delivered to the new address: account takeover of a higher role.
def test_r4_04_user_admin_cannot_redirect_an_administrators_recovery_mail(env):
    ursula = env.member("ursula", "user_admin")
    root_id = env.core.principals.find(env.org, "root")["id"]
    c = env.api.c
    r = c.request("PATCH", env.url(f"/users/{root_id}"), json_body={"email": "attacker@evil.test"}, token=ursula.token)
    assert r.status == 403, r.text
    assert env.core.principals.get(env.org, root_id)["email"] != "attacker@evil.test"
    uma = env.member("uma")
    ok = c.request("PATCH", env.url(f"/users/{uma.id}"), json_body={"email": "uma@acme.test"}, token=ursula.token)
    assert ok.status == 200, ok.text  # peers and subordinates remain manageable
    assert c.request("PATCH", env.url(f"/users/{root_id}"), json_body={"display_name": "Root"}, token=env.root).status == 200


def test_r4_04_user_admin_cannot_add_a_secret_to_a_more_privileged_service(env):
    ursula = env.member("ursula", "user_admin")
    svc, _secret = env.core.principals.create_service(env.org, "deployer", actor="test")
    env.core.authz_repo.assign_role(env.org, svc["id"], "org_admin", actor="test", approved=GRANT)
    c = env.api.c
    assert c.post(env.url(f"/services/{svc['id']}/secrets"), token=ursula.token).status == 403
    assert c.post(env.url(f"/services/{svc['id']}/secrets"), token=env.root).status == 201
    plain, _ = env.core.principals.create_service(env.org, "plain", actor="test")
    assert c.post(env.url(f"/services/{plain['id']}/secrets"), token=ursula.token).status == 201


# ---------------------------------------------------------------------------------------------------------------------
# R4-05 (high): group membership bypassed the sensitive-role approval gate: anyone with org.members.add could put
# themselves in a group that holds org_admin.
def test_r4_05_member_manager_cannot_join_a_group_with_more_privilege_than_their_own(env):
    ursula = env.member("ursula", "user_admin")
    gid = env.core.groups.create(env.org, "admins", actor="test")["id"]
    env.core.authz_repo.assign_role(env.org, gid, "org_admin", actor="test", approved=GRANT)
    c = env.api.c
    r = c.post(env.url(f"/groups/{gid}/members"), {"member_id": ursula.id}, token=ursula.token)
    assert r.status == 403, r.text
    assert not allowed(env, ursula, "org.audit.read")
    assert c.post(env.url(f"/groups/{gid}/members"), {"member_id": ursula.id}, token=env.root).status == 201


def test_r4_05_nesting_a_group_into_a_privileged_group_is_the_same_escalation(env):
    ursula = env.member("ursula", "user_admin")
    top = env.core.groups.create(env.org, "admins", actor="test")["id"]
    mine = env.core.groups.create(env.org, "mine", actor="test")["id"]
    env.core.authz_repo.assign_role(env.org, top, "org_admin", actor="test", approved=GRANT)
    c = env.api.c
    assert c.post(env.url(f"/groups/{mine}/members"), {"member_id": ursula.id}, token=ursula.token).status == 201
    assert c.post(env.url(f"/groups/{top}/members"), {"member_id": mine}, token=ursula.token).status == 403
    assert not allowed(env, ursula, "org.audit.read")


def test_r4_05_ordinary_groups_are_still_managed_by_user_admin(env):
    ursula = env.member("ursula", "user_admin")
    uma = env.member("uma")
    gid = env.core.groups.create(env.org, "staff", actor="test")["id"]
    reader = env.core.authz_repo.create_role(env.org, "staff_role", ["org.users.read"], actor="test")
    env.core.authz_repo.assign_role(env.org, gid, reader["name"], actor="test")
    assert env.api.c.post(env.url(f"/groups/{gid}/members"), {"member_id": uma.id}, token=ursula.token).status == 201


# ---------------------------------------------------------------------------------------------------------------------
# R4-06 (medium): recovery lifted an administrative `locked` state, so a locked account could unlock itself with mailbox control.
def test_r4_06_recovery_does_not_lift_an_administrative_lock(env):
    uma = env.member("uma")
    c = env.api.c
    assert c.post(env.url(f"/users/{uma.id}/state"), {"state": "locked"}, token=env.root).status == 200
    c.post("/v1/auth/recovery/request", {"org": "acme", "identifier": "uma"})
    for note in env.core.outbox.drain():
        c.post("/v1/auth/recovery/complete", {"token": note["payload"]["token"], "new_password": "another-Str0ng-pass-1"})
    assert env.core.principals.get(env.org, uma.id)["state"] == "locked"
    assert c.post("/v1/auth/login", {"org": "acme", "username": "uma", "password": "another-Str0ng-pass-1"}).status == 401


# ---------------------------------------------------------------------------------------------------------------------
# R4-07 (medium): outstanding recovery tokens survived a password change and an e-mail change, so a token requested by
# someone with brief mailbox access still reset the password after the owner had already changed it.
def test_r4_07_password_change_invalidates_outstanding_recovery_tokens(env):
    uma = env.member("uma")
    c = env.api.c
    c.post("/v1/auth/recovery/request", {"org": "acme", "identifier": "uma"})
    tokens = [n["payload"]["token"] for n in env.core.outbox.drain()]
    assert len(tokens) == 1
    assert c.post("/v1/me/password", {"old_password": STRONG, "new_password": "owner-Chosen-pass-77"}, token=uma.token).status == 200
    r = c.post("/v1/auth/recovery/complete", {"token": tokens[0], "new_password": "attacker-Chosen-pass-88"})
    assert r.status == 401 and r.json["error"] == "invalid_recovery_token", r.text
    assert c.post("/v1/auth/login", {"org": "acme", "username": "uma", "password": "owner-Chosen-pass-77"}).status == 200


def test_r4_07_email_change_invalidates_outstanding_recovery_tokens(env):
    uma = env.member("uma")
    env.core.principals.update(env.org, uma.id, email="old@acme.test", actor="test")
    c = env.api.c
    c.post("/v1/auth/recovery/request", {"org": "acme", "identifier": "old@acme.test"})
    tokens = [n["payload"]["token"] for n in env.core.outbox.drain()]
    assert len(tokens) == 1
    assert c.request("PATCH", env.url(f"/users/{uma.id}"), json_body={"email": "new@acme.test"}, token=env.root).status == 200
    r = c.post("/v1/auth/recovery/complete", {"token": tokens[0], "new_password": "attacker-Chosen-pass-88"})
    assert r.status == 401 and r.json["error"] == "invalid_recovery_token", r.text


def test_r4_07_unrelated_updates_do_not_cancel_a_recovery(env):
    uma = env.member("uma")
    c = env.api.c
    c.post("/v1/auth/recovery/request", {"org": "acme", "identifier": "uma"})
    tokens = [n["payload"]["token"] for n in env.core.outbox.drain()]
    assert c.request("PATCH", env.url(f"/users/{uma.id}"), json_body={"display_name": "Uma U"}, token=env.root).status == 200
    assert c.post("/v1/auth/recovery/complete", {"token": tokens[0], "new_password": "fresh-Str0ng-pass-12"}).status == 200


# ---------------------------------------------------------------------------------------------------------------------
# R4-08 (low): a Content-Length of Latin-1 superscript digits passed isdigit() and then crashed int(): the connection
# was dropped with a traceback on stderr instead of a 400.
@pytest.mark.parametrize("value", [b"\xb2", b"\xb9\xb2", b"1\xb3"])
def test_r4_08_non_ascii_digits_in_content_length_are_a_400(value):
    core = Core.open(make_settings(operator_token=OP, host="127.0.0.1", port=0), vault=KeyVault.generate())
    from identity_core.server.http import IdentityServer

    srv = IdentityServer(core, port=0).start()
    try:
        for extra in (b"", b"Expect: 100-continue\r\n"):
            with socket.create_connection(srv.address, timeout=3) as s:
                s.sendall(b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: " + value + b"\r\n" + extra + b"Connection: close\r\n\r\n")
                out = b""
                try:
                    while chunk := s.recv(4096):
                        out += chunk
                except TimeoutError:
                    pass
            assert out.startswith(b"HTTP/1.1 400"), out[:120]
    finally:
        srv.shutdown(grace=1)
        core.close()


# ---------------------------------------------------------------------------------------------------------------------
# R4-09 (medium): the database, its WAL and the backup were created with the process umask (typically 0644) although they
# hold every sealed secret and keyed secret hash; backups were only narrowed after being written.
def test_r4_09_database_and_backup_files_are_created_private(tmp_path):
    from identity_core.cli import main

    old = os.umask(0)
    try:
        db = tmp_path / "d" / "id.db"
        core = Core.open(make_settings(db_path=str(db)), vault=KeyVault.generate())
        core.orgs.create("acme", "Acme")
        for p in (db, db.with_name("id.db-wal")):
            if p.exists():
                assert stat.S_IMODE(p.stat().st_mode) == 0o600, p
        core.close()
    finally:
        os.umask(old)


def test_r4_09_backup_is_never_readable_by_others_even_before_the_final_chmod(tmp_path, monkeypatch):
    from identity_core.cli import main

    key = KeyVault.generate().export_b64()
    env_ = {"IDENTITY_CORE_MASTER_KEY": key, "IDENTITY_CORE_DB_PATH": str(tmp_path / "id.db")}
    assert main(["org", "create", "--slug", "acme", "--name", "Acme"], out=io.StringIO(), err=io.StringIO(), env=env_) == 0
    monkeypatch.setattr(os, "chmod", lambda *a, **k: None)  # the final narrowing must not be what protects the file
    old = os.umask(0)
    try:
        dest = tmp_path / "bk" / "backup.db"
        assert main(["backup", str(dest)], out=io.StringIO(), err=io.StringIO(), env=env_) == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------------------------------------------------
# R4-10 (low): an unknown min_severity raised KeyError and surfaced as a 500.
def test_r4_10_unknown_min_severity_is_a_validation_error(env):
    r = env.api.c.get(env.url("/events?min_severity=bogus"), token=env.root)
    assert r.status == 400, r.text
    assert env.api.c.get(env.url("/events?min_severity=warning"), token=env.root).status == 200


# ---------------------------------------------------------------------------------------------------------------------
# R4-11 (low): wrongly typed or non-ASCII-digit input from an authenticated caller raised an unhandled exception and was
# answered with a 500 instead of a 400. Each of these was a 500 at commit 922fcca.
@pytest.mark.parametrize(("method", "path", "body"), [
    ("POST", "/v1/me/authz/check", {"action": "a.b", "resource": "x:1", "at_least": 5}),
    ("POST", "/v1/me/authz/check", {"action": "a.b", "resource": "x:1", "at_least": ["x"]}),
    ("POST", "{o}/authz/check-many", {"queries": [1]}),
    ("POST", "{o}/authz/check-many", {"queries": [{"subject": "usr_x", "action": "a.b", "resource": "x:1"}], "at_least": 7}),
    ("POST", "{o}/authz/simulate", {"changes": [{"op": "assign_role", "subject": 1, "role": 2}], "queries": []}),
    ("POST", "{o}/authz/simulate", {"changes": [1], "queries": []}),
    ("POST", "{o}/authz/simulate", {"changes": [], "queries": [5]}),
    ("POST", "{o}/federation/providers", {"name": "p", "issuer": 5}),
    ("POST", "{o}/federation/providers", {"name": "p"}),
    ("GET", "{o}/audit?after=%C2%B2", None),
    ("GET", "{o}/audit?limit=%C2%B2", None),
    ("GET", "{o}/policies/p?version=%C2%B2", None),
])
def test_r4_11_malformed_input_is_a_client_error_not_a_crash(env, method, path, body):
    r = env.api.c.request(method, path.format(o=env.url()), json_body=body, token=env.root)
    assert 400 <= r.status < 500, (r.status, r.text)


@pytest.mark.parametrize("extra", [
    {"allowed_algs": 5}, {"allowed_email_domains": [5]}, {"client_secret": 5}, {"scopes": "openid"}, {"jwks_uri": 5},
])
def test_r4_11_federation_provider_fields_are_type_checked(env, extra):
    body = {"name": "p", "issuer": "https://a.test", "client_id": "c", "redirect_uri": "https://a.test/cb", "authorization_endpoint": "https://a.test/a",
            "token_endpoint": "https://a.test/t", "jwks_uri": "https://a.test/j", **extra}
    r = env.api.c.post(env.url("/federation/providers"), body, token=env.root)
    assert 400 <= r.status < 500, (r.status, r.text)


# ---------------------------------------------------------------------------------------------------------------------
# R4-12 (high): a deny assignment overrides every allow and assignments can be revoked with org.roles.assign alone, so a
# role manager could lock every organization administrator out of administration (no in-product recovery exists), and a
# user administrator could disable an administrator's account.
def test_r4_12_role_manager_cannot_lock_out_a_more_privileged_administrator(env):
    mallory = env.member("mallory", perms=["org.roles.assign", "org.roles.read"])
    root_id = env.core.principals.find(env.org, "root")["id"]
    c = env.api.c
    deny = c.post(env.url("/assignments"), {"subject": root_id, "role": "org_admin", "effect": "deny"}, token=mallory.token)
    assert deny.status == 403, deny.text
    asg = env.core.authz_repo.list_assignments(env.org, root_id)[0]["id"]
    assert c.delete(env.url(f"/assignments/{asg}"), token=mallory.token).status == 403
    assert c.get(env.url("/audit"), token=env.root).status == 200  # root is untouched


def test_r4_12_denying_and_revoking_within_your_own_rank_still_works(env):
    mgr = env.member("mgr", perms=["org.roles.assign", "org.roles.read", "org.users.read"])
    uma = env.member("uma")
    reader = env.core.authz_repo.create_role(env.org, "users_reader", ["org.users.read"], actor="test")
    c = env.api.c
    a = c.post(env.url("/assignments"), {"subject": uma.id, "role": reader["name"]}, token=mgr.token)
    assert a.status == 201, a.text
    d = c.post(env.url("/assignments"), {"subject": uma.id, "role": reader["name"], "effect": "deny"}, token=mgr.token)
    assert d.status == 201, d.text
    assert c.delete(env.url(f"/assignments/{a.json['id']}"), token=mgr.token).status == 204
    assert c.post(env.url("/assignments"), {"subject": uma.id, "role": "org_admin", "effect": "deny"}, token=env.root).status == 201


def test_r4_12_user_admin_cannot_disable_an_administrator_but_can_disable_users(env):
    ursula = env.member("ursula", "user_admin")
    uma = env.member("uma")
    root_id = env.core.principals.find(env.org, "root")["id"]
    c = env.api.c
    assert c.post(env.url(f"/users/{root_id}/state"), {"state": "disabled"}, token=ursula.token).status == 403
    assert env.core.principals.get(env.org, root_id)["state"] == "active"
    assert c.post(env.url(f"/users/{uma.id}/state"), {"state": "suspended"}, token=ursula.token).status == 200
    assert c.post(env.url(f"/users/{uma.id}/state"), {"state": "active"}, token=ursula.token).status == 200
