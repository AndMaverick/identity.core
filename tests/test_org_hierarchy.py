"""Organization hierarchy: reparenting, depth and cycle limits, guardrail inheritance after a move, and the effect of
a suspended ancestor on authentication and authorization (tenant isolation across a tree)."""

from __future__ import annotations

import pytest

from identity_core.authz.repo import ApprovalGrant
from identity_core.errors import AuthenticationError, NotFound, StateError, TokenError, ValidationError
from identity_core.identity.orgs import MAX_DEPTH
from tests.conftest import STRONG

GRANT = ApprovalGrant("t")
GUARD = {"schema_version": 2, "guardrail": True, "statements": [{"id": "no-export", "effect": "deny", "actions": ["data.export"], "resources": ["*"]}]}


def make_user_with_all(core, org, name):
    uid = core.principals.create_user(org, name, password=STRONG)["id"]
    core.authz_repo.create_role(org, "all", ["*"], actor="t")
    core.authz_repo.assign_role(org, uid, "all", actor="t")
    return uid


def test_reparent_moves_guardrails_with_the_subtree_and_invalidates_cached_decisions(core):
    guarded = core.orgs.create("guarded", "Guarded")["id"]
    free = core.orgs.create("free", "Free")["id"]
    child = core.orgs.create("child", "Child", parent_id=free)["id"]
    grandchild = core.orgs.create("grandchild", "Grandchild", parent_id=child)["id"]
    v = core.authz_repo.put_policy(guarded, "guard", GUARD, actor="t")["version"]
    core.authz_repo.activate_policy(guarded, "guard", v, actor="t", approved=GRANT)
    u_child = make_user_with_all(core, child, "kid")
    u_grand = make_user_with_all(core, grandchild, "grandkid")
    az = core.authorizer
    assert az.check(child, u_child, "data.export", "dataset:1").allowed  # cached allow
    assert az.check(grandchild, u_grand, "data.export", "dataset:1").allowed
    moved = core.orgs.reparent(child, guarded, actor="t")
    assert moved["parent_id"] == guarded
    d = az.check(child, u_child, "data.export", "dataset:1")
    assert not d.allowed and any(m.source == "guardrail" for m in d.matches)
    assert not az.check(grandchild, u_grand, "data.export", "dataset:1").allowed  # the descendant inherits it too
    assert az.check(free, make_user_with_all(core, free, "root"), "data.export", "dataset:1").allowed  # the old parent is unaffected
    core.orgs.reparent(child, None, actor="t")
    assert az.check(child, u_child, "data.export", "dataset:1").allowed
    assert az.check(grandchild, u_grand, "data.export", "dataset:1").allowed
    assert [r["action"] for r in core.audit.query(child, action_prefix="org.reparent")] == ["org.reparent", "org.reparent"]
    assert core.audit.verify(child).ok


def test_reparent_refuses_cycles_missing_parents_and_excess_depth(core):
    a = core.orgs.create("aa", "A")["id"]
    b = core.orgs.create("bb", "B", parent_id=a)["id"]
    c = core.orgs.create("cc", "C", parent_id=b)["id"]
    with pytest.raises(ValidationError):
        core.orgs.reparent(a, c, actor="t")  # a would become its own descendant
    with pytest.raises(ValidationError):
        core.orgs.reparent(a, a, actor="t")
    with pytest.raises(NotFound):
        core.orgs.reparent(a, "org_missing", actor="t")
    with pytest.raises(NotFound):
        core.orgs.reparent("org_missing", None, actor="t")
    assert core.orgs.get(a)["parent_id"] is None and core.orgs.get(c)["parent_id"] == b  # nothing changed
    # build a chain at the depth limit, then try to hang a tall subtree under its tip
    tip = core.orgs.create("d0", "D0")["id"]
    for i in range(1, MAX_DEPTH - 1):
        tip = core.orgs.create(f"d{i}", f"D{i}", parent_id=tip)["id"]
    with pytest.raises(ValidationError):
        core.orgs.reparent(a, tip, actor="t")  # a has two levels below it
    with pytest.raises(ValidationError):
        for i in range(MAX_DEPTH + 2):
            tip = core.orgs.create(f"e{i}", f"E{i}", parent_id=tip)["id"]


def test_suspended_ancestor_stops_authentication_in_every_descendant_and_reparenting_out_restores_it(core):
    parent = core.orgs.create("parent", "Parent")["id"]
    child = core.orgs.create("child", "Child", parent_id=parent)["id"]
    core.principals.create_user(child, "kid", password=STRONG)
    login = core.auth.login("child", "kid", STRONG)
    tok = login.tokens.access_token
    assert core.tokens.verify_access(tok)
    core.orgs.set_state(parent, "suspended", actor="t")
    with pytest.raises(TokenError):
        core.tokens.verify_access(tok)
    with pytest.raises((AuthenticationError, StateError)):
        core.auth.login("child", "kid", STRONG)
    assert not core.orgs.is_operational(child)
    core.orgs.reparent(child, None, actor="t")
    assert core.orgs.is_operational(child)
    assert core.auth.login("child", "kid", STRONG).tokens.access_token  # a fresh sign-in works; the old token stays dead
    with pytest.raises(TokenError):
        core.tokens.verify_access(tok)


def test_children_listing_and_descendants_follow_the_move(core):
    a = core.orgs.create("aa", "A")["id"]
    b = core.orgs.create("bb", "B")["id"]
    x = core.orgs.create("xx", "X", parent_id=a)["id"]
    assert [o["id"] for o in core.orgs.list(parent_id=a)] == [x] and core.orgs.list(parent_id=b) == []
    core.orgs.reparent(x, b, actor="t")
    assert [o["id"] for o in core.orgs.list(parent_id=b)] == [x] and core.orgs.list(parent_id=a) == []
    assert core.orgs.descendants(b) == [x] and core.orgs.descendants(a) == []
