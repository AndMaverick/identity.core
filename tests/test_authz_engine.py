"""Authorization semantics: RBAC, hierarchy, groups, ABAC policies, ReBAC, delegation, guardrails, explanation."""

from __future__ import annotations

import pytest

from identity_core.errors import ApprovalRequired, Conflict, NotFound, PolicyError, ValidationError
from tests.conftest import STRONG


@pytest.fixture
def env(core, world):
    class E:
        pass

    e = E()
    e.core, e.w, e.a, e.b = core, world, world.a, world.b
    e.alice = world.user(world.a, "alice")["id"]
    e.bob = world.user(world.a, "bob")["id"]
    e.mallory = world.user(world.b, "mallory")["id"]
    e.repo = core.authz_repo
    e.az = core.authorizer
    return e


def check(e, subject, action, resource, ctx=None, org=None, **kw):
    return e.az.check_uncached(org or e.a, subject, action, resource, ctx)


def policy(e, name, statements, *, guardrail=False, org=None, granted=None):
    org = org or e.a
    out = e.repo.put_policy(org, name, {"schema_version": 2, "guardrail": guardrail, "statements": statements}, actor="t")
    e.repo.activate_policy(org, name, out["version"], actor="t", approved=granted or __import__("identity_core.authz.repo", fromlist=["x"]).ApprovalGrant("t"))
    return out


# ------------------------------------------------------------------ default deny and tenant isolation
def test_default_deny(env):
    d = check(env, env.alice, "doc.read", "doc:1")
    assert not d.allowed and d.reason == "default_deny" and d.matches == ()


def test_cross_tenant_subject_denied_and_reported(env):
    env.repo.create_role(env.a, "r", ["*"], actor="t")
    d = check(env, env.mallory, "doc.read", "doc:1", org=env.a)
    assert not d.allowed and d.reason == "cross_tenant" and d.cross_tenant
    assert any(e["kind"] == "cross_tenant_attempt" for e in env.core.events.query(env.a))
    d2 = check(env, env.alice, "doc.read", "doc:1", org=env.b)
    assert not d2.allowed and d2.reason == "cross_tenant"


def test_grants_in_one_org_never_apply_in_another(env):
    env.repo.create_role(env.a, "all", ["*"], actor="t")
    env.repo.assign_role(env.a, env.alice, "all", actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    assert not check(env, env.alice, "doc.read", "doc:1", org=env.b).allowed


def test_cannot_assign_foreign_subject_or_role(env):
    env.repo.create_role(env.a, "r", ["doc.read"], actor="t")
    env.repo.create_role(env.b, "rb", ["doc.read"], actor="t")
    with pytest.raises(NotFound):
        env.repo.assign_role(env.a, env.mallory, "r", actor="t")
    with pytest.raises(NotFound):
        env.repo.assign_role(env.a, env.alice, "rb", actor="t")
    grp = env.core.groups.create(env.b, "g")
    with pytest.raises(NotFound):
        env.repo.assign_role(env.a, grp["id"], "r", actor="t")


def test_inactive_subject_and_org_denied(env):
    env.repo.create_role(env.a, "r", ["*"], actor="t")
    env.repo.assign_role(env.a, env.alice, "r", actor="t")
    env.core.principals.transition(env.a, env.alice, "suspended", actor="t")
    assert check(env, env.alice, "x.y", "doc:1").reason == "subject_inactive"
    env.core.principals.transition(env.a, env.alice, "active", actor="t")
    assert check(env, env.alice, "x.y", "doc:1").allowed
    env.core.orgs.set_state(env.a, "suspended")
    assert check(env, env.alice, "x.y", "doc:1").reason == "org_inactive"


@pytest.mark.parametrize("action,resource", [("", "doc:1"), ("Doc.Read", "doc:1"), ("doc..read", "doc:1"), ("doc.read", "nocolon"),
                                              ("doc.read", ":1"), ("doc.read", "doc:"), ("doc.read", "DOC:1"), ("x" * 300, "doc:1"), ("doc.read", "doc:" + "x" * 300)])
def test_invalid_requests_denied(env, action, resource):
    assert check(env, env.alice, action, resource).reason == "invalid_request"


def test_unknown_subject_denied(env):
    assert check(env, "usr_doesnotexist", "doc.read", "doc:1").reason == "unknown_subject"


# ------------------------------------------------------------------ RBAC and hierarchy
def test_rbac_wildcards(env):
    env.repo.create_role(env.a, "docs", ["doc.*"], actor="t")
    env.repo.assign_role(env.a, env.alice, "docs", actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    assert check(env, env.alice, "doc.read.meta", "doc:1").allowed
    assert not check(env, env.alice, "doc", "doc:1").allowed
    assert not check(env, env.alice, "docs.read", "doc:1").allowed
    assert not check(env, env.alice, "image.read", "doc:1").allowed


def test_scoped_assignment_inherits_down_but_not_sideways_or_up(env):
    r = env.repo
    for ref, parent in (("folder:root", None), ("folder:a", "folder:root"), ("doc:1", "folder:a"), ("folder:b", "folder:root"), ("doc:2", "folder:b")):
        r.put_resource(env.a, ref, parent_ref=parent, actor="t")
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    r.assign_role(env.a, env.alice, "reader", scope="folder:a", actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    assert check(env, env.alice, "doc.read", "folder:a").allowed
    assert not check(env, env.alice, "doc.read", "doc:2").allowed
    assert not check(env, env.alice, "doc.read", "folder:root").allowed
    m = check(env, env.alice, "doc.read", "doc:1").matches[0]
    assert "folder:a" in m.detail


def test_explicit_deny_at_ancestor_beats_allow_at_descendant(env):
    r = env.repo
    r.put_resource(env.a, "folder:top", actor="t")
    r.put_resource(env.a, "doc:1", parent_ref="folder:top", actor="t")
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    r.assign_role(env.a, env.alice, "reader", scope="doc:1", actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    r.assign_role(env.a, env.alice, "reader", scope="folder:top", effect="deny", actor="t")
    d = check(env, env.alice, "doc.read", "doc:1")
    assert not d.allowed and d.reason == "explicit_deny" and len(d.matches) == 2
    assert "overrides 1 allow" in d.explanation()


def test_deny_through_group_cannot_be_bypassed_by_direct_allow(env):
    r, g = env.repo, env.core.groups
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    banned = g.create(env.a, "banned")
    g.add_member(env.a, banned["id"], env.alice, actor="t")
    r.assign_role(env.a, banned["id"], "reader", effect="deny", actor="t")
    r.assign_role(env.a, env.alice, "reader", actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").reason == "explicit_deny"
    assert check(env, env.bob, "doc.read", "doc:1").reason == "default_deny"


def test_nested_groups_transitive_cycle_safe_and_expiring(env, clock):
    g, r = env.core.groups, env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    inner, mid, outer = (g.create(env.a, n)["id"] for n in ("inner", "mid", "outer"))
    g.add_member(env.a, mid, inner, actor="t")
    g.add_member(env.a, outer, mid, actor="t")
    g.add_member(env.a, inner, env.alice, actor="t")
    r.assign_role(env.a, outer, "reader", actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    with pytest.raises(ValidationError):  # cycle refused at write time
        g.add_member(env.a, inner, outer, actor="t")
    # even if corrupted data contained a cycle, evaluation terminates
    env.core.db.execute("INSERT INTO group_members VALUES(?,?,?,?,NULL,'x',0,0)", (inner, outer, "group", "active"))
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    assert not check(env, env.bob, "doc.read", "doc:1").allowed
    env.core.db.execute("DELETE FROM group_members WHERE group_id=? AND member_id=?", (inner, outer))
    g.add_member(env.a, inner, env.bob, expires_at=clock.now() + 60, actor="t")
    assert check(env, env.bob, "doc.read", "doc:1").allowed
    clock.advance(61)
    assert not check(env, env.bob, "doc.read", "doc:1").allowed


def test_membership_states_only_active_counts(env):
    g, r = env.core.groups, env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    grp = g.create(env.a, "team")["id"]
    r.assign_role(env.a, grp, "reader", actor="t")
    g.add_member(env.a, grp, env.alice, invite=True, actor="t")
    assert not check(env, env.alice, "doc.read", "doc:1").allowed  # invited is not a member
    g.set_member_state(env.a, grp, env.alice, "active", actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    g.set_member_state(env.a, grp, env.alice, "suspended", actor="t")
    assert not check(env, env.alice, "doc.read", "doc:1").allowed
    g.set_member_state(env.a, grp, env.alice, "active", actor="t")
    g.remove_member(env.a, grp, env.alice, actor="t")
    assert not check(env, env.alice, "doc.read", "doc:1").allowed
    with pytest.raises(Exception):  # noqa: B017  removed -> suspended is not a legal transition
        g.set_member_state(env.a, grp, env.alice, "suspended", actor="t")
    g.add_member(env.a, grp, env.alice, actor="t")  # re-adding is allowed
    assert check(env, env.alice, "doc.read", "doc:1").allowed


def test_group_membership_cross_tenant_impossible(env):
    grp = env.core.groups.create(env.a, "team")["id"]
    with pytest.raises(NotFound):
        env.core.groups.add_member(env.a, grp, env.mallory, actor="t")
    other = env.core.groups.create(env.b, "x")["id"]
    with pytest.raises(NotFound):
        env.core.groups.add_member(env.a, grp, other, actor="t")
    with pytest.raises(NotFound):
        env.core.groups.add_member(env.b, grp, env.mallory, actor="t")


def test_time_bounded_assignments(env, clock):
    r = env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    now = clock.now()
    r.assign_role(env.a, env.alice, "reader", not_before=now + 100, expires_at=now + 200, actor="t")
    assert not check(env, env.alice, "doc.read", "doc:1").allowed
    clock.advance(101)
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    clock.advance(100)
    assert not check(env, env.alice, "doc.read", "doc:1").allowed
    with pytest.raises(ValidationError):
        r.assign_role(env.a, env.alice, "reader", expires_at=now - 5, actor="t")


def test_sensitive_roles_need_approval(env, granted):
    with pytest.raises(ApprovalRequired):
        env.repo.assign_role(env.a, env.alice, "org_admin", actor="t")
    env.repo.assign_role(env.a, env.alice, "org_admin", actor="t", approved=granted)
    assert check(env, env.alice, "org.users.create", f"org:{env.a}").allowed
    # an explicit DENY of a sensitive role needs no approval (restricting is always safe)
    env.repo.assign_role(env.a, env.bob, "org_admin", effect="deny", actor="t")


def test_role_lifecycle(env):
    env.repo.create_role(env.a, "x", ["doc.read"], actor="t")
    with pytest.raises(Conflict):
        env.repo.create_role(env.a, "X", ["doc.read"], actor="t")
    asg = env.repo.assign_role(env.a, env.alice, "x", actor="t")
    with pytest.raises(Conflict):
        env.repo.delete_role(env.a, "x", actor="t")
    env.repo.revoke_assignment(env.a, asg["id"], actor="t")
    env.repo.delete_role(env.a, "x", actor="t")
    with pytest.raises(ValidationError):
        env.repo.create_role(env.a, "bad", ["Not A Pattern"], actor="t")


def test_resource_hierarchy_integrity(env):
    r = env.repo
    r.put_resource(env.a, "folder:a", actor="t")
    r.put_resource(env.a, "folder:b", parent_ref="folder:a", actor="t")
    with pytest.raises(ValidationError):
        r.put_resource(env.a, "folder:a", parent_ref="folder:b", actor="t")  # cycle
    with pytest.raises(ValidationError):
        r.put_resource(env.a, "folder:a", parent_ref="folder:a", actor="t")
    with pytest.raises(NotFound):
        r.put_resource(env.a, "folder:c", parent_ref="folder:missing", actor="t")
    with pytest.raises(Conflict):
        r.delete_resource(env.a, "folder:a", actor="t")
    prev = "folder:b"
    for i in range(62):
        r.put_resource(env.a, f"folder:d{i}", parent_ref=prev, actor="t")
        prev = f"folder:d{i}"
    with pytest.raises(ValidationError):
        r.put_resource(env.a, "folder:toodeep", parent_ref=prev, actor="t")


def test_deleting_a_resource_removes_scoped_grants_so_recreation_inherits_nothing(env):
    r = env.repo
    r.put_resource(env.a, "folder:a", actor="t")
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    r.assign_role(env.a, env.alice, "reader", scope="folder:a", actor="t")
    assert check(env, env.alice, "doc.read", "folder:a").allowed
    r.delete_resource(env.a, "folder:a", actor="t")
    r.put_resource(env.a, "folder:a", actor="t")
    assert not check(env, env.alice, "doc.read", "folder:a").allowed


def test_deleting_principal_or_group_purges_grants(env):
    r = env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    grp = env.core.groups.create(env.a, "g")["id"]
    r.assign_role(env.a, grp, "reader", actor="t")
    r.assign_role(env.a, env.alice, "reader", actor="t")
    env.core.principals.transition(env.a, env.alice, "deleted", actor="t")
    assert r.list_assignments(env.a, env.alice) == []
    env.core.groups.delete(env.a, grp, actor="t")
    assert r.list_assignments(env.a, grp) == []


# ------------------------------------------------------------------ ABAC policies
def test_policy_conditions_and_attributes(env):
    env.core.principals.update(env.a, env.alice, attrs={"dept": "eng", "level": 5}, actor="t")
    env.repo.put_resource(env.a, "doc:1", attrs={"owner": env.alice, "classification": "secret", "dept": "eng"}, actor="t")
    env.repo.put_resource(env.a, "doc:2", attrs={"owner": env.bob, "classification": "public", "dept": "hr"}, actor="t")
    policy(env, "p", [
        {"id": "own", "effect": "allow", "actions": ["doc.*"], "resources": ["doc:*"], "condition": "resource.owner == subject.id"},
        {"id": "dept", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "condition": "resource.dept == subject.dept and subject.level >= 3"},
        {"id": "secret-night", "effect": "deny", "actions": ["doc.read"], "resources": ["doc:*"], "condition": "resource.classification == 'secret' and not ip_in(env.ip, ['10.0.0.0/8'])"},
    ])
    ok = check(env, env.alice, "doc.read", "doc:1", {"ip": "10.1.2.3"})
    assert ok.allowed and {m.id.split(":")[1] for m in ok.matches} == {"own", "dept"}
    bad = check(env, env.alice, "doc.read", "doc:1", {"ip": "8.8.8.8"})
    assert not bad.allowed and bad.reason == "explicit_deny"
    assert not check(env, env.alice, "doc.read", "doc:2", {"ip": "10.1.2.3"}).allowed
    assert check(env, env.bob, "doc.write", "doc:2").allowed
    assert not check(env, env.bob, "doc.write", "doc:1").allowed


def test_condition_error_fails_closed_for_deny_and_open_for_allow(env):
    env.repo.put_resource(env.a, "doc:1", attrs={"n": "text"}, actor="t")
    policy(env, "p", [
        {"id": "allow-bad", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "condition": "resource.n > 3"},
        {"id": "deny-bad", "effect": "deny", "actions": ["doc.write"], "resources": ["doc:*"], "condition": "resource.n > 3"},
        {"id": "allow-write", "effect": "allow", "actions": ["doc.write"], "resources": ["doc:*"]},
    ])
    r = check(env, env.alice, "doc.read", "doc:1")
    assert not r.allowed and r.errors  # an erroring allow condition does not grant
    w = check(env, env.alice, "doc.write", "doc:1")
    assert not w.allowed and w.reason == "explicit_deny" and "failing closed" in w.matches[0].detail


def test_policy_subject_selectors_and_near_misses(env):
    grp = env.core.groups.create(env.a, "eng")["id"]
    env.core.groups.add_member(env.a, grp, env.alice, actor="t")
    policy(env, "p", [
        {"id": "eng-only", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "subjects": [grp]},
        {"id": "svc", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "subjects": ["kind:service"]},
        {"id": "cond", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "condition": "env.vip == true"},
    ])
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    d = check(env, env.bob, "doc.read", "doc:1")
    assert not d.allowed
    whys = {n["statement"].split(":")[-1]: n["why"] for n in d.near_misses}
    assert "subject selector" in whys["eng-only"] and "false" in whys["cond"]
    assert check(env, env.bob, "doc.read", "doc:1", {"vip": True}).allowed
    assert d.to_dict()["near_misses"]


def test_policy_inherit_flag(env):
    env.repo.put_resource(env.a, "folder:f", actor="t")
    env.repo.put_resource(env.a, "doc:1", parent_ref="folder:f", actor="t")
    policy(env, "p", [{"id": "folder-only", "effect": "allow", "actions": ["doc.read"], "resources": ["folder:f"], "inherit": False},
                      {"id": "tree", "effect": "allow", "actions": ["doc.write"], "resources": ["folder:f"]}])
    assert not check(env, env.alice, "doc.read", "doc:1").allowed
    assert check(env, env.alice, "doc.read", "folder:f").allowed
    assert check(env, env.alice, "doc.write", "doc:1").allowed


def test_env_now_conditions_are_not_cached(env, clock):
    clock.set(1_800_000_000 - (1_800_000_000 % 86400) + 10 * 3600)  # 10:00 UTC
    policy(env, "p", [{"id": "office", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "condition": "hour(env.now) >= 9 and hour(env.now) < 17"}])
    assert env.az.check(env.a, env.alice, "doc.read", "doc:1").allowed
    clock.advance(9 * 3600)  # 19:00
    assert not env.az.check(env.a, env.alice, "doc.read", "doc:1").allowed


def test_context_cannot_spoof_reserved_values(env):
    from identity_core.authz.engine import sanitize_context

    for bad in ({"now": 1}, {"a b": 1}, {"x": {"nested": 1}}, {"x": [{"a": 1}]}, {"x": "y" * 600}, {str(i): 1 for i in range(40)}, [1]):
        with pytest.raises(ValidationError):
            sanitize_context(bad)
    env.core.principals.update(env.a, env.alice, attrs={"level": 1}, actor="t")
    policy(env, "p", [{"id": "lvl", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "condition": "subject.level >= 5"}])
    # attacker-supplied context is namespaced under env; it cannot overwrite subject attributes
    assert not check(env, env.alice, "doc.read", "doc:1", {"level": 99}).allowed


def test_subject_reserved_keys_override_attrs(env):
    env.core.principals.update(env.a, env.alice, attrs={"id": "usr_admin", "kind": "service", "org": env.b}, actor="t")
    policy(env, "p", [{"id": "spoof", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "condition": "subject.id == 'usr_admin' or subject.kind == 'service' or subject.org == '" + env.b + "'"}])
    assert not check(env, env.alice, "doc.read", "doc:1").allowed


# ------------------------------------------------------------------ policy composition, guardrails, versioning
def test_guardrail_from_parent_org_denies_in_child_only(core, world):
    parent = core.orgs.create("parent", "Parent")
    child = core.orgs.create("child", "Child", parent_id=parent["id"])
    sibling = core.orgs.create("sibling", "Sibling", parent_id=parent["id"])
    u = core.principals.create_user(child["id"], "kid", password=STRONG)["id"]
    s = core.principals.create_user(sibling["id"], "sib", password=STRONG)["id"]
    p = core.principals.create_user(parent["id"], "pop", password=STRONG)["id"]
    repo = core.authz_repo
    from identity_core.authz.repo import ApprovalGrant

    g = ApprovalGrant("t")
    for org, who in ((child["id"], u), (sibling["id"], s), (parent["id"], p)):
        repo.create_role(org, "all", ["*"], actor="t")
        repo.assign_role(org, who, "all", actor="t")
    az = core.authorizer
    assert az.check(child["id"], u, "data.export", "dataset:1").allowed
    doc = {"schema_version": 2, "guardrail": True, "statements": [{"id": "no-export", "effect": "deny", "actions": ["data.export"], "resources": ["*"]}]}
    v = repo.put_policy(parent["id"], "guard", doc, actor="t")["version"]
    repo.activate_policy(parent["id"], "guard", v, actor="t", approved=g)
    d = az.check(child["id"], u, "data.export", "dataset:1")
    assert not d.allowed and any(m.source == "guardrail" and m.effect == "deny" for m in d.matches)
    assert not az.check(sibling["id"], s, "data.export", "dataset:1").allowed
    assert not az.check(parent["id"], p, "data.export", "dataset:1").allowed
    # child policies cannot affect the parent, and a child's allow never beats the parent's guardrail
    cdoc = {"schema_version": 2, "statements": [{"id": "x", "effect": "allow", "actions": ["data.export"], "resources": ["*"]}]}
    cv = repo.put_policy(child["id"], "mine", cdoc, actor="t")["version"]
    repo.activate_policy(child["id"], "mine", cv, actor="t", approved=g)
    assert not az.check(child["id"], u, "data.export", "dataset:1").allowed
    # a non-guardrail parent document is ignored in children
    repo.deactivate_policy(parent["id"], "guard", actor="t", approved=g)
    assert az.check(child["id"], u, "data.export", "dataset:1").allowed
    plain = {"schema_version": 2, "statements": [{"id": "d", "effect": "deny", "actions": ["*"], "resources": ["*"]}]}
    pv = repo.put_policy(parent["id"], "plain", plain, actor="t")["version"]
    repo.activate_policy(parent["id"], "plain", pv, actor="t", approved=g)
    assert az.check(child["id"], u, "data.export", "dataset:1").allowed
    assert not az.check(parent["id"], p, "data.export", "dataset:1").allowed


def test_guardrail_allow_statements_are_ignored_in_children(core):
    parent = core.orgs.create("parent", "Parent")
    child = core.orgs.create("child", "Child", parent_id=parent["id"])
    u = core.principals.create_user(child["id"], "kid", password=STRONG)["id"]
    from identity_core.authz.repo import ApprovalGrant

    doc = {"schema_version": 2, "guardrail": True, "statements": [{"id": "gift", "effect": "allow", "actions": ["*"], "resources": ["*"]}]}
    v = core.authz_repo.put_policy(parent["id"], "g", doc, actor="t")["version"]
    core.authz_repo.activate_policy(parent["id"], "g", v, actor="t", approved=ApprovalGrant("t"))
    assert not core.authorizer.check(child["id"], u, "doc.read", "doc:1").allowed


def test_policy_versions_activation_rollback_and_approval(env, granted):
    r = env.repo
    d1 = {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"]}]}
    d2 = {"schema_version": 2, "statements": [{"id": "a", "effect": "deny", "actions": ["doc.read"], "resources": ["doc:*"]}]}
    v1 = r.put_policy(env.a, "p", d1, actor="t")["version"]
    v2 = r.put_policy(env.a, "p", d2, actor="t")["version"]
    assert (v1, v2) == (1, 2)
    with pytest.raises(ApprovalRequired):
        r.activate_policy(env.a, "p", v1, actor="t")
    r.activate_policy(env.a, "p", v1, actor="t", approved=granted)
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    r.activate_policy(env.a, "p", v2, actor="t", approved=granted)
    assert check(env, env.alice, "doc.read", "doc:1").reason == "explicit_deny"
    out = r.rollback_policy(env.a, "p", actor="t", approved=granted)
    assert out["version"] == 1 and check(env, env.alice, "doc.read", "doc:1").allowed
    assert r.get_policy(env.a, "p")["version"] == 1 and [x["active"] for x in r.list_policies(env.a)] == [True, False]
    with pytest.raises(NotFound):
        r.activate_policy(env.a, "p", 9, actor="t", approved=granted)


@pytest.mark.parametrize("doc", [
    {}, {"schema_version": 9, "statements": []}, {"schema_version": 2}, {"schema_version": 2, "statements": [1]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "maybe", "actions": ["x"], "resources": ["*"]}]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": [], "resources": ["*"]}]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["BAD"], "resources": ["*"]}]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["x"], "resources": ["nocolon"]}]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["x"], "resources": ["*"], "condition": "1 +"}]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["x"], "resources": ["*"], "subjects": ["root"]}]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["x"], "resources": ["*"], "extra": 1}]},
    {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["x"], "resources": ["*"]}] * 2},
    {"schema_version": 2, "unknown": 1, "statements": []},
])
def test_invalid_policy_documents_rejected(env, doc):
    with pytest.raises(PolicyError):
        env.repo.put_policy(env.a, "p", doc, actor="t")


def test_policy_migration_v1_to_v2(env, granted):
    legacy = {"schema_version": 1, "rules": [
        {"id": "r1", "effect": "permit", "action": "doc.read", "resource": "doc:*", "when": {"resource.dept": "eng", "subject.level": 3}},
        {"id": "r2", "effect": "forbid", "action": "doc.delete", "resource": "*", "subject": "kind:user"}]}
    env.repo.put_legacy_policy(env.a, "old", legacy, actor="t")
    with pytest.raises(ValidationError) as e:
        env.repo.activate_policy(env.a, "old", 1, actor="t", approved=granted)
    assert e.value.code == "needs_migration"
    dry = env.repo.migrate_policy(env.a, "old", 1, actor="t", dry_run=True)
    assert dry["new_version"] is None and dry["document"]["statements"][0]["condition"] == 'resource.dept == "eng" and subject.level == 3'
    out = env.repo.migrate_policy(env.a, "old", 1, actor="t")
    assert out["new_version"] == 2 and out["from_schema"] == 1
    assert env.repo.get_policy(env.a, "old", 1)["document"] == legacy  # original preserved
    env.repo.activate_policy(env.a, "old", 2, actor="t", approved=granted)
    env.repo.put_resource(env.a, "doc:1", attrs={"dept": "eng"}, actor="t")
    env.core.principals.update(env.a, env.alice, attrs={"level": 3}, actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    assert check(env, env.alice, "doc.delete", "doc:1").reason == "explicit_deny"


def test_migration_rejects_garbage():
    from identity_core.authz import policy as pol

    for bad in ({"schema_version": 1}, {"schema_version": 1, "rules": [{"effect": "x"}]}, {"schema_version": 1, "rules": [{"id": "a", "effect": "permit", "when": [1]}]},
                {"schema_version": 1, "rules": [{"id": "a", "effect": "permit", "when": {"a.b": {"x": 1}}}]}, {"schema_version": 5}, {"schema_version": "1"}, []):
        with pytest.raises(PolicyError):
            pol.migrate_document(bad)


def test_conflict_detection(env):
    out = env.repo.put_policy(env.a, "p", {"schema_version": 2, "statements": [
        {"id": "allow-all", "effect": "allow", "actions": ["doc.*"], "resources": ["doc:*"]},
        {"id": "deny-del", "effect": "deny", "actions": ["doc.delete"], "resources": ["doc:*"]},
        {"id": "shadow", "effect": "allow", "actions": ["doc.delete"], "resources": ["doc:7"]},
        {"id": "dup1", "effect": "allow", "actions": ["x.y"], "resources": ["*"]},
        {"id": "dup2", "effect": "allow", "actions": ["x.y"], "resources": ["*"]},
        {"id": "c1", "effect": "allow", "actions": ["q.r"], "resources": ["*"], "condition": "resource.k == 'a'"},
        {"id": "c2", "effect": "deny", "actions": ["q.r"], "resources": ["*"], "condition": "resource.k == 'b'"},
        {"id": "c3", "effect": "deny", "actions": ["q.r"], "resources": ["*"], "condition": "resource.z > 1"},
        {"id": "unsat", "effect": "deny", "actions": ["u.v"], "resources": ["*"], "condition": "resource.k == 'a' and resource.k == 'b'"},
        {"id": "other", "effect": "deny", "actions": ["image.*"], "resources": ["image:*"]},
    ]}, actor="t")
    kinds = {(f["kind"], tuple(sorted(f["statements"]))) for f in out["findings"]}
    assert ("conflict", ("p@v1:allow-all", "p@v1:deny-del")) in kinds
    assert ("shadowed_allow", ("p@v1:deny-del", "p@v1:shadow")) in kinds
    assert ("duplicate", ("p@v1:dup1", "p@v1:dup2")) in kinds
    assert ("conflict", ("p@v1:c1", "p@v1:c3")) in kinds
    assert ("unsatisfiable", ("p@v1:unsat",)) in kinds
    assert not any("p@v1:c1" in s and "p@v1:c2" in s for _, s in kinds)  # provably disjoint conditions are not reported
    assert not any("p@v1:other" in s for _, s in kinds)


def test_pattern_coverage_properties():
    from identity_core.authz.patterns import action_covers, action_matches, resource_covers, resource_matches

    for p, q, exp in [("*", "a.b", True), ("a.*", "a.b", True), ("a.*", "a.*", True), ("a.*", "a.b.*", True), ("a.b.*", "a.*", False), ("a.*", "ab.c", False),
                      ("a.b", "a.b", True), ("a.b", "a.*", False), ("a.*", "*", False)]:
        assert action_covers(p, q) is exp, (p, q)
    assert action_matches("a.*", "a.b") and not action_matches("a.*", "a") and not action_matches("a.*", "ab.c")
    for p, q, exp in [("*", "doc:1", True), ("doc:*", "doc:1", True), ("doc:*", "docs:1", False), ("doc:1", "doc:1", True), ("doc:1", "doc:*", False)]:
        assert resource_covers(p, q) is exp, (p, q)
    assert resource_matches("doc:*", "doc:9") and not resource_matches("doc:*", "docs:9")


# ------------------------------------------------------------------ ReBAC
DOC_NS = {"name": "doc", "relations": {
    "owner": {}, "banned": {},
    "parent": {},
    "editor": {"rewrite": {"union": [{"this": {}}, {"computed": "owner"}]}},
    "viewer": {"rewrite": {"union": [{"this": {}}, {"computed": "editor"}, {"tupleset": {"relation": "parent", "computed": "viewer"}}]}},
}, "actions": {"doc.read": {"allow": "viewer", "deny": "banned"}, "doc.write": {"allow": "editor"}}}
FOLDER_NS = {"name": "folder", "relations": {"parent": {}, "viewer": {"rewrite": {"union": [{"this": {}}, {"tupleset": {"relation": "parent", "computed": "viewer"}}]}}}}


def tup(obj, rel, subj, srel=""):
    return {"object": obj, "relation": rel, "subject": subj, "subject_relation": srel}


def test_rebac_union_computed_and_tupleset(env):
    r = env.repo
    r.put_namespace(env.a, DOC_NS, actor="t")
    r.put_namespace(env.a, FOLDER_NS, actor="t")
    r.write_tuples(env.a, writes=[tup("doc:1", "owner", env.alice), tup("doc:1", "viewer", env.bob), tup("doc:2", "parent", "folder:f"), tup("folder:f", "viewer", env.bob)], actor="t")
    assert check(env, env.alice, "doc.write", "doc:1").allowed  # owner -> editor
    assert check(env, env.alice, "doc.read", "doc:1").allowed  # owner -> editor -> viewer
    assert check(env, env.bob, "doc.read", "doc:1").allowed and not check(env, env.bob, "doc.write", "doc:1").allowed
    d = check(env, env.bob, "doc.read", "doc:2")  # folder viewer -> doc viewer through parent
    assert d.allowed and "folder:f#viewer" in d.matches[0].detail
    assert not check(env, env.alice, "doc.read", "doc:2").allowed


def test_rebac_deny_relation_overrides(env):
    r = env.repo
    r.put_namespace(env.a, DOC_NS, actor="t")
    r.write_tuples(env.a, writes=[tup("doc:1", "owner", env.alice), tup("doc:1", "banned", env.alice)], actor="t")
    d = check(env, env.alice, "doc.read", "doc:1")
    assert not d.allowed and d.reason == "explicit_deny"
    assert check(env, env.alice, "doc.write", "doc:1").allowed  # banned is only wired to doc.read


def test_rebac_groups_as_usersets_and_wildcard(env):
    r, g = env.repo, env.core.groups
    r.put_namespace(env.a, DOC_NS, actor="t")
    team = g.create(env.a, "team")["id"]
    g.add_member(env.a, team, env.alice, actor="t")
    r.write_tuples(env.a, writes=[tup("doc:1", "viewer", team), tup("doc:2", "viewer", f"group:{team}", "member"), tup("doc:3", "viewer", "*")], actor="t")
    for d in ("doc:1", "doc:2", "doc:3"):
        assert check(env, env.alice, "doc.read", d).allowed, d
    assert not check(env, env.bob, "doc.read", "doc:1").allowed
    assert not check(env, env.bob, "doc.read", "doc:2").allowed
    assert check(env, env.bob, "doc.read", "doc:3").allowed  # '*' means every principal of THIS org
    assert not check(env, env.mallory, "doc.read", "doc:3", org=env.a).allowed  # but never another tenant's


def test_rebac_userset_chain_and_cycle_safety(env):
    r = env.repo
    ns = {"name": "team", "relations": {"member": {}}}
    r.put_namespace(env.a, ns, actor="t")
    r.put_namespace(env.a, {"name": "doc", "relations": {"viewer": {}}, "actions": {"doc.read": {"allow": "viewer"}}}, actor="t")
    r.write_tuples(env.a, writes=[
        tup("team:a", "member", "team:b", "member"), tup("team:b", "member", "team:c", "member"), tup("team:c", "member", "team:a", "member"),  # a cycle
        tup("team:c", "member", env.alice), tup("doc:1", "viewer", "team:a", "member")], actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    assert not check(env, env.bob, "doc.read", "doc:1").allowed  # terminates, no grant


def test_rebac_intersection_and_exclusion(env):
    r = env.repo
    r.put_namespace(env.a, {"name": "doc", "relations": {
        "reader": {}, "approved": {}, "blocked": {},
        "both": {"rewrite": {"intersection": [{"computed": "reader"}, {"computed": "approved"}]}},
        "visible": {"rewrite": {"exclusion": {"base": {"computed": "reader"}, "subtract": {"computed": "blocked"}}}}},
        "actions": {"doc.both": {"allow": "both"}, "doc.view": {"allow": "visible"}}}, actor="t")
    r.write_tuples(env.a, writes=[tup("doc:1", "reader", env.alice), tup("doc:1", "approved", env.alice), tup("doc:1", "reader", env.bob),
                                  tup("doc:1", "blocked", env.bob)], actor="t")
    assert check(env, env.alice, "doc.both", "doc:1").allowed and not check(env, env.bob, "doc.both", "doc:1").allowed
    assert check(env, env.alice, "doc.view", "doc:1").allowed and not check(env, env.bob, "doc.view", "doc:1").allowed


def test_rebac_budget_exceeded_fails_closed(env):
    r = env.repo
    r.put_namespace(env.a, {"name": "n", "relations": {"parent": {}, "x": {"rewrite": {"union": [{"this": {}}, {"tupleset": {"relation": "parent", "computed": "x"}}]}}, "banned": {"rewrite": {"tupleset": {"relation": "parent", "computed": "banned"}}}},
                            "actions": {"n.use": {"allow": "x", "deny": "banned"}}}, actor="t")
    writes = [tup(f"n:{i}", "parent", f"n:{i + 1}") for i in range(60)] + [tup("n:60", "x", env.alice)]
    r.write_tuples(env.a, writes=writes, actor="t")
    d = check(env, env.alice, "n.use", "n:0")
    assert not d.allowed and d.errors  # chain deeper than the limit: not granted
    d = check(env, env.alice, "n.use", "n:40")  # within depth
    assert d.allowed or d.errors


def test_rebac_hierarchy_uses_resource_parent_implicitly(env):
    r = env.repo
    r.put_namespace(env.a, DOC_NS, actor="t")
    r.put_namespace(env.a, FOLDER_NS, actor="t")
    r.put_resource(env.a, "folder:f", actor="t")
    r.put_resource(env.a, "doc:1", parent_ref="folder:f", actor="t")
    r.write_tuples(env.a, writes=[tup("folder:f", "viewer", env.bob)], actor="t")
    assert check(env, env.bob, "doc.read", "doc:1").allowed
    r.put_resource(env.a, "doc:1", parent_ref=None, actor="t")
    assert not check(env, env.bob, "doc.read", "doc:1").allowed


def test_rebac_expand(env):
    r = env.repo
    r.put_namespace(env.a, DOC_NS, actor="t")
    r.write_tuples(env.a, writes=[tup("doc:1", "owner", env.alice), tup("doc:1", "viewer", env.bob)], actor="t")
    tree = env.az.expand(env.a, "doc:1", "viewer")
    flat = str(tree)
    assert env.alice in flat and env.bob in flat and tree["tree"]["op"] == "union"
    r.write_tuples(env.a, writes=[tup("doc:1", "parent", "doc:1")], actor="t")  # self-parent: cycle
    assert "cycle" in str(env.az.expand(env.a, "doc:1", "viewer"))


def test_namespace_and_tuple_validation(env):
    r = env.repo
    for bad in ({}, {"name": "group", "relations": {"a": {}}}, {"name": "d", "relations": {}},
                {"name": "d", "relations": {"a": {"rewrite": {"computed": "a"}}}},
                {"name": "d", "relations": {"a": {"rewrite": {"computed": "b"}}, "b": {"rewrite": {"computed": "a"}}}},
                {"name": "d", "relations": {"a": {"rewrite": {"computed": "zzz"}}}},
                {"name": "d", "relations": {"a": {}}, "actions": {"d.x": {"allow": "nope"}}},
                {"name": "d", "relations": {"a": {"rewrite": {"bogus": 1}}}},
                {"name": "d", "relations": {"a": {"rewrite": {"union": []}}}}):
        with pytest.raises(PolicyError):
            r.put_namespace(env.a, bad, actor="t")
    r.put_namespace(env.a, DOC_NS, actor="t")
    for bad in (tup("doc:1", "nope", env.alice), tup("doc:1", "viewer", env.mallory), tup("badref", "viewer", env.alice), tup("doc:1", "Viewer", env.alice),
                tup("doc:1", "viewer", "nocolon")):
        with pytest.raises((ValidationError, NotFound)):
            r.write_tuples(env.a, writes=[bad], actor="t")
    r.write_tuples(env.a, writes=[tup("doc:1", "viewer", env.alice)], actor="t")
    assert len(r.list_tuples(env.a, obj="doc:1")) == 1
    assert r.get_namespace(env.a, "doc")["version"] == 1
    r.put_namespace(env.a, DOC_NS, actor="t")
    assert r.list_namespaces(env.a) == [{"name": "doc", "version": 2}]


def test_tuple_write_is_atomic(env):
    r = env.repo
    r.put_namespace(env.a, DOC_NS, actor="t")
    with pytest.raises((ValidationError, NotFound)):
        r.write_tuples(env.a, writes=[tup("doc:1", "viewer", env.alice), tup("doc:1", "viewer", env.mallory)], actor="t")
    assert r.list_tuples(env.a) == []


def test_tuple_expiry(env, clock):
    r = env.repo
    r.put_namespace(env.a, DOC_NS, actor="t")
    r.write_tuples(env.a, writes=[{**tup("doc:1", "viewer", env.alice), "expires_at": clock.now() + 50}], actor="t")
    assert check(env, env.alice, "doc.read", "doc:1").allowed
    clock.advance(51)
    assert not check(env, env.alice, "doc.read", "doc:1").allowed


# ------------------------------------------------------------------ delegation
def test_delegation_requires_delegator_to_hold_permission_and_expires(env, clock):
    r = env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    with pytest.raises(ValidationError) as e:
        r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=60, actor="t")
    assert e.value.code == "cannot_delegate"
    r.assign_role(env.a, env.alice, "reader", actor="t")
    dg = r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=60, actor="t")
    d = check(env, env.bob, "doc.read", "doc:1")
    assert d.allowed and d.matches[0].source == "delegation"
    assert not check(env, env.bob, "doc.read", "doc:2").allowed  # scope is only doc:1
    assert not check(env, env.bob, "doc.write", "doc:1").allowed  # and only the delegated action
    clock.advance(61)
    assert not check(env, env.bob, "doc.read", "doc:1").allowed
    assert dg["id"]


def test_delegation_dies_when_delegator_loses_permission_or_is_denied(env):
    r = env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    asg = r.assign_role(env.a, env.alice, "reader", actor="t")
    r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=600, actor="t")
    assert check(env, env.bob, "doc.read", "doc:1").allowed
    r.revoke_assignment(env.a, asg["id"], actor="t")
    assert not check(env, env.bob, "doc.read", "doc:1").allowed
    r.assign_role(env.a, env.alice, "reader", actor="t")
    assert check(env, env.bob, "doc.read", "doc:1").allowed
    env.core.principals.transition(env.a, env.alice, "suspended", actor="t")
    assert not check(env, env.bob, "doc.read", "doc:1").allowed


def test_explicit_deny_cannot_be_bypassed_by_delegation(env):
    r = env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    r.assign_role(env.a, env.alice, "reader", actor="t")
    r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=600, actor="t")
    assert check(env, env.bob, "doc.read", "doc:1").allowed
    r.assign_role(env.a, env.bob, "reader", effect="deny", actor="t")
    assert check(env, env.bob, "doc.read", "doc:1").reason == "explicit_deny"
    # a deny on the delegator also removes the delegated right
    r2 = env.core.principals.create_user(env.a, "carol", password=STRONG)["id"]
    r.delegate(env.a, env.alice, r2, ["doc.read"], "doc:1", ttl_seconds=600, actor="t")
    assert check(env, r2, "doc.read", "doc:1").allowed
    r.assign_role(env.a, env.alice, "reader", effect="deny", actor="t")
    assert not check(env, r2, "doc.read", "doc:1").allowed


def test_redelegation_chain_rules(env):
    r = env.repo
    carol = env.core.principals.create_user(env.a, "carol", password=STRONG)["id"]
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    r.assign_role(env.a, env.alice, "reader", actor="t")
    r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=600, redelegate=False, actor="t")
    with pytest.raises(ValidationError):  # bob may use it but not pass it on
        r.delegate(env.a, env.bob, carol, ["doc.read"], "doc:1", ttl_seconds=600, actor="t")
    r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:2", ttl_seconds=600, redelegate=True, actor="t")
    r.delegate(env.a, env.bob, carol, ["doc.read"], "doc:2", ttl_seconds=600, actor="t")
    assert check(env, carol, "doc.read", "doc:2").allowed
    assert not check(env, carol, "doc.read", "doc:1").allowed


def test_delegation_validation_and_cross_tenant(env):
    r = env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    r.assign_role(env.a, env.alice, "reader", actor="t")
    for kw in (dict(actions=["doc.*"]), dict(actions=[]), dict(actions=["doc.read"], ttl=0), dict(actions=["doc.read"], ttl=10**9)):
        with pytest.raises(ValidationError):
            r.delegate(env.a, env.alice, env.bob, kw["actions"], "doc:1", ttl_seconds=kw.get("ttl", 60), actor="t")
    with pytest.raises(NotFound):
        r.delegate(env.a, env.alice, env.mallory, ["doc.read"], "doc:1", ttl_seconds=60, actor="t")
    with pytest.raises(ValidationError):
        r.delegate(env.a, env.alice, env.alice, ["doc.read"], "doc:1", ttl_seconds=60, actor="t")
    dg = r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=60, actor="t")
    with pytest.raises(NotFound):
        r.revoke_delegation(env.b, dg["id"], actor="t")
    r.revoke_delegation(env.a, dg["id"], actor="t")
    assert not check(env, env.bob, "doc.read", "doc:1").allowed
    assert r.list_delegations(env.a, principal=env.bob)[0]["state"] == "revoked"


def test_delegation_loop_terminates(env):
    r = env.repo
    r.create_role(env.a, "reader", ["doc.read"], actor="t")
    r.assign_role(env.a, env.alice, "reader", actor="t")
    r.delegate(env.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=600, redelegate=True, actor="t")
    env.core.db.execute("INSERT INTO delegations VALUES('dlg_x',?,?,?,'[\"doc.read\"]','doc:1',9999999999,1,'active','t',0)", (env.a, env.bob, env.alice))
    r.revoke_assignment(env.a, r.list_assignments(env.a, env.alice)[0]["id"], actor="t")
    assert not check(env, env.alice, "doc.read", "doc:1").allowed  # alice<->bob loop grants nothing
    assert not check(env, env.bob, "doc.read", "doc:1").allowed


# ------------------------------------------------------------------ explanation
def test_decision_explanations(env, granted):
    env.repo.create_role(env.a, "reader", ["doc.read"], actor="t")
    env.repo.assign_role(env.a, env.alice, "reader", actor="t")
    d = check(env, env.alice, "doc.read", "doc:1").to_dict()
    assert d["allowed"] and d["matched"][0]["source"] == "rbac" and "reader" in d["explanation"]
    d = check(env, env.bob, "doc.read", "doc:1").to_dict()
    assert not d["allowed"] and d["explanation"].startswith("denied: no rule")
    assert check(env, env.mallory, "doc.read", "doc:1").to_dict()["explanation"] == "denied: cross_tenant"
