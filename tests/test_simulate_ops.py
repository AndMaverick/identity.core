"""Every hypothetical operation `simulate` accepts: its effect on a decision, and that nothing persists."""

from __future__ import annotations

import pytest

from identity_core.authz.repo import ApprovalGrant
from identity_core.errors import Conflict, ValidationError
from tests.test_authz_engine import DOC_NS, tup

GRANT = ApprovalGrant("t")


@pytest.fixture
def env(core, world):
    r = core.authz_repo
    alice = world.user(world.a, "alice")["id"]
    bob = world.user(world.a, "bob")["id"]
    grp = core.groups.create(world.a, "eng")["id"]
    r.create_role(world.a, "rd", ["doc.read"], actor="t")
    r.put_namespace(world.a, DOC_NS, actor="t")
    r.put_resource(world.a, "doc:1", actor="t")

    class E:
        pass

    e = E()
    e.core, e.w, e.r, e.az, e.alice, e.bob, e.grp = core, world, r, core.authorizer, alice, bob, grp
    return e


def sim(e, change, subject=None, action="doc.read", resource="doc:1"):
    out = e.az.simulate(e.w.a, [change], [{"subject": subject or e.alice, "action": action, "resource": resource}])
    return out["results"][0]


def test_revoke_assignment_removes_a_grant_hypothetically(env):
    a = env.r.assign_role(env.w.a, env.alice, "rd", actor="t")
    res = sim(env, {"op": "revoke_assignment", "id": a["id"]})
    assert res["before"]["allowed"] and not res["after"]["allowed"]
    assert env.az.check(env.w.a, env.alice, "doc.read", "doc:1").allowed  # still granted for real


def test_remove_member_drops_group_derived_access(env):
    env.r.assign_role(env.w.a, env.grp, "rd", actor="t")
    env.core.groups.add_member(env.w.a, env.grp, env.alice, actor="t")
    res = sim(env, {"op": "remove_member", "group": env.grp, "member": env.alice})
    assert res["before"]["allowed"] and not res["after"]["allowed"]
    assert [m["member_id"] for m in env.core.groups.members(env.w.a, env.grp)] == [env.alice]


def test_write_and_delete_tuple(env):
    res = sim(env, {"op": "write_tuple", "tuple": tup("doc:1", "viewer", env.alice)})
    assert not res["before"]["allowed"] and res["after"]["allowed"]
    assert env.r.list_tuples(env.w.a) == []
    env.r.write_tuples(env.w.a, writes=[tup("doc:1", "viewer", env.bob)], actor="t")
    res = sim(env, {"op": "delete_tuple", "tuple": tup("doc:1", "viewer", env.bob)}, subject=env.bob)
    assert res["before"]["allowed"] and not res["after"]["allowed"]
    assert len(env.r.list_tuples(env.w.a)) == 1


def test_put_and_delete_resource_change_inheritance(env):
    env.r.put_resource(env.w.a, "folder:f", actor="t")
    env.r.assign_role(env.w.a, env.alice, "rd", scope="folder:f", actor="t")
    res = sim(env, {"op": "put_resource", "ref": "doc:1", "parent_ref": "folder:f"})
    assert not res["before"]["allowed"] and res["after"]["allowed"]
    env.r.put_resource(env.w.a, "doc:1", parent_ref="folder:f", actor="t")
    assert env.az.check(env.w.a, env.alice, "doc.read", "doc:1").allowed
    with pytest.raises(Conflict):  # a resource with children cannot be deleted, in simulation either
        sim(env, {"op": "delete_resource", "ref": "folder:f"})
    env.r.put_resource(env.w.a, "folder:g", actor="t")
    sim(env, {"op": "delete_resource", "ref": "folder:g"})
    assert [x["ref"] for x in env.r.list_resources(env.w.a)] == ["doc:1", "folder:f", "folder:g"]


def test_deactivate_policy(env):
    doc = {"schema_version": 2, "statements": [{"id": "s", "effect": "allow", "actions": ["doc.read"], "resources": ["*"]}]}
    v = env.r.put_policy(env.w.a, "p", doc, actor="t")["version"]
    env.r.activate_policy(env.w.a, "p", v, actor="t", approved=GRANT)
    res = sim(env, {"op": "deactivate_policy", "name": "p"})
    assert res["before"]["allowed"] and not res["after"]["allowed"]
    assert env.az.check(env.w.a, env.alice, "doc.read", "doc:1").allowed


def test_delegate_and_revoke_delegation(env):
    env.r.assign_role(env.w.a, env.alice, "rd", actor="t")
    res = sim(env, {"op": "delegate", "delegator": env.alice, "delegatee": env.bob, "actions": ["doc.read"], "scope": "doc:1"}, subject=env.bob)
    assert not res["before"]["allowed"] and res["after"]["allowed"]
    assert env.r.list_delegations(env.w.a) == []
    d = env.r.delegate(env.w.a, env.alice, env.bob, ["doc.read"], "doc:1", ttl_seconds=600, actor="t")
    res = sim(env, {"op": "revoke_delegation", "id": d["id"]}, subject=env.bob)
    assert res["before"]["allowed"] and not res["after"]["allowed"]
    assert env.az.check(env.w.a, env.bob, "doc.read", "doc:1").allowed


@pytest.mark.parametrize("change", [
    {"op": "nonsense"}, {"op": "assign_role"}, {"op": "write_tuple"}, {"no_op": 1}, [], "assign_role",
])
def test_bad_changes_are_validation_errors_and_leave_no_trace(env, change):
    before = env.core.changes.revision(env.w.a)
    with pytest.raises(ValidationError):
        env.az.simulate(env.w.a, [change], [{"subject": env.alice, "action": "doc.read", "resource": "doc:1"}])
    assert env.core.changes.revision(env.w.a) == before


def test_size_limits(env):
    with pytest.raises(ValidationError):
        env.az.simulate(env.w.a, [{"op": "add_member", "group": env.grp, "member": env.alice}] * 101, [])
    with pytest.raises(ValidationError):
        env.az.simulate(env.w.a, [], [{"subject": env.alice, "action": "a.b", "resource": "doc:1"}] * 201)
