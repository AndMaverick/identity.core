"""Approval workflow: separation of duties, distinct approvers, expiry, rejection, execution capability, failure recording."""

from __future__ import annotations

import base64
import threading

import pytest

from identity_core.authn.totp import totp
from identity_core.authz.repo import ApprovalGrant
from identity_core.errors import ApprovalRequired, Conflict, NotFound, PermissionDenied, StateError, ValidationError
from tests.conftest import STRONG, make_settings


class Env:
    def __init__(self, core, world):
        self.core, self.w, self.a, self.b = core, world, world.a, world.b
        self.ap = core.approvals
        self.repo = core.authz_repo
        self.req = world.user(self.a, "requester")["id"]
        self.app1 = world.user(self.a, "approver1")["id"]
        self.app2 = world.user(self.a, "approver2")["id"]
        self.target = world.user(self.a, "target")["id"]
        self.outsider = world.user(self.b, "outsider")["id"]
        for u in (self.app1, self.app2):
            self.repo.assign_role(self.a, u, "approver", actor="t")

    def grant_admin(self, *, required=None):
        return self.ap.request(self.a, "grant_role", {"subject": self.target, "role": "org_admin"}, requested_by=self.req, required=required)

    def is_admin(self, pid=None):
        return self.core.authorizer.check_uncached(self.a, pid or self.target, "org.users.create", f"org:{self.a}").allowed


@pytest.fixture
def env(core, world):
    return Env(core, world)


# ------------------------------------------------------------------ separation of duties
def test_requester_cannot_approve_even_when_they_hold_the_approver_role(env):
    env.repo.assign_role(env.a, env.req, "approver", actor="t")
    r = env.grant_admin()
    with pytest.raises(PermissionDenied, match="own change"):
        env.ap.decide(env.a, r["id"], env.req, "approve")
    with pytest.raises(PermissionDenied):
        env.ap.decide(env.a, r["id"], env.req, "reject")  # nor veto-by-self to manipulate state
    assert env.ap.get(env.a, r["id"])["state"] == "pending" and not env.is_admin()


def test_approver_must_hold_the_approval_permission_and_denial_is_reported(env):
    r = env.grant_admin()
    for who in (env.target, env.outsider, "usr_nonexistent"):
        with pytest.raises(PermissionDenied):
            env.ap.decide(env.a, r["id"], who, "approve")
    assert len(env.core.events.query(env.a, kind="admin_denied")) == 3  # recorded although the call raised
    assert env.ap.get(env.a, r["id"])["votes"] == [] and not env.is_admin()


def test_an_explicit_deny_on_the_approve_permission_blocks_an_otherwise_valid_approver(env):
    env.repo.create_role(env.a, "no_approve", ["org.approvals.approve"], actor="t")
    env.repo.assign_role(env.a, env.app1, "no_approve", effect="deny", actor="t")
    r = env.grant_admin()
    with pytest.raises(PermissionDenied):
        env.ap.decide(env.a, r["id"], env.app1, "approve")


def test_suspended_approver_cannot_approve(env):
    r = env.grant_admin()
    env.core.principals.transition(env.a, env.app1, "suspended", actor="t")
    with pytest.raises(PermissionDenied):
        env.ap.decide(env.a, r["id"], env.app1, "approve")


def test_approval_permission_lost_between_votes_is_enforced_at_each_vote(env):
    r = env.grant_admin(required=2)
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    asg = next(x for x in env.repo.list_assignments(env.a, env.app2))
    env.repo.revoke_assignment(env.a, asg["id"], actor="t")
    with pytest.raises(PermissionDenied):
        env.ap.decide(env.a, r["id"], env.app2, "approve")
    assert not env.is_admin()


def test_cross_tenant_requests_are_invisible_and_cannot_be_decided(env):
    r = env.grant_admin()
    with pytest.raises(NotFound):
        env.ap.get(env.b, r["id"])
    with pytest.raises(NotFound):
        env.ap.decide(env.b, r["id"], env.outsider, "approve")
    with pytest.raises(NotFound):
        env.ap.cancel(env.b, r["id"], actor=env.req)
    assert env.ap.list(env.b) == [] and [x["id"] for x in env.ap.list(env.a)] == [r["id"]]


# ------------------------------------------------------------------ distinct approvers and counts
def test_two_approvals_are_required_and_the_same_approver_cannot_vote_twice(env):
    r = env.grant_admin(required=2)
    out = env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert out["state"] == "pending" and not env.is_admin()
    with pytest.raises(Conflict, match="already voted"):
        env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert env.ap.get(env.a, r["id"])["state"] == "pending" and not env.is_admin()
    out = env.ap.decide(env.a, r["id"], env.app2, "approve")
    assert out["state"] == "executed" and env.is_admin() and len(out["votes"]) == 2


def test_cannot_request_fewer_approvals_than_the_org_minimum(core, world):
    c = core.__class__.open(make_settings(approvals_required=2), vault=core.vault, clock=core.clock)
    try:
        w = type(world)(c)
        u = w.user(w.a, "u")["id"]
        t = w.user(w.a, "t")["id"]
        for bad in (1, 0, -1, 11, True, 2.0, "2"):
            with pytest.raises(ValidationError):
                c.approvals.request(w.a, "reset_mfa", {"principal": t}, requested_by=u, required=bad)  # type: ignore[arg-type]
        assert c.approvals.request(w.a, "reset_mfa", {"principal": t}, requested_by=u)["required"] == 2  # default is the minimum
    finally:
        c.close()


def test_one_rejection_ends_the_request_and_later_votes_fail(env):
    r = env.grant_admin(required=2)
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    out = env.ap.decide(env.a, r["id"], env.app2, "reject", reason="not justified")
    assert out["state"] == "rejected" and [v["decision"] for v in out["votes"]] == ["approve", "reject"] and not env.is_admin()
    env.repo.assign_role(env.a, env.target, "approver", actor="t")
    with pytest.raises(StateError):
        env.ap.decide(env.a, r["id"], env.target, "approve")


def test_decision_value_is_validated(env):
    r = env.grant_admin()
    for bad in ("", "APPROVE", "yes", None, True):
        with pytest.raises(ValidationError):
            env.ap.decide(env.a, r["id"], env.app1, bad)  # type: ignore[arg-type]
    assert env.ap.get(env.a, r["id"])["votes"] == []


def test_unknown_request_id(env):
    for rid in ("apr_nope", "", "x" * 600):
        with pytest.raises(NotFound):
            env.ap.decide(env.a, rid, env.app1, "approve")


# ------------------------------------------------------------------ expiry and cancellation
def test_expired_request_cannot_be_approved_and_is_marked_expired(env, clock, core):
    r = env.grant_admin()
    clock.advance(core.settings.approval_ttl)
    with pytest.raises(StateError, match="expired"):
        env.ap.decide(env.a, r["id"], env.app1, "approve")
    got = env.ap.get(env.a, r["id"])
    assert got["state"] == "expired" and got["votes"] == [] and not env.is_admin()
    assert any(e["action"] == "approval.expire" for e in core.audit.query(env.a, limit=200))


def test_request_one_second_before_expiry_still_works(env, clock, core):
    r = env.grant_admin()
    clock.advance(core.settings.approval_ttl - 1)
    assert env.ap.decide(env.a, r["id"], env.app1, "approve")["state"] == "executed"


def test_partial_approvals_do_not_survive_expiry(env, clock, core):
    r = env.grant_admin(required=2)
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    clock.advance(core.settings.approval_ttl + 1)
    with pytest.raises(StateError):
        env.ap.decide(env.a, r["id"], env.app2, "approve")
    assert not env.is_admin()


def test_only_the_requester_can_cancel_and_only_while_pending(env):
    r = env.grant_admin()
    with pytest.raises(PermissionDenied):
        env.ap.cancel(env.a, r["id"], actor=env.app1)
    assert env.ap.cancel(env.a, r["id"], actor=env.req)["state"] == "cancelled"
    with pytest.raises(StateError):
        env.ap.cancel(env.a, r["id"], actor=env.req)
    with pytest.raises(StateError):
        env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert not env.is_admin()


def test_executed_request_is_final(env):
    r = env.grant_admin()
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    for fn in (lambda: env.ap.decide(env.a, r["id"], env.app2, "approve"), lambda: env.ap.decide(env.a, r["id"], env.app2, "reject"),
               lambda: env.ap.cancel(env.a, r["id"], actor=env.req)):
        with pytest.raises(StateError):
            fn()
    assert len(env.repo.list_assignments(env.a, env.target)) == 1  # executed exactly once


def test_concurrent_final_approvals_execute_the_change_exactly_once(env):
    r = env.grant_admin(required=2)
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    third = env.w.user(env.a, "approver3")["id"]
    env.repo.assign_role(env.a, third, "approver", actor="t")
    out: list = []

    def go(who):
        try:
            out.append(env.ap.decide(env.a, r["id"], who, "approve")["state"])
        except Exception as e:
            out.append(type(e).__name__)

    th = [threading.Thread(target=go, args=(w,)) for w in (env.app2, third, env.app2)]
    [t.start() for t in th]
    [t.join() for t in th]
    assert out.count("executed") == 1
    assert len(env.repo.list_assignments(env.a, env.target)) == 1 and env.is_admin()


# ------------------------------------------------------------------ request validation
@pytest.mark.parametrize("kind,payload", [
    ("nonsense", {}), ("grant_role", None), ("grant_role", []), ("grant_role", {"subject": "x"}), ("grant_role", {"role": "x"}),
    ("grant_role", {"subject": "x", "role": "y", "extra": 1}), ("grant_role", {"subject": 5, "role": "y"}),
    ("grant_role", {"subject": "x", "role": "y", "expires_at": "tomorrow"}), ("grant_role", {"subject": "x", "role": "y", "expires_at": True}),
    ("update_role", {"role": "x"}), ("update_role", {"role": "x", "permissions": "all"}),
    ("activate_policy", {"name": "p", "version": "1"}), ("activate_policy", {"name": "p", "version": True}), ("activate_policy", {"name": "p"}),
    ("reset_mfa", {}), ("delete_principal", {"principal": ["a"]}), ("deactivate_policy", {"name": "p", "version": 1}),
])
def test_malformed_requests_are_rejected_before_anything_is_stored(env, kind, payload):
    with pytest.raises(ValidationError):
        env.ap.request(env.a, kind, payload, requested_by=env.req)  # type: ignore[arg-type]
    assert env.ap.list(env.a) == []


def test_request_for_missing_or_suspended_org(env):
    with pytest.raises(NotFound):
        env.ap.request("org_nope", "reset_mfa", {"principal": env.target}, requested_by=env.req)
    env.core.orgs.set_state(env.a, "suspended")
    with pytest.raises(NotFound):
        env.grant_admin()


def test_listing_filters_orders_and_clamps(env):
    ids = [env.grant_admin()["id"] for _ in range(3)]
    env.ap.cancel(env.a, ids[0], actor=env.req)
    assert {r["id"] for r in env.ap.list(env.a, state="pending")} == set(ids[1:])
    assert [r["id"] for r in env.ap.list(env.a, state="cancelled")] == [ids[0]]
    assert len(env.ap.list(env.a, limit=0)) == 1 and len(env.ap.list(env.a, limit=10_000)) == 3


# ------------------------------------------------------------------ execution and the capability
def test_sensitive_changes_cannot_be_made_without_the_capability(env):
    for forged in (None, True, "apr_x", {"approval_id": "apr_x"}, 1, object()):
        with pytest.raises(ApprovalRequired):
            env.repo.assign_role(env.a, env.target, "org_admin", actor="t", approved=forged)
        with pytest.raises(ApprovalRequired):
            env.repo.activate_policy(env.a, "p", 1, actor="t", approved=forged)
    assert not env.is_admin()


def test_approved_grant_applies_with_the_approval_as_actor_and_invalidates_cached_decisions(env, core):
    assert not core.authorizer.check(env.a, env.target, "org.users.create", f"org:{env.a}").allowed  # populate cache
    r = env.grant_admin()
    out = env.ap.decide(env.a, r["id"], env.app1, "approve", reason="ticket 4411")
    assert out["state"] == "executed" and out["result"]["role"] == "org_admin" and out["decided_at"] is not None
    assert core.authorizer.check(env.a, env.target, "org.users.create", f"org:{env.a}").allowed
    entries = core.audit.query(env.a, limit=500)
    assert any(e["action"] == "approval.execute" and e["target"] == r["id"] for e in entries)
    assert any(e["action"] == "role.assign" and e["actor"] == f"approval:{r['id']}" for e in entries)
    assert core.audit.verify(env.a).ok


def test_grant_role_with_scope_and_expiry(env, clock):
    now = clock.now()
    r = env.ap.request(env.a, "grant_role", {"subject": env.target, "role": "org_admin", "expires_at": now + 100}, requested_by=env.req)
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert env.is_admin()
    clock.advance(101)
    assert not env.is_admin()


def test_update_sensitive_role_and_policy_changes(env, core):
    r = env.ap.request(env.a, "update_role", {"role": "org_admin", "permissions": ["org.users.*"]}, requested_by=env.req)
    out = env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert out["state"] == "executed" and env.repo.get_role(env.a, "org_admin")["permissions"] == ["org.users.*"]
    doc = {"schema_version": 2, "statements": [{"id": "a", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"]}]}
    v = env.repo.put_policy(env.a, "p", doc, actor="t")["version"]
    r = env.ap.request(env.a, "activate_policy", {"name": "p", "version": v}, requested_by=env.req)
    assert env.ap.decide(env.a, r["id"], env.app1, "approve")["state"] == "executed"
    assert core.authorizer.check_uncached(env.a, env.target, "doc.read", "doc:1").allowed
    r = env.ap.request(env.a, "deactivate_policy", {"name": "p"}, requested_by=env.req)
    assert env.ap.decide(env.a, r["id"], env.app1, "approve")["state"] == "executed"
    assert not core.authorizer.check_uncached(env.a, env.target, "doc.read", "doc:1").allowed


def test_reset_mfa_requires_approval_and_kills_sessions(env, core):
    info = core.mfa.begin_enrollment(env.a, env.target)
    secret = base64.b32decode(info["secret"] + "=" * (-len(info["secret"]) % 8))
    core.mfa.confirm_enrollment(env.a, env.target, totp(secret, core.clock.now()))
    core.clock.advance(31)
    done = core.auth.complete_mfa(core.auth.login("acme", "target", STRONG).mfa_token, code=totp(secret, core.clock.now()))
    assert core.mfa.enrolled(env.target)
    r = env.ap.request(env.a, "reset_mfa", {"principal": env.target}, requested_by=env.req)
    assert core.mfa.enrolled(env.target)  # nothing happens before approval
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert not core.mfa.enrolled(env.target)
    from identity_core.errors import TokenError

    with pytest.raises(TokenError):
        core.tokens.verify_access(done.tokens.access_token)


def test_delete_principal_via_approval(env, core):
    r = env.ap.request(env.a, "delete_principal", {"principal": env.target}, requested_by=env.req)
    assert core.principals.get(env.a, env.target)["state"] == "active"
    assert env.ap.decide(env.a, r["id"], env.app1, "approve")["state"] == "executed"
    assert core.principals.get(env.a, env.target)["state"] == "deleted"


def test_failed_execution_is_recorded_and_changes_nothing(env, core):
    r = env.ap.request(env.a, "grant_role", {"subject": "usr_ghost", "role": "org_admin"}, requested_by=env.req)
    out = env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert out["state"] == "failed" and out["result"]["error"] and out["decided_at"] is not None
    assert [v["decision"] for v in out["votes"]] == ["approve"]  # the vote is kept as evidence
    assert all(x["subject"] != "usr_ghost" for x in env.repo.list_assignments(env.a))
    assert any(e["action"] == "approval.failed" and e["target"] == r["id"] for e in core.audit.query(env.a, limit=200))
    with pytest.raises(StateError):
        env.ap.decide(env.a, r["id"], env.app2, "approve")  # a failed request cannot be retried by voting again


def test_failure_inside_a_multi_step_change_rolls_the_change_back(env, core):
    """update_role on a role that does not exist fails cleanly; the sensitive role is untouched."""
    before = env.repo.get_role(env.a, "org_admin")
    r = env.ap.request(env.a, "update_role", {"role": "no_such_role", "permissions": ["x.y"]}, requested_by=env.req)
    assert env.ap.decide(env.a, r["id"], env.app1, "approve")["state"] == "failed"
    assert env.repo.get_role(env.a, "org_admin") == before


def test_approval_tampering_is_visible_in_the_audit_chain(env, core):
    r = env.grant_admin()
    env.ap.decide(env.a, r["id"], env.app1, "approve")
    assert core.audit.verify(env.a).ok
    core.db.execute("UPDATE audit_log SET action='approval.reject' WHERE action='approval.approve'")
    assert not core.audit.verify(env.a).ok


def test_requester_can_be_any_principal_but_payload_is_frozen_after_request(env):
    r = env.grant_admin()
    got = env.ap.get(env.a, r["id"])
    assert got["payload"] == {"subject": env.target, "role": "org_admin"} and got["requested_by"] == env.req
    assert not hasattr(env.ap, "update") and not hasattr(env.ap, "amend")


def test_self_approval_attempt_is_recorded_as_a_security_event(env):
    r = env.grant_admin()
    with pytest.raises(PermissionDenied):
        env.ap.decide(env.a, r["id"], env.req, "approve")
    ev = env.core.events.query(env.a, kind="admin_denied")
    assert len(ev) == 1 and ev[0]["detail"]["action"] == "approval.self_decide" and ev[0]["principal_id"] == env.req
