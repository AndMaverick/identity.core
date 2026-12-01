"""Decision cache correctness: precise invalidation, consistency tokens, simulation, randomized equivalence, concurrency."""

from __future__ import annotations

import threading

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from identity_core.authz.repo import ApprovalGrant
from identity_core.clock import FakeClock
from identity_core.core import Core
from identity_core.errors import IdentityError, StaleReadError, ValidationError
from identity_core.vault import KeyVault
from tests.conftest import STRONG, make_settings
from tests.test_authz_engine import DOC_NS, FOLDER_NS, tup

GRANT = ApprovalGrant("t")


def fresh_core(clock=None):
    return Core.open(make_settings(), vault=KeyVault.generate(), clock=clock or FakeClock())


class Universe:
    """Small fixed world used by the randomized and concurrency tests."""

    def __init__(self, core: Core):
        self.core = core
        a, b = core.orgs.create("acme", "Acme"), core.orgs.create("globex", "Globex")
        self.a, self.b = a["id"], b["id"]
        self.users = [core.principals.create_user(self.a, f"u{i}", password=STRONG)["id"] for i in range(3)]
        self.other = core.principals.create_user(self.b, "x0", password=STRONG)["id"]
        self.groups = [core.groups.create(self.a, f"g{i}")["id"] for i in range(2)]
        r = core.authz_repo
        for ref, parent in (("folder:f0", None), ("folder:f1", "folder:f0"), ("doc:d1", "folder:f1"), ("doc:d2", "folder:f1")):
            r.put_resource(self.a, ref, parent_ref=parent, actor="t")
        r.create_role(self.a, "rd", ["doc.read"], actor="t")
        r.create_role(self.a, "wr", ["doc.write"], actor="t")
        r.put_namespace(self.a, DOC_NS, actor="t")
        r.put_namespace(self.a, FOLDER_NS, actor="t")
        self.subjects = self.users + self.groups
        self.resources = ["folder:f0", "folder:f1", "doc:d1", "doc:d2"]
        self.queries = [(u, act, res) for u in [*self.users, self.other] for act in ("doc.read", "doc.write") for res in ("folder:f1", "doc:d1", "doc:d2")]
        self.policy_docs = [
            None,
            {"schema_version": 2, "statements": [{"id": "s", "effect": "allow", "actions": ["doc.read"], "resources": ["doc:*"], "subjects": [self.groups[0]]}]},
            {"schema_version": 2, "statements": [{"id": "s", "effect": "deny", "actions": ["doc.write"], "resources": ["doc:*"], "condition": "subject.level >= 2"}]},
            {"schema_version": 2, "statements": [{"id": "s", "effect": "allow", "actions": ["doc.*"], "resources": ["folder:f1"], "condition": "resource.tier == 'gold'"}]},
        ]
        self.assignments: list[str] = []
        self.delegations: list[str] = []

    def apply(self, op: tuple) -> None:
        c, r, name = self.core, self.core.authz_repo, op[0]
        s = self.subjects
        try:
            if name == "add_member":
                member = (s + [])[op[2] % len(s)]
                c.groups.add_member(self.a, self.groups[op[1] % 2], member, expires_at=(c.clock.now() + 40 if op[3] else None), actor="t")
            elif name == "member_state":
                c.groups.set_member_state(self.a, self.groups[op[1] % 2], s[op[2] % len(s)], ["active", "suspended", "removed"][op[3] % 3], actor="t")
            elif name == "assign":
                a = r.assign_role(self.a, s[op[1] % len(s)], ["rd", "wr"][op[2] % 2], scope=["", "folder:f0", "folder:f1", "doc:d1"][op[3] % 4],
                                  effect=["allow", "allow", "deny"][op[4] % 3], expires_at=(c.clock.now() + 25 if op[5] else None), actor="t")
                self.assignments.append(a["id"])
            elif name == "revoke_assignment" and self.assignments:
                r.revoke_assignment(self.a, self.assignments.pop(op[1] % len(self.assignments)), actor="t")
            elif name == "write_tuple":
                obj = self.resources[op[1] % 4]
                rel = ["viewer", "editor", "owner", "banned", "parent"][op[2] % 5] if obj.startswith("doc") else ["viewer", "parent"][op[2] % 2]
                subj = s[op[3] % len(s)] if rel != "parent" else self.resources[op[3] % 4]
                r.write_tuples(self.a, writes=[tup(obj, rel, subj)], actor="t")
            elif name == "delete_tuple":
                t = r.list_tuples(self.a)
                if t:
                    x = t[op[1] % len(t)]
                    r.write_tuples(self.a, deletes=[tup(x["object"], x["relation"], x["subject"], x["subject_relation"])], actor="t")
            elif name == "reparent":
                r.put_resource(self.a, self.resources[op[1] % 4], parent_ref=([None, *self.resources][op[2] % 5]), attrs={"tier": ["gold", "tin"][op[3] % 2]}, actor="t")
            elif name == "transition":
                c.principals.transition(self.a, self.users[op[1] % 3], ["active", "suspended", "active", "locked"][op[2] % 4], actor="t")
            elif name == "attrs":
                c.principals.update(self.a, self.users[op[1] % 3], attrs={"level": op[2] % 4}, actor="t")
            elif name == "policy":
                doc = self.policy_docs[op[1] % len(self.policy_docs)]
                if doc is None:
                    r.deactivate_policy(self.a, "p", actor="t", approved=GRANT)
                else:
                    v = r.put_policy(self.a, "p", doc, actor="t")["version"]
                    r.activate_policy(self.a, "p", v, actor="t", approved=GRANT)
            elif name == "delegate":
                d = r.delegate(self.a, self.users[op[1] % 3], self.users[op[2] % 3], [["doc.read", "doc.write"][op[3] % 2]],
                               ["folder:f1", "doc:d1"][op[4] % 2], ttl_seconds=30, redelegate=bool(op[5]), actor="t")
                self.delegations.append(d["id"])
            elif name == "revoke_delegation" and self.delegations:
                r.revoke_delegation(self.a, self.delegations.pop(op[1] % len(self.delegations)), actor="t")
            elif name == "delete_group":
                c.groups.delete(self.a, self.groups[op[1] % 2], actor="t")
                self.groups[op[1] % 2] = c.groups.create(self.a, f"g{op[1] % 2}-{op[2]}")["id"]
                self.subjects = self.users + self.groups
            elif name == "advance":
                c.clock.advance(op[1] % 45)
        except IdentityError:
            pass  # invalid in the current state; the property is about the valid ones


ARG = st.integers(0, 7)
OPS = st.one_of(
    st.tuples(st.just("add_member"), ARG, ARG, st.booleans()), st.tuples(st.just("member_state"), ARG, ARG, ARG),
    st.tuples(st.just("assign"), ARG, ARG, ARG, ARG, st.booleans()), st.tuples(st.just("revoke_assignment"), ARG),
    st.tuples(st.just("write_tuple"), ARG, ARG, ARG), st.tuples(st.just("delete_tuple"), ARG),
    st.tuples(st.just("reparent"), ARG, ARG, ARG), st.tuples(st.just("transition"), ARG, ARG), st.tuples(st.just("attrs"), ARG, ARG),
    st.tuples(st.just("policy"), ARG), st.tuples(st.just("delegate"), ARG, ARG, ARG, ARG, st.booleans()),
    st.tuples(st.just("revoke_delegation"), ARG), st.tuples(st.just("delete_group"), ARG, ARG), st.tuples(st.just("advance"), ARG),
)


def snapshot(d):
    return (d.allowed, d.reason, frozenset((m.source, m.id, m.effect) for m in d.matches))


@settings(max_examples=250, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
@given(st.lists(OPS, min_size=1, max_size=22))
def test_cached_and_uncached_evaluators_always_agree(ops):
    core = fresh_core()
    try:
        u = Universe(core)
        az = core.authorizer
        for q in u.queries:  # warm the cache so any missed invalidation shows up as staleness
            az.check(u.a, *q)
        for op in ops:
            u.apply(op)
            for q in u.queries:
                cached = az.check(u.a, *q)
                fresh = az.check_uncached(u.a, *q)
                assert snapshot(cached) == snapshot(fresh), (op, q, cached.explanation(), fresh.explanation())
    finally:
        core.close()


@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(OPS, min_size=1, max_size=15))
def test_random_sequences_never_break_core_invariants(ops):
    core = fresh_core()
    try:
        u = Universe(core)
        for op in ops:
            u.apply(op)
        # tenant isolation holds after any sequence: a foreign principal is never allowed in org A
        for res in u.resources:
            for act in ("doc.read", "doc.write", "doc.delete"):
                assert not core.authorizer.check(u.a, u.other, act, res).allowed
        # an explicit deny among the matches always wins
        for q in u.queries:
            d = core.authorizer.check_uncached(u.a, *q)
            if any(m.effect == "deny" for m in d.matches):
                assert not d.allowed
        assert core.audit.verify(u.a).ok
        assert core.db.integrity_check() == ["ok"]
    finally:
        core.close()


# ------------------------------------------------------------------ cache behaviour
def test_cache_hits_and_precise_invalidation(core, world):
    r, az = core.authz_repo, core.authorizer
    alice, bob = world.user(world.a, "alice")["id"], world.user(world.a, "bob")["id"]
    r.create_role(world.a, "rd", ["doc.read"], actor="t")
    r.assign_role(world.a, alice, "rd", actor="t")
    assert not az.check(world.a, alice, "doc.write", "doc:1").cached
    assert az.check(world.a, alice, "doc.read", "doc:1").allowed
    assert az.check(world.a, alice, "doc.read", "doc:1").cached
    az.check(world.a, bob, "doc.read", "doc:1")
    n = len(az.cache)
    # a change touching only bob's grants leaves alice's entries alone
    r.assign_role(world.a, bob, "rd", actor="t")
    assert az.check(world.a, alice, "doc.read", "doc:1").cached
    assert not az.check(world.a, bob, "doc.read", "doc:1").cached and az.check(world.a, bob, "doc.read", "doc:1").allowed
    assert len(az.cache) >= n
    # a change to alice's grants does invalidate hers
    for a in r.list_assignments(world.a, alice):
        r.revoke_assignment(world.a, a["id"], actor="t")
    d = az.check(world.a, alice, "doc.read", "doc:1")
    assert not d.allowed and not d.cached
    assert az.cache.stats()["invalidated"] >= 1


def test_cache_key_includes_context(core, world):
    r, az = core.authz_repo, core.authorizer
    alice = world.user(world.a, "alice")["id"]
    doc = {"schema_version": 2, "statements": [{"id": "s", "effect": "allow", "actions": ["doc.read"], "resources": ["*"], "condition": "env.vpn == true"}]}
    r.activate_policy(world.a, "p", r.put_policy(world.a, "p", doc, actor="t")["version"], actor="t", approved=GRANT)
    assert az.check(world.a, alice, "doc.read", "doc:1", {"vpn": True}).allowed
    assert not az.check(world.a, alice, "doc.read", "doc:1", {"vpn": False}).allowed
    assert az.check(world.a, alice, "doc.read", "doc:1", {"vpn": True}).cached


def test_cached_decision_expires_with_time_bounded_grant(core, world, clock):
    r, az = core.authz_repo, core.authorizer
    alice = world.user(world.a, "alice")["id"]
    r.create_role(world.a, "rd", ["doc.read"], actor="t")
    r.assign_role(world.a, alice, "rd", expires_at=clock.now() + 100, actor="t")
    assert az.check(world.a, alice, "doc.read", "doc:1").allowed
    assert az.check(world.a, alice, "doc.read", "doc:1").cached
    clock.advance(101)
    d = az.check(world.a, alice, "doc.read", "doc:1")
    assert not d.allowed and not d.cached


def test_cached_decision_activates_with_not_before(core, world, clock):
    r, az = core.authz_repo, core.authorizer
    alice = world.user(world.a, "alice")["id"]
    r.create_role(world.a, "rd", ["doc.read"], actor="t")
    r.assign_role(world.a, alice, "rd", not_before=clock.now() + 50, actor="t")
    assert not az.check(world.a, alice, "doc.read", "doc:1").allowed
    clock.advance(51)
    assert az.check(world.a, alice, "doc.read", "doc:1").allowed


def test_cache_refuses_store_when_dependency_changed_during_evaluation(core, world):
    bus = core.changes
    cache = core.authorizer.cache
    tick = bus.tick()
    with core.db.tx() as tx:
        bus.record(tx, world.a, [("assign", world.a, "usr_x")])
    assert cache.put(("k",), object(), {("assign", world.a, "usr_x")}, float("inf"), tick) is False
    assert cache.put(("k",), object(), {("assign", world.a, "usr_other")}, float("inf"), tick) is True
    assert cache.stats()["refused_stale_stores"] == 1


def test_rolled_back_write_does_not_invalidate_or_bump_revision(core, world):
    alice = world.user(world.a, "alice")["id"]
    az = core.authorizer
    az.check(world.a, alice, "doc.read", "doc:1")
    rev = core.changes.revision(world.a)
    with pytest.raises(RuntimeError), core.db.tx() as tx:
        core.changes.record(tx, world.a, [("principal", alice)])
        raise RuntimeError
    assert core.changes.revision(world.a) == rev
    assert az.check(world.a, alice, "doc.read", "doc:1").cached


def test_cache_is_bounded_and_evicts_cleanly(core, world):
    from identity_core.authz.engine import Authorizer

    az = Authorizer(core, cache_size=50)
    alice = world.user(world.a, "alice")["id"]
    for i in range(200):
        az.check(world.a, alice, "doc.read", f"doc:{i}")
    assert len(az.cache) <= 50 and az.cache.stats()["evicted"] >= 150
    assert all(len(v) > 0 for v in az.cache._index.values())
    assert sum(len(v) for v in az.cache._index.values()) <= 50 * 8


def test_revision_persists_and_is_per_org(tmp_path, clock):
    s = make_settings(db_path=str(tmp_path / "r.db"))
    vault = KeyVault.generate()
    c = Core.open(s, vault=vault, clock=clock)
    o1, o2 = c.orgs.create("a1", "A1"), c.orgs.create("b1", "B1")
    c.groups.create(o1["id"], "g")
    rev = c.changes.revision(o1["id"])
    assert rev >= 2 and c.changes.revision(o2["id"]) == 1
    c.close()
    c2 = Core.open(s, vault=vault, clock=clock)
    assert c2.changes.revision(o1["id"]) == rev
    c2.close()


# ------------------------------------------------------------------ zookies
def test_zookie_read_your_writes_and_validation(core, world):
    r, az = core.authz_repo, core.authorizer
    alice = world.user(world.a, "alice")["id"]
    r.create_role(world.a, "rd", ["doc.read"], actor="t")
    assert not az.check(world.a, alice, "doc.read", "doc:1").allowed
    r.assign_role(world.a, alice, "rd", actor="t")
    token = az.zookie(world.a)
    assert az.check(world.a, alice, "doc.read", "doc:1", at_least=token).allowed
    other_org = az.zookie(world.b)
    with pytest.raises(ValidationError):
        az.check(world.a, alice, "doc.read", "doc:1", at_least=other_org)
    body, _, mac = token.partition(".")
    for bad in ("garbage", body + ".00000000000000000000000000000000", "." + mac, "", body):
        with pytest.raises(ValidationError):
            az.check(world.a, alice, "doc.read", "doc:1", at_least=bad)
    import base64
    import json

    future = base64.urlsafe_b64encode(json.dumps({"o": world.a, "r": 10**6}).encode()).decode().rstrip("=")
    with pytest.raises(ValidationError):  # forged revision: MAC does not match
        az.check(world.a, alice, "doc.read", "doc:1", at_least=future + "." + mac)
    ahead = az.zookie(world.a, revision=core.changes.revision(world.a) + 5)
    with pytest.raises(StaleReadError):
        az.check(world.a, alice, "doc.read", "doc:1", at_least=ahead)


def test_decisions_and_writes_return_monotonic_zookies(core, world):
    alice = world.user(world.a, "alice")["id"]
    z1 = core.authorizer.check(world.a, alice, "doc.read", "doc:1").revision
    core.authz_repo.create_role(world.a, "rd", ["doc.read"], actor="t")
    z2 = core.authorizer.check(world.a, alice, "doc.read", "doc:1").revision
    assert z2 > z1
    res = core.authz_repo.write_tuples(world.a, writes=[], actor="t")
    assert res["zookie"]


# ------------------------------------------------------------------ simulation
def test_simulation_reports_changes_and_persists_nothing(core, world):
    r, az = core.authz_repo, core.authorizer
    alice = world.user(world.a, "alice")["id"]
    grp = core.groups.create(world.a, "eng")["id"]
    r.create_role(world.a, "rd", ["doc.read"], actor="t")
    r.assign_role(world.a, grp, "rd", actor="t")
    audit_before, rev_before = core.audit.checkpoint(world.a), core.changes.revision(world.a)
    assignments_before = r.list_assignments(world.a)
    az.check(world.a, alice, "doc.read", "doc:1")
    out = az.simulate(world.a,
                      [{"op": "add_member", "group": grp, "member": alice},
                       {"op": "assign_role", "subject": alice, "role": "rd", "effect": "deny"}],
                      [{"subject": alice, "action": "doc.read", "resource": "doc:1"}])
    res = out["results"][0]
    assert res["before"]["allowed"] is False and res["after"]["allowed"] is False  # allow via group, then explicit deny wins
    out2 = az.simulate(world.a, [{"op": "add_member", "group": grp, "member": alice}], [{"subject": alice, "action": "doc.read", "resource": "doc:1"}])
    assert out2["results"][0]["changed"] and out2["results"][0]["after"]["allowed"] and out2["changed_count"] == 1
    assert core.groups.members(world.a, grp) == []
    assert not az.check(world.a, alice, "doc.read", "doc:1").allowed
    assert core.audit.checkpoint(world.a) == audit_before and core.changes.revision(world.a) == rev_before
    assert r.list_assignments(world.a) == assignments_before
    assert core.audit.verify(world.a).ok


def test_simulation_policy_and_state_changes(core, world):
    r, az = core.authz_repo, core.authorizer
    alice = world.user(world.a, "alice")["id"]
    doc = {"schema_version": 2, "statements": [{"id": "s", "effect": "allow", "actions": ["doc.read"], "resources": ["*"]}]}
    out = az.simulate(world.a, [{"op": "put_and_activate_policy", "name": "p", "document": doc}],
                      [{"subject": alice, "action": "doc.read", "resource": "doc:1"}])
    assert out["results"][0]["after"]["allowed"] and r.list_policies(world.a) == []
    r.create_role(world.a, "all", ["*"], actor="t")
    r.assign_role(world.a, alice, "all", actor="t")
    out = az.simulate(world.a, [{"op": "set_principal_state", "principal": alice, "state": "suspended"}],
                      [{"subject": alice, "action": "x.y", "resource": "doc:1"}])
    assert out["results"][0]["before"]["allowed"] and not out["results"][0]["after"]["allowed"]
    assert core.principals.get(world.a, alice)["state"] == "active"


def test_simulation_is_tenant_scoped_and_validates_input(core, world):
    alice = world.user(world.a, "alice")["id"]
    mallory = world.user(world.b, "mallory")["id"]
    with pytest.raises(IdentityError):
        core.authorizer.simulate(world.a, [{"op": "assign_role", "subject": mallory, "role": "org_admin"}], [])
    for bad in ([{"op": "drop_tables"}], [{}], [{"op": "assign_role"}], ["x"]):
        with pytest.raises(ValidationError):
            core.authorizer.simulate(world.a, bad, [])  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        core.authorizer.simulate(world.a, [{"op": "add_member", "group": "g", "member": alice}] * 101, [])
    assert core.db.integrity_check() == ["ok"]


def test_simulation_never_leaks_into_concurrent_reads(core, world):
    r = core.authz_repo
    alice = world.user(world.a, "alice")["id"]
    r.create_role(world.a, "all", ["*"], actor="t")
    seen_allowed = []
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            seen_allowed.append(core.authorizer.check(world.a, alice, "doc.read", "doc:1", use_cache=False).allowed)

    t = threading.Thread(target=reader)
    t.start()
    for _ in range(20):
        core.authorizer.simulate(world.a, [{"op": "assign_role", "subject": alice, "role": "all"}], [{"subject": alice, "action": "doc.read", "resource": "doc:1"}])
    stop.set()
    t.join()
    assert seen_allowed and not any(seen_allowed)


# ------------------------------------------------------------------ concurrency (real threads)
def test_membership_toggle_read_your_writes_per_thread():
    core = fresh_core()
    try:
        w_org = core.orgs.create("acme", "Acme")["id"]
        r = core.authz_repo
        r.create_role(w_org, "rd", ["doc.read"], actor="t")
        users = [core.principals.create_user(w_org, f"u{i}", password=STRONG)["id"] for i in range(6)]
        groups = [core.groups.create(w_org, f"g{i}")["id"] for i in range(6)]
        for g in groups:
            r.assign_role(w_org, g, "rd", actor="t")
        errors: list[str] = []

        def worker(i):
            u, g = users[i], groups[i]
            for n in range(60):
                core.groups.add_member(w_org, g, u, actor="t")
                if not core.authorizer.check(w_org, u, "doc.read", "doc:1").allowed:
                    errors.append(f"{i}/{n}: not allowed after add")
                core.groups.remove_member(w_org, g, u, actor="t")
                if core.authorizer.check(w_org, u, "doc.read", "doc:1").allowed:
                    errors.append(f"{i}/{n}: still allowed after remove")

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert errors == []
        for u in users:
            assert core.authorizer.check(w_org, u, "doc.read", "doc:1").allowed == core.authorizer.check_uncached(w_org, u, "doc.read", "doc:1").allowed is False
    finally:
        core.close()


def test_explicit_deny_holds_at_every_instant_under_membership_churn():
    core = fresh_core()
    try:
        org = core.orgs.create("acme", "Acme")["id"]
        r = core.authz_repo
        r.create_role(org, "rd", ["doc.read"], actor="t")
        victim = core.principals.create_user(org, "victim", password=STRONG)["id"]
        allow_g, deny_g = core.groups.create(org, "allow")["id"], core.groups.create(org, "deny")["id"]
        r.assign_role(org, allow_g, "rd", actor="t")
        r.assign_role(org, deny_g, "rd", effect="deny", actor="t")
        core.groups.add_member(org, deny_g, victim, actor="t")  # permanent
        stop = threading.Event()
        violations: list[str] = []

        def churn():
            for _ in range(150):
                for fn in (core.groups.add_member, core.groups.remove_member):
                    try:  # three churners race on one membership; losing a state race is legitimate
                        fn(org, allow_g, victim, actor="t")
                    except IdentityError:
                        pass

        def watch(cached):
            while not stop.is_set():
                d = core.authorizer.check(org, victim, "doc.read", "doc:1", use_cache=cached)
                if d.allowed:
                    violations.append(d.explanation())

        churners = [threading.Thread(target=churn) for _ in range(3)]
        watchers = [threading.Thread(target=watch, args=(c,)) for c in (True, True, False)]
        [t.start() for t in watchers + churners]
        [t.join() for t in churners]
        stop.set()
        [t.join() for t in watchers]
        assert violations == []
    finally:
        core.close()


def test_concurrent_grant_revoke_converges_and_cache_matches_truth():
    core = fresh_core()
    try:
        u = Universe(core)
        errors: list[Exception] = []

        def worker(seed):
            import random

            rng = random.Random(seed)
            try:
                for _ in range(120):
                    op = rng.choice(["assign", "revoke_assignment", "add_member", "member_state", "transition", "write_tuple", "delete_tuple", "reparent"])
                    args = tuple(rng.randrange(8) for _ in range(6))
                    args = (op, *args[:5], bool(args[5] % 2))
                    u.apply(args if op in ("assign",) else (op, *args[1:4]))
                    for q in u.queries[:6]:
                        core.authorizer.check(u.a, *q)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        ts = [threading.Thread(target=worker, args=(s,)) for s in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert errors == []
        for q in u.queries:
            assert snapshot(core.authorizer.check(u.a, *q)) == snapshot(core.authorizer.check_uncached(u.a, *q))
        assert core.audit.verify(u.a).ok and core.db.integrity_check() == ["ok"]
    finally:
        core.close()


def test_equivalence_harness_detects_a_missing_invalidation(monkeypatch):
    """Mutation check on the verifier itself: if group membership changes stopped publishing their key, the
    cached-vs-uncached comparison used above must fail. Proves the property test is able to catch the bug class."""
    core = fresh_core()
    try:
        u = Universe(core)
        core.authz_repo.assign_role(u.a, u.groups[0], "rd", actor="t")
        q = (u.users[0], "doc.read", "doc:d1")
        assert not core.authorizer.check(u.a, *q).allowed  # cached deny
        real = core.changes.record
        monkeypatch.setattr(core.changes, "record", lambda tx, org, keys: real(tx, org, [k for k in keys if k[0] != "memberof"]))
        core.groups.add_member(u.a, u.groups[0], u.users[0], actor="t")
        assert core.authorizer.check_uncached(u.a, *q).allowed
        assert not core.authorizer.check(u.a, *q).allowed  # stale: the mutation is visible to the comparison
    finally:
        core.close()
