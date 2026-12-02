"""Authorization decision engine.

Decision rule (combining algorithm "deny overrides, default deny"):
    1. Any matching deny from any source (RBAC deny assignment, deny policy statement, guardrail from an
       ancestor organization, ReBAC deny relation) => DENY, regardless of allows.
    2. Otherwise any matching allow (RBAC, policy statement, ReBAC relation, valid delegation) => ALLOW.
    3. Otherwise DENY (default).
Failures while evaluating a deny source (bad condition, ReBAC budget) count as a match (fail closed);
failures in an allow source count as no match.

Tenant isolation: the request carries the organization; the subject must belong to that organization,
and every row read is filtered by that organization. There is no cross-organization allow path.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from ..errors import StaleReadError, ValidationError
from ..util import canonical_json, consteq
from . import expr, rebac
from .cache import DecisionCache
from .patterns import action_matches, check_action, resource_matches, split_ref, subject_selector_matches
from .reader import HierarchyTooDeep, Reader, Tracker

if TYPE_CHECKING:
    from ..core import Core

MAX_DELEGATION_DEPTH = 4
MAX_CONTEXT_KEYS = 32


@dataclass(frozen=True)
class Match:
    source: str  # rbac | policy | guardrail | rebac | delegation
    id: str
    effect: str
    detail: str

    def to_dict(self) -> dict:
        return {"source": self.source, "id": self.id, "effect": self.effect, "detail": self.detail}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str  # allowed | explicit_deny | default_deny | invalid_request | cross_tenant | org_inactive | unknown_subject | subject_inactive
    org_id: str
    subject: str
    action: str
    resource: str
    matches: tuple[Match, ...] = ()
    errors: tuple[str, ...] = ()
    near_misses: tuple[dict, ...] = ()
    revision: int = 0
    zookie: str = ""
    cached: bool = False
    cross_tenant: bool = False

    def to_dict(self, *, explain: bool = True) -> dict:
        out: dict[str, Any] = {"allowed": self.allowed, "reason": self.reason, "zookie": self.zookie, "revision": self.revision, "cached": self.cached}
        if explain:
            out["matched"] = [m.to_dict() for m in self.matches]
            out["errors"] = list(self.errors)
            if not self.allowed and self.reason == "default_deny":
                out["near_misses"] = list(self.near_misses)
            out["explanation"] = self.explanation()
        return out

    def explanation(self) -> str:
        if self.reason == "allowed":
            allows = [m for m in self.matches if m.effect == "allow"]
            return "allowed by " + "; ".join(f"{m.source}:{m.id} ({m.detail})" for m in allows[:5])
        if self.reason == "explicit_deny":
            denies = [m for m in self.matches if m.effect == "deny"]
            extra = f" (overrides {len(self.matches) - len(denies)} allow match(es))" if len(self.matches) > len(denies) else ""
            return "denied by " + "; ".join(f"{m.source}:{m.id} ({m.detail})" for m in denies[:5]) + extra
        if self.reason == "default_deny":
            return "denied: no rule grants this action on this resource to this subject"
        return f"denied: {self.reason}"


@dataclass(frozen=True)
class Request:
    org_id: str
    subject: str
    action: str
    resource: str
    context: dict = field(default_factory=dict)


def sanitize_context(ctx: Any) -> dict:
    if ctx is None:
        return {}
    if not isinstance(ctx, dict) or len(ctx) > MAX_CONTEXT_KEYS:
        raise ValidationError("context must be an object with at most 32 keys")
    out = {}
    for k, v in ctx.items():
        if not isinstance(k, str) or not k.isidentifier() or k == "now":
            raise ValidationError(f"invalid context key {k!r}")
        scalar = v is None or isinstance(v, str | int | float | bool)
        if isinstance(v, list):
            scalar = len(v) <= 50 and all(x is None or isinstance(x, str | int | float | bool) for x in v)
        if not scalar or (isinstance(v, str) and len(v) > 512) or (isinstance(v, float) and v != v):
            raise ValidationError(f"context value for {k!r} must be a scalar or list of scalars")
        out[k] = v
    return out


class Evaluator:
    """Uncached evaluation over a consistent snapshot."""

    def __init__(self, core: Core):
        self.core = core

    def _ns(self, rd: Reader):
        return lambda org, name: rd.namespace(org, name)

    def evaluate(self, rd: Reader, req: Request, *, depth: int = 0, visited: frozenset = frozenset(), chained: bool = False) -> Decision:
        base: dict[str, Any] = {"org_id": req.org_id, "subject": req.subject, "action": req.action, "resource": req.resource}
        # -- request shape
        try:
            check_action(req.action)
            rtype, rid = split_ref(req.resource)
        except ValidationError:
            return Decision(False, "invalid_request", **base)
        # -- tenant and account gates
        chain = rd.org_chain(req.org_id)
        if not chain or chain[0]["id"] != req.org_id or any(o["state"] != "active" for o in chain):
            return Decision(False, "org_inactive", **base)
        principal = rd.principal(req.subject)
        if principal is None:
            return Decision(False, "unknown_subject", **base)
        if principal["org_id"] != req.org_id:
            return Decision(False, "cross_tenant", cross_tenant=True, **base)
        if principal["state"] != "active":
            return Decision(False, "subject_inactive", **base)
        pid = principal["id"]
        groups = rd.group_closure(pid)
        subjects = [pid, *sorted(groups)]
        try:
            refs = rd.resource_chain(req.org_id, req.resource)
        except HierarchyTooDeep:
            return Decision(False, "evaluation_error", errors=("resource hierarchy exceeds the supported depth",), **base)
        matches: list[Match] = []
        errors: list[str] = []
        near: list[dict] = []

        # -- RBAC
        for a in rd.assignments(req.org_id, subjects):
            if a["scope"] != "" and a["scope"] not in refs:
                continue
            if any(action_matches(p, req.action) for p in a["permissions"]):
                where = a["scope"] or "organization"
                matches.append(Match("rbac", a["id"], a["effect"], f"role {a['role']} at {where} via {a['subject']}"))

        # -- policy statements (own org, plus guardrail denies inherited from ancestor orgs)
        env_ready = None
        for oid, name, ver, doc in rd.policies([o["id"] for o in chain]):
            own = oid == req.org_id
            if not own and not doc.guardrail:
                continue
            for st in doc.statements:
                if not own and st.effect != "deny":
                    continue
                if not any(action_matches(p, req.action) for p in st.actions):
                    continue
                targets = refs if st.inherit else refs[:1]
                if not any(resource_matches(p, t) for p in st.resources for t in targets):
                    continue
                src = "policy" if own else "guardrail"
                label = f"{name}@v{ver}:{st.id}" + ("" if own else f" (org {oid})")
                if not any(subject_selector_matches(s, pid, principal["kind"], frozenset(groups)) for s in st.subjects):
                    near.append({"statement": label, "effect": st.effect, "why": "subject selector did not match"})
                    continue
                if st.condition is None:
                    matches.append(Match(src, label, st.effect, st.description or "unconditional"))
                    continue
                if env_ready is None:
                    env_ready = self._env(rd, req, principal, groups, refs, chain)
                if st.uses_now:
                    rd.t.uncacheable = True
                try:
                    res = expr.evaluate(st.condition, env_ready)
                    if res is not True and res is not False and res is not None:
                        raise expr.EvalError("condition did not evaluate to a boolean")
                except expr.EvalError as exc:
                    errors.append(f"{label}: {exc}")
                    if st.effect == "deny":
                        matches.append(Match(src, label, "deny", f"condition error, failing closed: {exc}"))
                    continue
                if res is True:
                    matches.append(Match(src, label, st.effect, f"condition `{st.condition_src}` held"))
                else:
                    near.append({"statement": label, "effect": st.effect, "why": f"condition `{st.condition_src}` was false"})

        # -- ReBAC
        ns = rd.namespace(req.org_id, rtype) if rtype != "org" else None  # the administration plane is never relation-defined
        if ns is not None and req.action in ns.actions:
            rule = ns.actions[req.action]
            checker = rebac.Checker(rd, req.org_id, pid, groups, self._ns(rd))
            for effect, rel in (("deny", rule.deny), ("allow", rule.allow)):
                if rel is None:
                    continue
                try:
                    proof = checker.check(req.resource, rel)
                except rebac.RebacLimit as exc:
                    errors.append(f"rebac {req.resource}#{rel}: limit exceeded ({exc})")
                    if effect == "deny":
                        matches.append(Match("rebac", f"{req.resource}#{rel}", "deny", "evaluation limit, failing closed"))
                    continue
                if proof is not None:
                    matches.append(Match("rebac", f"{req.resource}#{rel}", effect, " | ".join(proof[:6])))
                elif effect == "allow":
                    near.append({"statement": f"{req.resource}#{rel}", "effect": "allow", "why": "relation not held by subject"})

        # -- delegation (the delegator must currently be allowed; the delegatee's own denies still apply above)
        if depth < MAX_DELEGATION_DEPTH:
            for d in rd.delegations(req.org_id, pid):
                if d["scope"] not in refs or req.action not in d["actions"]:
                    continue
                if chained and not d["redelegate"]:
                    continue
                if d["delegator"] in visited or d["delegator"] == pid:
                    continue
                sub = self.evaluate(rd, replace(req, subject=d["delegator"]), depth=depth + 1, visited=visited | {pid}, chained=True)
                if sub.allowed:
                    matches.append(Match("delegation", d["id"], "allow", f"delegated by {d['delegator']} on {d['scope']}"))
                else:
                    near.append({"statement": d["id"], "effect": "allow", "why": f"delegator {d['delegator']} is not currently allowed ({sub.reason})"})

        denies = [m for m in matches if m.effect == "deny"]
        allows = [m for m in matches if m.effect == "allow"]
        reason = "explicit_deny" if denies else "allowed" if allows else "default_deny"
        return Decision(bool(allows) and not denies, reason, matches=tuple(matches), errors=tuple(errors),
                        near_misses=tuple(near[:20]), **base)

    def _env(self, rd: Reader, req: Request, principal: dict, groups: set[str], refs: list[str], chain: list[dict]) -> dict:
        names = rd.group_names(req.org_id, groups)
        rtype, rid = split_ref(req.resource)
        parent, rattrs = rd.resource(req.org_id, req.resource)
        subj = {**principal["attrs"], "id": principal["id"], "kind": principal["kind"], "org": principal["org_id"],
                "username": principal["username"], "groups": sorted(names.values()), "group_ids": sorted(groups)}
        res = {**rattrs, "ref": req.resource, "type": rtype, "id": rid, "parent": parent}
        return {"subject": subj, "resource": res, "action": req.action, "env": {**req.context, "now": rd.now}}


# ---------------------------------------------------------------------------------------
def _ctx_key(ctx: dict) -> str:
    return canonical_json(ctx).decode() if ctx else ""


class Authorizer:
    """Public authorization API: cached and uncached checks, consistency tokens, simulation."""

    def __init__(self, core: Core, *, cache_size: int = 20_000):
        self.core = core
        self.evaluator = Evaluator(core)
        self.cache = DecisionCache(core.changes, cache_size)
        self._zk_memo: dict[tuple[str, int], str] = {}

    # -- zookie
    def zookie(self, org_id: str, revision: int | None = None) -> str:
        rev = self.core.changes.revision(org_id) if revision is None else revision
        memo = self._zk_memo.get((org_id, rev))
        if memo is not None:
            return memo
        body = base64.urlsafe_b64encode(json.dumps({"o": org_id, "r": rev}, separators=(",", ":")).encode()).decode().rstrip("=")
        token = f"{body}.{self.core.vault.mac('zookie', body)[:32]}"
        if len(self._zk_memo) > 4096:
            self._zk_memo.clear()
        self._zk_memo[(org_id, rev)] = token
        return token

    def _parse_zookie(self, token: str, org_id: str) -> int:
        if not isinstance(token, str):
            raise ValidationError("invalid consistency token", code="invalid_zookie")
        body, _, mac = token.partition(".")
        if not body or not consteq(self.core.vault.mac("zookie", body)[:32], mac):
            raise ValidationError("invalid consistency token", code="invalid_zookie")
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            rev = int(data["r"])
            org = data["o"]
        except Exception as exc:
            raise ValidationError("invalid consistency token", code="invalid_zookie") from exc
        if org != org_id:
            raise ValidationError("consistency token belongs to a different organization", code="invalid_zookie")
        return rev

    # -- checks
    def check_uncached(self, org_id: str, subject: str, action: str, resource: str, context: dict | None = None) -> Decision:
        return self._run(Request(org_id, subject, action, resource, sanitize_context(context)), store=None)

    def check(self, org_id: str, subject: str, action: str, resource: str, context: dict | None = None, *,
              at_least: str | None = None, use_cache: bool = True) -> Decision:
        ctx = sanitize_context(context)
        if at_least is not None:
            need = self._parse_zookie(at_least, org_id)
            if need > self.core.changes.revision(org_id):
                raise StaleReadError("consistency token is newer than this node's state")
        if not isinstance(org_id, str) or not isinstance(subject, str) or not isinstance(action, str) or not isinstance(resource, str):
            return Decision(False, "invalid_request", str(org_id), str(subject), str(action), str(resource))
        key = (org_id, subject, action, resource, _ctx_key(ctx))
        if use_cache:
            hit = self.cache.get(key, self.core.clock.now())
            if hit is not None:
                self.core.metrics.inc("identity_authz_cache_total", result="hit")
                # Invalidation is precise and synchronous, so a surviving entry is valid as of the current revision.
                rev = self.core.changes.revision(org_id)
                return replace(hit, cached=True, revision=rev, zookie=self.zookie(org_id, rev))
            self.core.metrics.inc("identity_authz_cache_total", result="miss")
        return self._run(Request(org_id, subject, action, resource, ctx), store=key if use_cache else None)

    def _run(self, req: Request, store: tuple | None) -> Decision:
        t0 = time.perf_counter()
        bus = self.core.changes
        tick = bus.tick()  # snapshot BEFORE reading
        rev = bus.revision(req.org_id)
        tracker = Tracker()
        with self.core.db.snapshot() as tx:
            rd = Reader(self.core, tx, tracker, self.core.clock.now())
            dec = self.evaluator.evaluate(rd, req)
        dec = replace(dec, revision=rev, zookie=self.zookie(req.org_id, rev))
        if store is not None and not tracker.uncacheable and dec.reason != "invalid_request":
            self.cache.put(store, dec, tracker.deps, tracker.valid_until, tick)
        m = self.core.metrics
        m.inc("identity_authz_decisions_total", decision="allow" if dec.allowed else "deny", reason=dec.reason)
        m.observe("identity_authz_eval_seconds", time.perf_counter() - t0)
        if dec.cross_tenant:
            self._report_cross_tenant(req)
        return dec

    def _report_cross_tenant(self, req: Request) -> None:
        try:
            with self.core.db.tx() as tx:
                self.core.events.emit(tx, req.org_id, "cross_tenant_attempt", principal_id=req.subject,
                                      detail={"action": req.action, "resource": req.resource})
        except Exception:  # noqa: S110 (reporting must never alter the decision)  # nosec B110
            pass

    def check_many(self, org_id: str, queries: list[dict], *, at_least: str | None = None) -> list[Decision]:
        if len(queries) > 200:
            raise ValidationError("at most 200 checks per batch")
        if not all(isinstance(q, dict) for q in queries):
            raise ValidationError("each query must be an object")
        return [self.check(org_id, q.get("subject", ""), q.get("action", ""), q.get("resource", ""), q.get("context"), at_least=at_least) for q in queries]

    def expand(self, org_id: str, obj: str, relation: str, *, max_depth: int = 8) -> dict:
        split_ref(obj)
        with self.core.db.snapshot() as tx:
            rd = Reader(self.core, tx, Tracker(), self.core.clock.now())
            return rebac.expand(rd, org_id, lambda o, n: rd.namespace(o, n), obj, relation, max_depth=min(max_depth, 16))

    # -- simulation
    def simulate(self, org_id: str, changes: list[dict], queries: list[dict]) -> dict:
        """Apply hypothetical changes inside a transaction, evaluate, and roll back. Nothing persists,
        nothing is published to the cache, and no audit record survives."""
        if len(changes) > 100 or len(queries) > 200:
            raise ValidationError("at most 100 changes and 200 queries per simulation")
        from .repo import SimulationRollback

        core = self.core
        if not all(isinstance(q, dict) for q in queries) or not all(isinstance(c, dict) for c in changes):
            raise ValidationError("changes and queries must be lists of objects")
        qs = [(q.get("subject", ""), q.get("action", ""), q.get("resource", ""), sanitize_context(q.get("context"))) for q in queries]
        result: dict[str, Any] = {}
        try:
            with core.db.tx() as tx:
                before = [self._sim_eval(org_id, *q) for q in qs]
                applied = [core.authz_repo.apply_change(tx, org_id, ch, actor="simulation") for ch in changes]
                after = [self._sim_eval(org_id, *q) for q in qs]
                result = {
                    "applied": applied,
                    "results": [
                        {"query": {"subject": q[0], "action": q[1], "resource": q[2]},
                         "before": b.to_dict(explain=False) | {"explanation": b.explanation()},
                         "after": a.to_dict(explain=False) | {"explanation": a.explanation()},
                         "changed": b.allowed != a.allowed}
                        for q, b, a in zip(qs, before, after, strict=True)
                    ],
                }
                result["changed_count"] = sum(1 for r in result["results"] if r["changed"])
                raise SimulationRollback()
        except SimulationRollback:
            pass
        return result

    def _sim_eval(self, org_id: str, subject: str, action: str, resource: str, ctx: dict) -> Decision:
        tracker = Tracker()
        rd = Reader(self.core, self.core.db._tx_stack[0], tracker, self.core.clock.now())
        return self.evaluator.evaluate(rd, Request(org_id, subject, action, resource, ctx))

    def holds(self, tx, org_id: str, subject: str, action: str, resource: str, *, chained: bool = False) -> bool:
        """Is `subject` currently allowed? Evaluated inside `tx` (used when validating delegations)."""
        rd = Reader(self.core, tx, Tracker(), self.core.clock.now())
        return self.evaluator.evaluate(rd, Request(org_id, subject, action, resource, {}), chained=chained).allowed
