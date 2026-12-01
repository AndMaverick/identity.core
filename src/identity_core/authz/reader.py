"""Read side of authorization: every row the evaluator consumes comes through here.

The reader records the dependency keys it touched and the earliest time at which any time-bounded row
it relied on changes validity. The decision cache uses both to invalidate exactly and to expire entries.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from . import policy as pol
from . import rebac
from .patterns import split_ref

if TYPE_CHECKING:
    from ..core import Core

MAX_RESOURCE_DEPTH = 64
MAX_GROUP_DEPTH = 16
INF = float("inf")


class HierarchyTooDeep(Exception):
    """The resource chain is longer than the evaluation bound; deciding on a truncated chain could skip an ancestor deny."""


class Tracker:
    __slots__ = ("deps", "valid_until", "uncacheable")

    def __init__(self) -> None:
        self.deps: set[tuple] = set()
        self.valid_until = INF
        self.uncacheable = False

    def dep(self, key: tuple) -> None:
        self.deps.add(key)

    def until(self, ts: float | None) -> None:
        if ts is not None and ts < self.valid_until:
            self.valid_until = ts


class Reader:
    def __init__(self, core: Core, tx, tracker: Tracker, now: float):
        self.core, self.tx, self.t, self.now = core, tx, tracker, now

    # ------------------------------------------------------------------ orgs and principals
    def org_chain(self, org_id: str) -> list[dict]:
        out: list[dict] = []
        cur: str | None = org_id
        while cur and len(out) <= 10:
            self.t.dep(("org", cur))
            row = self.tx.one("SELECT id,state,parent_id FROM orgs WHERE id=?", (cur,))
            if row is None or any(o["id"] == cur for o in out):
                break
            out.append({"id": row["id"], "state": row["state"], "parent_id": row["parent_id"]})
            cur = row["parent_id"]
        return out

    def principal(self, pid: str) -> dict | None:
        self.t.dep(("principal", pid))
        row = self.tx.one("SELECT id,org_id,kind,state,username,attrs FROM principals WHERE id=?", (pid,))
        if row is None:
            return None
        return {"id": row["id"], "org_id": row["org_id"], "kind": row["kind"], "state": row["state"],
                "username": row["username"], "attrs": json.loads(row["attrs"])}

    def group_closure(self, member_id: str) -> set[str]:
        seen: set[str] = set()
        frontier = [member_id]
        for _ in range(MAX_GROUP_DEPTH):
            nxt = []
            for m in frontier:
                self.t.dep(("memberof", m))
                for r in self.tx.all("SELECT group_id, expires_at FROM group_members WHERE member_id=? AND state='active'", (m,)):
                    exp = r["expires_at"]
                    if exp is not None:
                        if exp <= self.now:
                            continue
                        self.t.until(exp)
                    if r["group_id"] not in seen:
                        seen.add(r["group_id"])
                        nxt.append(r["group_id"])
            if not nxt:
                break
            frontier = nxt
        return seen

    def group_names(self, org_id: str, gids: set[str]) -> dict[str, str]:
        out = {}
        for g in sorted(gids):
            self.t.dep(("group", g))
            row = self.tx.one("SELECT name, org_id FROM groups WHERE id=?", (g,))
            if row and row["org_id"] == org_id:
                out[g] = row["name"]
        return out

    # ------------------------------------------------------------------ resources
    def resource(self, org_id: str, ref: str) -> tuple[str | None, dict]:
        self.t.dep(("res", org_id, ref))
        row = self.tx.one("SELECT parent_ref, attrs FROM resources WHERE org_id=? AND ref=?", (org_id, ref))
        return (row["parent_ref"], json.loads(row["attrs"])) if row else (None, {})

    def resource_chain(self, org_id: str, ref: str) -> list[str]:
        chain = [ref]
        cur = ref
        while len(chain) < MAX_RESOURCE_DEPTH:
            parent, _ = self.resource(org_id, cur)
            if not parent or parent in chain:
                break
            chain.append(parent)
            cur = parent
        else:
            raise HierarchyTooDeep(ref)
        return chain

    # ------------------------------------------------------------------ grants
    def assignments(self, org_id: str, subjects: list[str]) -> list[dict]:
        out: list[dict] = []
        for s in subjects:
            self.t.dep(("assign", org_id, s))
            rows = self.tx.all(
                "SELECT a.id,a.subject,a.role_id,a.scope,a.effect,a.not_before,a.expires_at,r.name AS role_name,r.permissions,r.org_id AS role_org "
                "FROM role_assignments a JOIN roles r ON r.id=a.role_id WHERE a.org_id=? AND a.subject=?",
                (org_id, s),
            )
            for r in rows:
                self.t.dep(("role", r["role_id"]))
                if r["role_org"] != org_id:
                    continue
                if r["expires_at"] is not None:
                    if r["expires_at"] <= self.now:
                        continue
                    self.t.until(r["expires_at"])
                if r["not_before"] is not None and r["not_before"] > self.now:
                    self.t.until(r["not_before"])
                    continue
                out.append({"id": r["id"], "subject": r["subject"], "role_id": r["role_id"], "role": r["role_name"], "scope": r["scope"],
                            "effect": r["effect"], "permissions": json.loads(r["permissions"])})
        return out

    def tuples(self, org_id: str, obj: str, relation: str) -> list[dict]:
        self.t.dep(("tuples", org_id, obj))
        out = []
        for r in self.tx.all("SELECT subject, subject_relation, expires_at FROM tuples WHERE org_id=? AND obj=? AND relation=?", (org_id, obj, relation)):
            if r["expires_at"] is not None:
                if r["expires_at"] <= self.now:
                    continue
                self.t.until(r["expires_at"])
            out.append({"subject": r["subject"], "subject_relation": r["subject_relation"]})
        return out

    def namespace(self, org_id: str, ns_name: str) -> rebac.Namespace | None:
        self.t.dep(("ns", org_id, ns_name))
        row = self.tx.one("SELECT version, config FROM namespaces WHERE org_id=? AND name=?", (org_id, ns_name))
        if row is None:
            return None
        key = (org_id, ns_name, row["version"])
        cache = self.core.ns_cache
        ns = cache.get(key)
        if ns is None:
            ns = rebac.compile_namespace(json.loads(row["config"]))
            if len(cache) > 2000:
                cache.clear()
            cache[key] = ns
        return ns

    def policies(self, org_ids: list[str]) -> list[tuple[str, str, int, pol.PolicyDoc]]:
        """Active policy documents for each org id given (self first, then ancestors)."""
        out = []
        for oid in org_ids:
            self.t.dep(("policy", oid))
            rows = self.tx.all(
                "SELECT s.name, s.version, s.doc, s.doc_hash FROM policy_active a JOIN policy_sets s "
                "ON s.org_id=a.org_id AND s.name=a.name AND s.version=a.version WHERE a.org_id=? ORDER BY s.name",
                (oid,),
            )
            for r in rows:
                cache = self.core.policy_cache
                doc = cache.get(r["doc_hash"])
                if doc is None:
                    doc = pol.compile_document(json.loads(r["doc"]))
                    if len(cache) > 2000:
                        cache.clear()
                    cache[r["doc_hash"]] = doc
                out.append((oid, r["name"], r["version"], doc))
        return out

    def delegations(self, org_id: str, delegatee: str) -> list[dict]:
        self.t.dep(("deleg", org_id, delegatee))
        out = []
        for r in self.tx.all("SELECT * FROM delegations WHERE org_id=? AND delegatee=? AND state='active'", (org_id, delegatee)):
            if r["expires_at"] <= self.now:
                continue
            self.t.until(r["expires_at"])
            out.append({"id": r["id"], "delegator": r["delegator"], "actions": json.loads(r["actions"]), "scope": r["scope"],
                        "redelegate": bool(r["redelegate"])})
        return out


__all__ = ["Reader", "Tracker", "split_ref"]
