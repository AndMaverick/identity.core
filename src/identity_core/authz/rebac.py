"""Relationship-based authorization (Zanzibar-style): namespaces with userset rewrites, check and expand.

Tuple form:  object#relation@subject   or   object#relation@object2#relation2 (a userset).
Rewrites: this | computed_userset | tuple_to_userset | union | intersection | exclusion.
Cycles in the data are tolerated: a node that is re-entered while still being evaluated contributes
"no grant" (least fixed point), results are memoised per check, and depth and visit budgets bound the
work. Exceeding a budget raises RebacLimit; the engine treats that as a failure of the whole relation
(fail closed: never a grant, and for deny relations a deny).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..errors import PolicyError
from .patterns import TYPE_RE, split_ref

MAX_DEPTH = 32
MAX_VISITS = 4000
MAX_RELATIONS = 64
REL_RE = TYPE_RE
# `org:<id>` is the resource every administration permission is checked against. A namespace for it would let a holder of
# tuple-writing rights map administration actions onto relations of their own choosing, bypassing the approval workflow.
RESERVED_TYPES = ("group", "org")


class RebacLimit(Exception):
    pass


@dataclass(frozen=True)
class This:
    pass


@dataclass(frozen=True)
class Computed:
    relation: str


@dataclass(frozen=True)
class TupleToUserset:
    tupleset: str
    computed: str


@dataclass(frozen=True)
class Union:
    nodes: tuple


@dataclass(frozen=True)
class Intersection:
    nodes: tuple


@dataclass(frozen=True)
class Exclusion:
    base: Any
    subtract: Any


@dataclass(frozen=True)
class ActionRule:
    allow: str | None
    deny: str | None


@dataclass(frozen=True)
class Namespace:
    name: str
    relations: dict
    actions: dict


def _node(raw: Any, relations: set[str], depth: int = 0) -> Any:
    if depth > 8 or not isinstance(raw, dict) or len(raw) != 1:
        raise PolicyError("invalid rewrite node")
    (kind, body), = raw.items()
    if kind == "this":
        return This()
    if kind == "computed":
        if body not in relations:
            raise PolicyError(f"computed relation {body!r} is not declared in this namespace")
        return Computed(body)
    if kind == "tupleset":
        if not isinstance(body, dict) or set(body) != {"relation", "computed"} or not all(isinstance(v, str) and REL_RE.match(v) for v in body.values()):
            raise PolicyError("tupleset needs {relation, computed}")
        return TupleToUserset(body["relation"], body["computed"])
    if kind in ("union", "intersection"):
        if not isinstance(body, list) or not 1 <= len(body) <= 16:
            raise PolicyError(f"{kind} needs 1..16 children")
        kids = tuple(_node(b, relations, depth + 1) for b in body)
        return Union(kids) if kind == "union" else Intersection(kids)
    if kind == "exclusion":
        if not isinstance(body, dict) or set(body) != {"base", "subtract"}:
            raise PolicyError("exclusion needs {base, subtract}")
        return Exclusion(_node(body["base"], relations, depth + 1), _node(body["subtract"], relations, depth + 1))
    raise PolicyError(f"unknown rewrite {kind!r}")


def _computed_refs(node: Any) -> set[str]:
    if isinstance(node, Computed):
        return {node.relation}
    if isinstance(node, Union | Intersection):
        return set().union(*(_computed_refs(n) for n in node.nodes))
    if isinstance(node, Exclusion):
        return _computed_refs(node.base) | _computed_refs(node.subtract)
    return set()


def compile_namespace(cfg: Any) -> Namespace:
    if not isinstance(cfg, dict) or set(cfg) - {"name", "relations", "actions"}:
        raise PolicyError("namespace config must have name, relations, actions")
    name = cfg.get("name")
    if not isinstance(name, str) or not TYPE_RE.match(name) or name in RESERVED_TYPES:
        raise PolicyError("namespace name must match [a-z][a-z0-9_]* and cannot be 'group' or 'org' (reserved)")
    rels = cfg.get("relations")
    if not isinstance(rels, dict) or not rels or len(rels) > MAX_RELATIONS:
        raise PolicyError(f"relations must be a non-empty object (max {MAX_RELATIONS})")
    for r in rels:
        if not REL_RE.match(r):
            raise PolicyError(f"bad relation name {r!r}")
    names = set(rels)
    compiled: dict[str, Any] = {}
    for r, body in rels.items():
        if body in ({}, None):
            compiled[r] = This()
        elif isinstance(body, dict) and set(body) == {"rewrite"}:
            compiled[r] = _node(body["rewrite"], names)
        else:
            raise PolicyError(f"relation {r!r}: expected {{}} or {{\"rewrite\": ...}}")
    # reject pure computed-userset cycles (a -> b -> a with nothing else): they can never grant
    for r, node in compiled.items():
        seen, stack = set(), list(_computed_refs(node))
        while stack:
            c = stack.pop()
            if c == r:
                raise PolicyError(f"relation {r!r} is defined in terms of itself through computed relations")
            if c not in seen:
                seen.add(c)
                stack.extend(_computed_refs(compiled[c]))
    acts: dict[str, ActionRule] = {}
    for a, rule in (cfg.get("actions") or {}).items():
        from .patterns import check_action

        check_action(a)
        if not isinstance(rule, dict) or set(rule) - {"allow", "deny"} or not rule:
            raise PolicyError(f"action {a!r}: expected {{allow?, deny?}}")
        for k in rule.values():
            if k not in names:
                raise PolicyError(f"action {a!r} refers to undeclared relation {k!r}")
        acts[a] = ActionRule(rule.get("allow"), rule.get("deny"))
    return Namespace(name, compiled, acts)


class Checker:
    """One subject, one check run. Not thread-safe; create per evaluation."""

    def __init__(self, reader, org_id: str, subject: str, groups: set[str], get_ns):
        self.r, self.org, self.subject, self.groups, self.get_ns = reader, org_id, subject, groups, get_ns
        self.memo: dict[tuple[str, str], list[str] | None] = {}
        self.inflight: set[tuple[str, str]] = set()
        self.visits = 0

    def check(self, obj: str, relation: str, depth: int = 0) -> list[str] | None:
        key = (obj, relation)
        if key in self.memo:
            return self.memo[key]
        if key in self.inflight:
            return None  # cycle: contributes nothing
        if depth > MAX_DEPTH:
            raise RebacLimit("depth")
        self.visits += 1
        if self.visits > MAX_VISITS:
            raise RebacLimit("visits")
        self.inflight.add(key)
        try:
            otype = split_ref(obj)[0]
            ns = self.get_ns(self.org, otype)
            if ns is None:
                node: Any = This()
            else:
                node = ns.relations.get(relation)
                if node is None:
                    self.memo[key] = None
                    return None
            proof = self._eval(node, obj, relation, depth)
        finally:
            self.inflight.discard(key)
        self.memo[key] = proof
        return proof

    def _tuples(self, obj: str, relation: str):
        rows = list(self.r.tuples(self.org, obj, relation))
        if relation == "parent":
            parent = self.r.resource(self.org, obj)[0]
            if parent:
                rows.append({"subject": parent, "subject_relation": ""})
        return rows

    def _eval(self, node: Any, obj: str, relation: str, depth: int) -> list[str] | None:
        if isinstance(node, This):
            for t in self._tuples(obj, relation):
                subj, srel = t["subject"], t["subject_relation"]
                here = f"{obj}#{relation}"
                if srel == "":
                    if subj == self.subject or subj == "*":
                        return [f"{here}@{subj}"]
                    if subj.startswith("grp_") and subj in self.groups:
                        return [f"{here}@{subj}", f"{subj} contains {self.subject}"]
                elif subj.startswith("grp_") or (subj.startswith("group:") and srel == "member"):
                    gid = subj.removeprefix("group:")
                    if srel == "member" and gid in self.groups:
                        return [f"{here}@group:{gid}#member", f"{gid} contains {self.subject}"]
                else:
                    sub = self.check(subj, srel, depth + 1)
                    if sub is not None:
                        return [f"{here}@{subj}#{srel}", *sub]
            return None
        if isinstance(node, Computed):
            sub = self.check(obj, node.relation, depth + 1)
            return None if sub is None else [f"{obj}#{relation} <- {obj}#{node.relation}", *sub]
        if isinstance(node, TupleToUserset):
            for t in self._tuples(obj, node.tupleset):
                if t["subject_relation"] != "":
                    continue
                try:
                    split_ref(t["subject"])
                except Exception:  # noqa: S112 (a malformed reference cannot match; skipping is the specified behaviour)  # nosec B112
                    continue
                sub = self.check(t["subject"], node.computed, depth + 1)
                if sub is not None:
                    return [f"{obj}#{relation} <- {obj}#{node.tupleset}->{t['subject']}#{node.computed}", *sub]
            return None
        if isinstance(node, Union):
            for child in node.nodes:
                sub = self._eval(child, obj, relation, depth)
                if sub is not None:
                    return sub
            return None
        if isinstance(node, Intersection):
            proofs: list[str] = []
            for child in node.nodes:
                sub = self._eval(child, obj, relation, depth)
                if sub is None:
                    return None
                proofs.extend(sub)
            return [f"{obj}#{relation} (intersection)", *proofs]
        if isinstance(node, Exclusion):
            base = self._eval(node.base, obj, relation, depth)
            if base is None:
                return None
            if self._eval(node.subtract, obj, relation, depth) is not None:
                return None
            return [f"{obj}#{relation} (exclusion)", *base]
        raise RebacLimit("unknown node")  # pragma: no cover


def expand(reader, org_id: str, get_ns, obj: str, relation: str, *, max_depth: int = 8, _path: tuple = (), _budget: list | None = None) -> dict:
    """Expand a relation into the tree of subjects that hold it. Cycle-safe and budgeted."""
    budget = _budget if _budget is not None else [500]
    budget[0] -= 1
    node: dict[str, Any] = {"object": obj, "relation": relation}
    if (obj, relation) in _path:
        return {**node, "cycle": True}
    if budget[0] < 0 or len(_path) >= max_depth:
        return {**node, "truncated": True}
    path = (*_path, (obj, relation))
    ns = get_ns(org_id, split_ref(obj)[0])
    rel_node: Any = This() if ns is None else ns.relations.get(relation)
    if rel_node is None:
        return {**node, "undefined": True}

    def tuples(o: str, r: str) -> list[dict]:
        rows = list(reader.tuples(org_id, o, r))
        if r == "parent":
            parent = reader.resource(org_id, o)[0]
            if parent:
                rows.append({"subject": parent, "subject_relation": ""})
        return rows

    def go(n: Any) -> dict:
        if isinstance(n, This):
            subs, usersets = [], []
            for t in tuples(obj, relation):
                if t["subject_relation"] == "":
                    subs.append(t["subject"])
                else:
                    usersets.append(expand(reader, org_id, get_ns, t["subject"], t["subject_relation"], max_depth=max_depth, _path=path, _budget=budget))
            return {"op": "this", "subjects": sorted(subs), "usersets": usersets}
        if isinstance(n, Computed):
            return {"op": "computed", "child": expand(reader, org_id, get_ns, obj, n.relation, max_depth=max_depth, _path=path, _budget=budget)}
        if isinstance(n, TupleToUserset):
            kids = []
            for t in tuples(obj, n.tupleset):
                try:
                    split_ref(t["subject"])
                except Exception:  # noqa: S112 (a malformed reference cannot match; skipping is the specified behaviour)  # nosec B112
                    continue
                kids.append(expand(reader, org_id, get_ns, t["subject"], n.computed, max_depth=max_depth, _path=path, _budget=budget))
            return {"op": "tupleset", "via": n.tupleset, "children": kids}
        if isinstance(n, Union | Intersection):
            return {"op": "union" if isinstance(n, Union) else "intersection", "children": [go(c) for c in n.nodes]}
        if isinstance(n, Exclusion):
            return {"op": "exclusion", "base": go(n.base), "subtract": go(n.subtract)}
        return {"op": "unknown"}  # pragma: no cover

    return {**node, "tree": go(rel_node)}
