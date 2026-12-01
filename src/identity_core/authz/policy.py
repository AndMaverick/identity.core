"""Policy documents: validation, compilation, schema migration, hashing and conflict analysis.

Schema 2 (current):
    {"schema_version": 2, "guardrail": false,
     "statements": [{"id": "s1", "effect": "allow"|"deny", "actions": [pattern], "resources": [pattern],
                     "subjects": ["*" | principal id | group id | "kind:user" | "kind:service"],
                     "condition": "<expression>", "inherit": true, "description": ""}]}

Schema 1 (legacy, migrated by `migrate_document`):
    {"schema_version": 1, "rules": [{"id", "effect": "permit"|"forbid", "action": str, "resource": str,
                                     "subject": str, "when": {"<path>": <literal>, ...}}]}

`guardrail: true` documents have their deny statements applied to every descendant organization.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from ..errors import PolicyError
from ..util import canonical_json
from . import expr
from .patterns import (
    action_covers,
    check_action_pattern,
    check_resource_pattern,
    overlap,
    resource_covers,
)

CURRENT_SCHEMA = 2
MAX_STATEMENTS = 500
MAX_DOC_BYTES = 256 * 1024
_SUBJECT_PREFIXES = ("usr_", "svc_", "grp_")


@dataclass(frozen=True)
class Statement:
    id: str
    effect: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    subjects: tuple[str, ...]
    condition_src: str | None
    condition: Any
    inherit: bool
    description: str
    uses_now: bool = False


@dataclass(frozen=True)
class PolicyDoc:
    statements: tuple[Statement, ...]
    guardrail: bool
    schema_version: int = CURRENT_SCHEMA


def _list_of_str(v: Any, what: str) -> list[str]:
    if not isinstance(v, list) or not v or not all(isinstance(x, str) for x in v) or len(v) > 100:
        raise PolicyError(f"{what} must be a non-empty list of strings (max 100)")
    return v


def compile_document(doc: Any) -> PolicyDoc:
    """Validate and compile a schema-2 document. Raises PolicyError with the offending statement id."""
    if not isinstance(doc, dict):
        raise PolicyError("policy document must be an object")
    if len(canonical_json(doc)) > MAX_DOC_BYTES:
        raise PolicyError("policy document too large")
    if doc.get("schema_version") != CURRENT_SCHEMA:
        raise PolicyError(f"schema_version must be {CURRENT_SCHEMA}; migrate older documents first")
    unknown = set(doc) - {"schema_version", "guardrail", "statements"}
    if unknown:
        raise PolicyError(f"unknown document fields: {sorted(unknown)}")
    stmts = doc.get("statements")
    if not isinstance(stmts, list) or len(stmts) > MAX_STATEMENTS:
        raise PolicyError(f"statements must be a list of at most {MAX_STATEMENTS}")
    guard = doc.get("guardrail", False)
    if not isinstance(guard, bool):
        raise PolicyError("guardrail must be boolean")
    seen: set[str] = set()
    out: list[Statement] = []
    for idx, s in enumerate(stmts):
        if not isinstance(s, dict):
            raise PolicyError(f"statement #{idx} must be an object")
        sid = s.get("id")
        if not isinstance(sid, str) or not (0 < len(sid) <= 64):
            raise PolicyError(f"statement #{idx} needs an id of 1..64 characters")
        if sid in seen:
            raise PolicyError(f"duplicate statement id {sid!r}")
        seen.add(sid)
        bad = set(s) - {"id", "effect", "actions", "resources", "subjects", "condition", "inherit", "description"}
        if bad:
            raise PolicyError(f"statement {sid!r} has unknown fields {sorted(bad)}")
        if s.get("effect") not in ("allow", "deny"):
            raise PolicyError(f"statement {sid!r}: effect must be allow or deny")
        try:
            actions = tuple(check_action_pattern(a) for a in _list_of_str(s.get("actions"), "actions"))
            resources = tuple(check_resource_pattern(r) for r in _list_of_str(s.get("resources"), "resources"))
        except Exception as exc:
            raise PolicyError(f"statement {sid!r}: {exc}") from exc
        subjects = tuple(_list_of_str(s.get("subjects", ["*"]), "subjects"))
        for sub in subjects:
            if sub != "*" and sub not in ("kind:user", "kind:service") and not sub.startswith(_SUBJECT_PREFIXES):
                raise PolicyError(f"statement {sid!r}: bad subject selector {sub!r}")
        cond_src = s.get("condition")
        cond = None
        uses_now = False
        if cond_src is not None:
            if not isinstance(cond_src, str):
                raise PolicyError(f"statement {sid!r}: condition must be a string")
            try:
                cond = expr.parse(cond_src)
            except Exception as exc:
                raise PolicyError(f"statement {sid!r}: {exc}") from exc
            uses_now = ("env", "now") in {p[:2] for p in expr.paths(cond)}
        inherit = s.get("inherit", True)
        if not isinstance(inherit, bool):
            raise PolicyError(f"statement {sid!r}: inherit must be boolean")
        desc = s.get("description", "")
        if not isinstance(desc, str) or len(desc) > 500:
            raise PolicyError(f"statement {sid!r}: description must be a string up to 500 characters")
        out.append(Statement(sid, s["effect"], actions, resources, subjects, cond_src, cond, inherit, desc, uses_now))
    return PolicyDoc(tuple(out), guard)


def doc_hash(doc: dict) -> str:
    return hashlib.sha256(canonical_json(doc)).hexdigest()


# --------------------------------------------------------------------------- migration ----
def _migrate_1_to_2(doc: dict) -> dict:
    rules = doc.get("rules")
    if not isinstance(rules, list):
        raise PolicyError("schema 1 document must contain a 'rules' list")
    stmts = []
    for r in rules:
        if not isinstance(r, dict) or r.get("effect") not in ("permit", "forbid"):
            raise PolicyError("schema 1 rule needs effect permit|forbid")
        s: dict[str, Any] = {
            "id": r.get("id"),
            "effect": "allow" if r["effect"] == "permit" else "deny",
            "actions": [r.get("action", "*")],
            "resources": [r.get("resource", "*")],
            "subjects": [r.get("subject", "*")],
        }
        when = r.get("when")
        if when:
            if not isinstance(when, dict):
                raise PolicyError("schema 1 'when' must be an object of path: literal pairs")
            clauses = []
            for path in sorted(when):
                lit = when[path]
                if not isinstance(lit, str | int | float | bool):
                    raise PolicyError("schema 1 'when' literals must be scalars")
                clauses.append(f"{path} == {json.dumps(lit)}")
            s["condition"] = " and ".join(clauses)
        stmts.append(s)
    return {"schema_version": 2, "guardrail": bool(doc.get("guardrail", False)), "statements": stmts}


MIGRATIONS = {1: _migrate_1_to_2}


def migrate_document(doc: Any, *, to: int = CURRENT_SCHEMA) -> dict:
    if not isinstance(doc, dict) or not isinstance(doc.get("schema_version"), int):
        raise PolicyError("document has no integer schema_version")
    version = doc["schema_version"]
    if version > to:
        raise PolicyError(f"document schema {version} is newer than supported {to}")
    cur = doc
    while version < to:
        step = MIGRATIONS.get(version)
        if step is None:
            raise PolicyError(f"no migration from schema {version}")
        cur = step(cur)
        version = cur["schema_version"]
    compile_document(cur)  # the migrated document must itself be valid
    return cur


# --------------------------------------------------------------------------- analysis -----
@dataclass
class Finding:
    kind: str
    severity: str
    statements: list[str]
    detail: str
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "severity": self.severity, "statements": self.statements, "detail": self.detail, **self.extra}


def _subjects_overlap(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    if "*" in a or "*" in b:
        return True
    return bool(set(a) & set(b))


def _subjects_cover(deny: tuple[str, ...], allow: tuple[str, ...]) -> bool:
    return "*" in deny or all(s in deny for s in allow)


def _dim_covers(cover, big: tuple[str, ...], small: tuple[str, ...]) -> bool:
    return all(any(cover(b, s) for b in big) for s in small)


def _dim_overlaps(cover, a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    return any(overlap(cover, x, y) for x in a for y in b)


def analyze(docs: list[tuple[str, PolicyDoc]]) -> list[Finding]:
    """Static conflict analysis across policy documents (name, doc).

    Reports, with exact pattern reasoning (no sampling):
      shadowed_allow  allow statement completely covered by an unconditional deny
      conflict        allow and deny overlap on actions, resources and subjects (deny wins at runtime)
      duplicate       identical statements
      unsatisfiable   a condition that constrains one attribute to two different values
    A pair of conditioned statements whose equality constraints are provably disjoint is NOT reported.
    Subject selectors of different kinds (a user id and a group id) are conservatively treated as
    potentially overlapping, because group membership is runtime data.
    """
    flat = [(f"{n}:{s.id}", s) for n, d in docs for s in d.statements]
    out: list[Finding] = []
    for label, s in flat:
        if s.condition is not None:
            c = expr.equality_constraints(s.condition)
            if c is not None and any(k[-1] == "<conflict>" for k in c):
                out.append(Finding("unsatisfiable", "warning", [label], "condition requires one attribute to equal two different values"))
    for i, (la, a) in enumerate(flat):
        for lb, b in flat[i + 1 :]:
            if (a.effect, a.actions, a.resources, a.subjects, a.condition_src, a.inherit) == (b.effect, b.actions, b.resources, b.subjects, b.condition_src, b.inherit):
                out.append(Finding("duplicate", "info", [la, lb], "statements are identical"))
                continue
            if a.effect == b.effect:
                continue
            allow, deny, la_, ld_ = (a, b, la, lb) if a.effect == "allow" else (b, a, lb, la)
            if not (_dim_overlaps(action_covers, allow.actions, deny.actions)
                    and _dim_overlaps(resource_covers, allow.resources, deny.resources)
                    and (_subjects_overlap(allow.subjects, deny.subjects) or _selectors_may_meet(allow.subjects, deny.subjects))):
                continue
            if allow.condition is not None and deny.condition is not None and expr.provably_disjoint(allow.condition, deny.condition):
                continue
            full = (
                deny.condition is None
                and _dim_covers(action_covers, deny.actions, allow.actions)
                and _dim_covers(resource_covers, deny.resources, allow.resources)
                and _subjects_cover(deny.subjects, allow.subjects)
                and (not allow.inherit or deny.inherit)
            )
            if full:
                out.append(Finding("shadowed_allow", "warning", [la_, ld_], "allow is fully overridden by an unconditional deny"))
            else:
                sev = "warning" if allow.condition is None and deny.condition is None else "info"
                out.append(Finding("conflict", sev, [la_, ld_], "allow and deny overlap; deny takes precedence where both apply"))
    return out


def _selectors_may_meet(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    """Different selector kinds can still match one subject (a user who is in a group)."""
    def kinds(t: tuple[str, ...]) -> set[str]:
        return {"u" if s.startswith("usr_") else "s" if s.startswith("svc_") else "g" if s.startswith("grp_") else s for s in t}
    ka, kb = kinds(a), kinds(b)
    if "g" in ka and ({"u", "kind:user"} & kb or "g" in kb):
        return True
    return "g" in kb and bool({"u", "kind:user"} & ka)
