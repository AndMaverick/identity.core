"""Authorization write side: roles, assignments, resource hierarchy, tuples, namespaces, policies, delegation.

Every mutating method runs in one transaction that also writes the audit record and publishes the exact
dependency keys it affects to the change bus, so cached decisions are invalidated precisely on commit.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from ..errors import ApprovalRequired, Conflict, NotFound, PermissionDenied, StateError, ValidationError
from ..util import check_str, new_id, norm_name
from . import policy as pol
from . import rebac
from .patterns import action_covers, check_action, check_action_pattern, check_ref, split_ref

if TYPE_CHECKING:
    from ..core import Core

MAX_RESOURCE_DEPTH = 64
MAX_DELEGATION_SECONDS = 30 * 86400
REL_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
POLICY_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")


class SimulationRollback(Exception):
    """Raised internally to unwind a simulation transaction."""


class ApprovalGrant:
    """Capability proving an approved workflow authorised a sensitive change. Only ApprovalService mints it."""

    __slots__ = ("approval_id",)

    def __init__(self, approval_id: str):
        self.approval_id = approval_id


def _need_approval(approved: Any, what: str) -> None:
    if not isinstance(approved, ApprovalGrant):
        raise ApprovalRequired(f"{what} requires an approved change request", details={"change": what})


class AuthzRepo:
    def __init__(self, core: Core):
        self.core = core

    # ------------------------------------------------------------------ helpers
    def _org_active(self, tx, org_id: str) -> None:
        row = tx.one("SELECT state FROM orgs WHERE id=?", (org_id,))
        if row is None:
            raise NotFound("organization not found")
        if row["state"] != "active":
            raise StateError("organization is not active")

    def _subject(self, tx, org_id: str, subject: str) -> str:
        """Validate that `subject` is a live principal or a group of THIS organization."""
        if not isinstance(subject, str):
            raise ValidationError("subject must be a user, service or group id")
        if subject.startswith(("usr_", "svc_")):
            row = tx.one("SELECT org_id, state FROM principals WHERE id=?", (subject,))
            if row is None or row["org_id"] != org_id or row["state"] == "deleted":
                raise NotFound("subject not found")
        elif subject.startswith("grp_"):
            row = tx.one("SELECT org_id FROM groups WHERE id=?", (subject,))
            if row is None or row["org_id"] != org_id:
                raise NotFound("subject not found")
        else:
            raise ValidationError("subject must be a user, service or group id")
        return subject

    @staticmethod
    def _time(v: Any, what: str) -> float | None:
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, int | float) or v != v or v < 0:
            raise ValidationError(f"{what} must be epoch seconds")
        return float(v)

    def _audit(self, tx, org_id: str, actor: str, action: str, target: str, detail: dict | None = None) -> None:
        self.core.audit.record(tx, org_id, actor, action, target, detail)


    # ------------------------------------------------------------------ privilege ceiling
    # Sensitive roles are gated by approval, but that gate only sees the flag its creator chose and only the direct
    # assignment. These checks close the other routes to the same power: minting or widening a role, joining a group that
    # carries a role, and taking over the credentials of a more privileged account. A caller that is itself an identity
    # (user or service) may not hand out, or reach through, permissions it does not hold; system actors (the operator
    # bootstrap, an executed approval, a provisioning credential) are not identities and are not subject to the ceiling.
    @staticmethod
    def is_identity(actor: str) -> bool:
        return isinstance(actor, str) and actor.startswith(("usr_", "svc_"))

    @staticmethod
    def administrative(patterns: Any) -> set[str]:
        """The patterns that can authorise an administration action (`*` and anything under `org.`). Application permissions
        such as `doc.read` are what a tenant administrator exists to hand out, so they are outside the ceiling."""
        return {p for p in patterns if p == "*" or p.split(".", 1)[0] == "org"}

    def role_patterns(self, tx, org_id: str, subject: str, *, scope: str | None) -> set[str]:
        """Allow-permission patterns `subject` receives from role assignments, directly or through its groups.

        `scope=None` counts every assignment, including future-dated ones (what the subject holds or will hold: used for
        targets). A string counts only assignments that are in force now and apply at organization level or at that
        scope (what the subject can use today: used for actors).
        """
        now = self.core.clock.now()
        owners = [subject, *sorted(self.core.groups.effective_groups(subject, tx=tx)[0])]
        out: set[str] = set()
        for owner in owners:
            for r in tx.all("SELECT a.scope, a.not_before, a.expires_at, r.permissions FROM role_assignments a JOIN roles r ON r.id=a.role_id "
                            "WHERE a.org_id=? AND a.subject=? AND a.effect='allow' AND r.org_id=?", (org_id, owner, org_id)):
                if r["expires_at"] is not None and r["expires_at"] <= now:
                    continue
                if scope is not None and ((r["not_before"] is not None and r["not_before"] > now) or r["scope"] not in ("", scope, f"org:{org_id}")):
                    continue
                out.update(json.loads(r["permissions"]))
        return out

    def actor_covers(self, tx, org_id: str, actor: str, patterns: set[str] | list[str], *, scope: str = "") -> bool:
        """Does `actor` itself hold every administrative permission pattern? Concrete actions are asked of the decision engine (so denies,
        policies and delegations count); wildcards must be covered by a wildcard the actor holds."""
        held: set[str] | None = None
        for p in self.administrative(patterns):
            if "*" in p:
                if held is None:
                    held = self.role_patterns(tx, org_id, actor, scope=scope)
                if not any(action_covers(h, p) for h in held):
                    return False
            elif not self.core.authorizer.holds(tx, org_id, actor, p, f"org:{org_id}"):
                return False
        return True

    def assert_may_grant(self, tx, org_id: str, actor: str, permissions: list[str] | set[str], *, scope: str = "", approved: Any = None, what: str) -> None:
        """Refuse (as an approval-required change) a grant of permissions the acting identity does not itself hold."""
        if isinstance(approved, ApprovalGrant) or not self.is_identity(actor) or not self.administrative(permissions):
            return
        if not self.actor_covers(tx, org_id, actor, permissions, scope=scope):
            raise ApprovalRequired(f"{what} grants permissions the caller does not hold and requires an approved change request", details={"change": what})

    def assert_not_above(self, tx, org_id: str, actor: str, target: str, *, what: str) -> None:
        """Refuse to let an identity act on the credentials or membership of a subject holding permissions it does not hold."""
        if not self.is_identity(actor) or actor == target:
            return
        needed = self.administrative(self.role_patterns(tx, org_id, target, scope=None))
        if needed and not self.actor_covers(tx, org_id, actor, needed):
            raise PermissionDenied(f"{what}: the target holds permissions the caller does not hold")

    # ------------------------------------------------------------------ roles
    def create_role(self, org_id: str, name: str, permissions: list[str], *, sensitive: bool = False, actor: str) -> dict:
        check_str(name, "role name", max_len=64)
        if not isinstance(permissions, list) or len(permissions) > 200:
            raise ValidationError("permissions must be a list of at most 200 patterns")
        perms = sorted({check_action_pattern(p) for p in permissions})
        with self.core.db.tx() as tx:
            self._org_active(tx, org_id)
            if tx.one("SELECT 1 FROM roles WHERE org_id=? AND name_norm=?", (org_id, norm_name(name))):
                raise Conflict("role name already in use")
            rid = new_id("rol_")
            tx.execute("INSERT INTO roles(id,org_id,name,name_norm,permissions,sensitive,created_at) VALUES(?,?,?,?,?,?,?)",
                       (rid, org_id, name, norm_name(name), json.dumps(perms), int(bool(sensitive)), self.core.clock.now()))
            self._audit(tx, org_id, actor, "role.create", rid, {"name": name, "permissions": perms})
            self.core.changes.record(tx, org_id, [("role", rid)])
            return self._role(tx, org_id, rid)

    def _role(self, tx, org_id: str, ref: str) -> dict:
        if not isinstance(ref, str):
            raise ValidationError("role must be a role id or name")
        row = tx.one("SELECT * FROM roles WHERE org_id=? AND (id=? OR name_norm=?)", (org_id, ref, norm_name(ref)))
        if row is None:
            raise NotFound("role not found")
        return {"id": row["id"], "org_id": row["org_id"], "name": row["name"], "permissions": json.loads(row["permissions"]),
                "sensitive": bool(row["sensitive"])}

    def get_role(self, org_id: str, ref: str) -> dict:
        with self.core.db.snapshot() as tx:
            return self._role(tx, org_id, ref)

    def list_roles(self, org_id: str) -> list[dict]:
        with self.core.db.snapshot() as tx:
            return [self._role(tx, org_id, r["id"]) for r in tx.all("SELECT id FROM roles WHERE org_id=? ORDER BY name_norm", (org_id,))]

    def update_role(self, org_id: str, ref: str, *, permissions: list[str] | None = None, sensitive: bool | None = None, actor: str,
                    approved: Any = None) -> dict:
        with self.core.db.tx() as tx:
            role = self._role(tx, org_id, ref)
            perms = role["permissions"] if permissions is None else sorted({check_action_pattern(p) for p in permissions})
            sens = role["sensitive"] if sensitive is None else bool(sensitive)
            if role["sensitive"] and not sens or (role["sensitive"] and perms != role["permissions"]):
                _need_approval(approved, f"changing sensitive role {role['name']}")
            self.assert_may_grant(tx, org_id, actor, set(perms) - set(role["permissions"]), approved=approved, what=f"adding permissions to role {role['name']}")
            tx.execute("UPDATE roles SET permissions=?, sensitive=? WHERE id=?", (json.dumps(perms), int(sens), role["id"]))
            self._audit(tx, org_id, actor, "role.update", role["id"], {"permissions": perms, "sensitive": sens})
            self.core.changes.record(tx, org_id, [("role", role["id"])])
            return self._role(tx, org_id, role["id"])

    def delete_role(self, org_id: str, ref: str, *, actor: str) -> None:
        with self.core.db.tx() as tx:
            role = self._role(tx, org_id, ref)
            if tx.one("SELECT 1 FROM role_assignments WHERE role_id=?", (role["id"],)):
                raise Conflict("role is still assigned")
            tx.execute("DELETE FROM roles WHERE id=?", (role["id"],))
            self._audit(tx, org_id, actor, "role.delete", role["id"], {"name": role["name"]})
            self.core.changes.record(tx, org_id, [("role", role["id"])])

    # ------------------------------------------------------------------ assignments
    def assign_role(self, org_id: str, subject: str, role_ref: str, *, scope: str = "", effect: str = "allow",
                    not_before: float | None = None, expires_at: float | None = None, actor: str, approved: Any = None) -> dict:
        if effect not in ("allow", "deny"):
            raise ValidationError("effect must be allow or deny")
        if scope != "":
            check_ref(scope)
        nb, exp = self._time(not_before, "not_before"), self._time(expires_at, "expires_at")
        now = self.core.clock.now()
        if exp is not None and exp <= now:
            raise ValidationError("expires_at must be in the future")
        if nb is not None and exp is not None and nb >= exp:
            raise ValidationError("not_before must precede expires_at")
        with self.core.db.tx() as tx:
            self._org_active(tx, org_id)
            self._subject(tx, org_id, subject)
            role = self._role(tx, org_id, role_ref)
            if role["sensitive"] and effect == "allow":
                _need_approval(approved, f"assigning sensitive role {role['name']}")
            if effect == "allow":
                self.assert_may_grant(tx, org_id, actor, role["permissions"], scope=scope, approved=approved, what=f"assigning role {role['name']}")
            elif not isinstance(approved, ApprovalGrant):
                # A deny overrides every allow, so denying a more privileged subject is a way to lock it out of administration.
                self.assert_not_above(tx, org_id, actor, subject, what="denying a role to a subject that holds permissions the caller does not hold")
            aid = new_id("asg_")
            tx.execute(
                "INSERT INTO role_assignments(id,org_id,subject,role_id,scope,effect,not_before,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (aid, org_id, subject, role["id"], scope, effect, nb, exp, actor, now),
            )
            self._audit(tx, org_id, actor, "role.assign", aid, {"subject": subject, "role": role["name"], "scope": scope, "effect": effect})
            self.core.events.emit(tx, org_id, "privilege_change", detail={"subject": subject, "role": role["name"], "effect": effect, "by": actor})
            self.core.changes.record(tx, org_id, [("assign", org_id, subject)])
            return {"id": aid, "subject": subject, "role": role["name"], "role_id": role["id"], "scope": scope, "effect": effect,
                    "not_before": nb, "expires_at": exp}

    def revoke_assignment(self, org_id: str, assignment_id: str, *, actor: str) -> None:
        with self.core.db.tx() as tx:
            row = tx.one("SELECT * FROM role_assignments WHERE id=? AND org_id=?", (assignment_id, org_id))
            if row is None:
                raise NotFound("assignment not found")
            self.assert_not_above(tx, org_id, actor, row["subject"], what="revoking an assignment of a subject that holds permissions the caller does not hold")
            tx.execute("DELETE FROM role_assignments WHERE id=?", (assignment_id,))
            self._audit(tx, org_id, actor, "role.revoke", assignment_id, {"subject": row["subject"]})
            self.core.events.emit(tx, org_id, "privilege_change", detail={"subject": row["subject"], "revoked": assignment_id, "by": actor})
            self.core.changes.record(tx, org_id, [("assign", org_id, row["subject"])])

    def list_assignments(self, org_id: str, subject: str | None = None) -> list[dict]:
        sql = ("SELECT a.*, r.name AS role_name FROM role_assignments a JOIN roles r ON r.id=a.role_id WHERE a.org_id=?")
        params: list[Any] = [org_id]
        if subject:
            sql += " AND a.subject=?"
            params.append(subject)
        return [{"id": r["id"], "subject": r["subject"], "role": r["role_name"], "role_id": r["role_id"], "scope": r["scope"],
                 "effect": r["effect"], "not_before": r["not_before"], "expires_at": r["expires_at"], "created_by": r["created_by"]}
                for r in self.core.db.all(sql + " ORDER BY a.created_at", params)]

    # ------------------------------------------------------------------ resources
    def put_resource(self, org_id: str, ref: str, *, parent_ref: str | None = None, attrs: dict | None = None, actor: str) -> dict:
        check_ref(ref)
        if parent_ref is not None:
            check_ref(parent_ref)
        text = json.dumps(attrs or {}, sort_keys=True, separators=(",", ":"))
        if not isinstance(attrs or {}, dict) or len(text) > 8192:
            raise ValidationError("attrs must be an object under 8 KiB")
        with self.core.db.tx() as tx:
            self._org_active(tx, org_id)
            if parent_ref is not None:
                if parent_ref == ref:
                    raise ValidationError("a resource cannot be its own parent")
                if tx.one("SELECT 1 FROM resources WHERE org_id=? AND ref=?", (org_id, parent_ref)) is None:
                    raise NotFound("parent resource not found")
                cur: str | None = parent_ref
                depth = 0
                while cur:
                    depth += 1
                    if cur == ref:
                        raise ValidationError("hierarchy cycle")
                    if depth > MAX_RESOURCE_DEPTH:
                        raise ValidationError(f"hierarchy deeper than {MAX_RESOURCE_DEPTH}")
                    r = tx.one("SELECT parent_ref FROM resources WHERE org_id=? AND ref=?", (org_id, cur))
                    cur = r["parent_ref"] if r else None
                # Evaluation walks at most MAX_RESOURCE_DEPTH nodes (self included); an over-deep chain would
                # silently drop ancestor denies, so the whole subtree below `ref` must stay within the bound.
                height, frontier = 0, [ref]
                while frontier and height < MAX_RESOURCE_DEPTH:
                    frontier = [c["ref"] for f in frontier for c in tx.all("SELECT ref FROM resources WHERE org_id=? AND parent_ref=?", (org_id, f))]
                    height += 1 if frontier else 0
                if depth + height > MAX_RESOURCE_DEPTH - 1:
                    raise ValidationError(f"hierarchy deeper than {MAX_RESOURCE_DEPTH}")
            tx.execute(
                "INSERT INTO resources(org_id,ref,parent_ref,attrs,created_at) VALUES(?,?,?,?,?) "
                "ON CONFLICT(org_id,ref) DO UPDATE SET parent_ref=excluded.parent_ref, attrs=excluded.attrs",
                (org_id, ref, parent_ref, text, self.core.clock.now()),
            )
            self._audit(tx, org_id, actor, "resource.put", ref, {"parent": parent_ref})
            self.core.changes.record(tx, org_id, [("res", org_id, ref)])
            return {"ref": ref, "parent_ref": parent_ref, "attrs": attrs or {}}

    def delete_resource(self, org_id: str, ref: str, *, actor: str) -> None:
        with self.core.db.tx() as tx:
            if tx.one("SELECT 1 FROM resources WHERE org_id=? AND ref=?", (org_id, ref)) is None:
                raise NotFound("resource not found")
            if tx.one("SELECT 1 FROM resources WHERE org_id=? AND parent_ref=?", (org_id, ref)):
                raise Conflict("resource has children")
            keys: list[tuple] = [("res", org_id, ref), ("tuples", org_id, ref)]
            # Remove grants scoped to the deleted resource so a re-created resource cannot inherit them.
            for r in tx.all("SELECT DISTINCT subject FROM role_assignments WHERE org_id=? AND scope=?", (org_id, ref)):
                keys.append(("assign", org_id, r["subject"]))
            tx.execute("DELETE FROM role_assignments WHERE org_id=? AND scope=?", (org_id, ref))
            for r in tx.all("SELECT DISTINCT delegatee FROM delegations WHERE org_id=? AND scope=?", (org_id, ref)):
                keys.append(("deleg", org_id, r["delegatee"]))
            tx.execute("DELETE FROM delegations WHERE org_id=? AND scope=?", (org_id, ref))
            tx.execute("DELETE FROM tuples WHERE org_id=? AND obj=?", (org_id, ref))
            tx.execute("DELETE FROM resources WHERE org_id=? AND ref=?", (org_id, ref))
            self._audit(tx, org_id, actor, "resource.delete", ref, {})
            self.core.changes.record(tx, org_id, keys)

    def list_resources(self, org_id: str, *, parent_ref: str | None = None, limit: int = 200) -> list[dict]:
        sql = "SELECT * FROM resources WHERE org_id=?"
        params: list[Any] = [org_id]
        if parent_ref is not None:
            sql += " AND parent_ref=?"
            params.append(parent_ref)
        sql += " ORDER BY ref LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        return [{"ref": r["ref"], "parent_ref": r["parent_ref"], "attrs": json.loads(r["attrs"])} for r in self.core.db.all(sql, params)]

    # ------------------------------------------------------------------ tuples and namespaces
    def _writable(self, tx, org_id: str, obj: str, relation: str) -> None:
        otype = split_ref(obj)[0]
        row = tx.one("SELECT config FROM namespaces WHERE org_id=? AND name=?", (org_id, otype))
        if row is None:
            return
        ns = rebac.compile_namespace(json.loads(row["config"]))
        node = ns.relations.get(relation)
        if node is None:
            raise ValidationError(f"relation {relation!r} is not declared in namespace {otype!r}")

        def has_this(n: Any) -> bool:
            if isinstance(n, rebac.This):
                return True
            if isinstance(n, rebac.Union | rebac.Intersection):
                return any(has_this(c) for c in n.nodes)
            if isinstance(n, rebac.Exclusion):
                return has_this(n.base) or has_this(n.subtract)
            return False

        if not has_this(node) and relation != "parent" and not isinstance(node, rebac.TupleToUserset):
            raise ValidationError(f"relation {otype}#{relation} is computed and cannot hold direct tuples")

    def write_tuples(self, org_id: str, *, writes: list[dict] | None = None, deletes: list[dict] | None = None, actor: str) -> dict:
        writes, deletes = writes or [], deletes or []
        if len(writes) + len(deletes) > 1000:
            raise ValidationError("at most 1000 tuple changes per call")
        keys: list[tuple] = []
        now = self.core.clock.now()
        with self.core.db.tx() as tx:
            self._org_active(tx, org_id)
            for t in deletes:
                obj, rel, subj, srel = self._tuple_fields(t)
                tx.execute("DELETE FROM tuples WHERE org_id=? AND obj=? AND relation=? AND subject=? AND subject_relation=?",
                           (org_id, obj, rel, subj, srel))
                keys.append(("tuples", org_id, obj))
            for t in writes:
                obj, rel, subj, srel = self._tuple_fields(t)
                self._writable(tx, org_id, obj, rel)
                if subj.startswith(("usr_", "svc_", "grp_")):
                    self._subject(tx, org_id, subj)
                elif subj != "*":
                    split_ref(subj)
                    if srel and not REL_RE.match(srel):
                        raise ValidationError("bad subject relation")
                exp = self._time(t.get("expires_at"), "expires_at")
                if exp is not None and exp <= now:
                    raise ValidationError("expires_at must be in the future")
                tx.execute(
                    "INSERT INTO tuples(org_id,obj,relation,subject,subject_relation,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(org_id,obj,relation,subject,subject_relation) DO UPDATE SET expires_at=excluded.expires_at",
                    (org_id, obj, rel, subj, srel, exp, actor, now),
                )
                keys.append(("tuples", org_id, obj))
            self._audit(tx, org_id, actor, "tuples.write", "", {"writes": len(writes), "deletes": len(deletes)})
            if keys:
                self.core.changes.record(tx, org_id, keys)
        return {"written": len(writes), "deleted": len(deletes), "zookie": self.core.authorizer.zookie(org_id)}

    @staticmethod
    def _tuple_fields(t: Any) -> tuple[str, str, str, str]:
        if not isinstance(t, dict):
            raise ValidationError("tuple must be an object")
        obj, rel, subj = t.get("object"), t.get("relation"), t.get("subject")
        srel = t.get("subject_relation") or ""
        if not isinstance(obj, str) or not isinstance(rel, str) or not isinstance(subj, str) or not isinstance(srel, str):
            raise ValidationError("tuple needs object, relation, subject strings")
        check_ref(obj)
        if not REL_RE.match(rel):
            raise ValidationError("bad relation name")
        if len(subj) > 300:
            raise ValidationError("subject too long")
        return obj, rel, subj, srel

    def list_tuples(self, org_id: str, *, obj: str | None = None, limit: int = 500) -> list[dict]:
        sql = "SELECT * FROM tuples WHERE org_id=?"
        params: list[Any] = [org_id]
        if obj:
            sql += " AND obj=?"
            params.append(obj)
        sql += " ORDER BY obj, relation, subject LIMIT ?"
        params.append(max(1, min(limit, 5000)))
        return [{"object": r["obj"], "relation": r["relation"], "subject": r["subject"], "subject_relation": r["subject_relation"],
                 "expires_at": r["expires_at"]} for r in self.core.db.all(sql, params)]

    def put_namespace(self, org_id: str, config: dict, *, actor: str) -> dict:
        ns = rebac.compile_namespace(config)
        with self.core.db.tx() as tx:
            self._org_active(tx, org_id)
            cur = tx.one("SELECT version FROM namespaces WHERE org_id=? AND name=?", (org_id, ns.name))
            version = (cur["version"] + 1) if cur else 1
            tx.execute(
                "INSERT INTO namespaces(org_id,name,version,config,updated_at) VALUES(?,?,?,?,?) "
                "ON CONFLICT(org_id,name) DO UPDATE SET version=excluded.version, config=excluded.config, updated_at=excluded.updated_at",
                (org_id, ns.name, version, json.dumps(config, sort_keys=True), self.core.clock.now()),
            )
            self._audit(tx, org_id, actor, "namespace.put", ns.name, {"version": version})
            self.core.changes.record(tx, org_id, [("ns", org_id, ns.name)])
            return {"name": ns.name, "version": version}

    def get_namespace(self, org_id: str, name: str) -> dict:
        row = self.core.db.one("SELECT * FROM namespaces WHERE org_id=? AND name=?", (org_id, name))
        if row is None:
            raise NotFound("namespace not found")
        return {"name": name, "version": row["version"], "config": json.loads(row["config"])}

    def list_namespaces(self, org_id: str) -> list[dict]:
        return [{"name": r["name"], "version": r["version"]} for r in self.core.db.all("SELECT name, version FROM namespaces WHERE org_id=? ORDER BY name", (org_id,))]

    # ------------------------------------------------------------------ policies
    def put_policy(self, org_id: str, name: str, doc: dict, *, note: str = "", actor: str) -> dict:
        if not isinstance(name, str) or not POLICY_NAME_RE.match(name):
            raise ValidationError("policy set name must be lowercase letters, digits, '_' or '-'")
        compiled = pol.compile_document(doc)
        check_str(note or "x", "note", max_len=500)
        h = pol.doc_hash(doc)
        with self.core.db.tx() as tx:
            self._org_active(tx, org_id)
            cur = tx.agg("SELECT COALESCE(MAX(version),0) AS v FROM policy_sets WHERE org_id=? AND name=?", (org_id, name))["v"]
            tx.execute("INSERT INTO policy_sets(org_id,name,version,schema_version,doc,doc_hash,note,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                       (org_id, name, cur + 1, pol.CURRENT_SCHEMA, json.dumps(doc, sort_keys=True), h, note, actor, self.core.clock.now()))
            self._audit(tx, org_id, actor, "policy.put", f"{name}@{cur + 1}", {"hash": h})
        findings = [f.to_dict() for f in pol.analyze([(f"{name}@v{cur + 1}", compiled)])]
        return {"name": name, "version": cur + 1, "hash": h, "findings": findings}

    def put_legacy_policy(self, org_id: str, name: str, doc: dict, *, note: str = "", actor: str) -> dict:
        """Store a schema-1 document verbatim (so it can be migrated later). It cannot be activated until migrated."""
        if not isinstance(doc, dict) or doc.get("schema_version") != 1:
            raise ValidationError("only schema_version 1 documents can be stored as legacy")
        pol.migrate_document(doc)  # must be migratable
        with self.core.db.tx() as tx:
            cur = tx.agg("SELECT COALESCE(MAX(version),0) AS v FROM policy_sets WHERE org_id=? AND name=?", (org_id, name))["v"]
            tx.execute("INSERT INTO policy_sets(org_id,name,version,schema_version,doc,doc_hash,note,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                       (org_id, name, cur + 1, 1, json.dumps(doc, sort_keys=True), pol.doc_hash(doc), note, actor, self.core.clock.now()))
            self._audit(tx, org_id, actor, "policy.put_legacy", f"{name}@{cur + 1}", {})
        return {"name": name, "version": cur + 1, "schema_version": 1}

    def _policy_row(self, tx, org_id: str, name: str, version: int):
        row = tx.one("SELECT * FROM policy_sets WHERE org_id=? AND name=? AND version=?", (org_id, name, version))
        if row is None:
            raise NotFound("policy version not found")
        return row

    def get_policy(self, org_id: str, name: str, version: int | None = None) -> dict:
        with self.core.db.snapshot() as tx:
            if version is None:
                a = tx.one("SELECT version FROM policy_active WHERE org_id=? AND name=?", (org_id, name))
                if a is None:
                    raise NotFound("policy set has no active version")
                version = a["version"]
            row = self._policy_row(tx, org_id, name, version)
            active = tx.one("SELECT version FROM policy_active WHERE org_id=? AND name=?", (org_id, name))
            return {"name": name, "version": row["version"], "schema_version": row["schema_version"], "hash": row["doc_hash"],
                    "note": row["note"], "created_by": row["created_by"], "created_at": row["created_at"],
                    "active": bool(active and active["version"] == row["version"]), "document": json.loads(row["doc"])}

    def list_policies(self, org_id: str) -> list[dict]:
        rows = self.core.db.all(
            "SELECT s.name, s.version, s.schema_version, s.note, s.created_at, (a.version IS NOT NULL) AS active "
            "FROM policy_sets s LEFT JOIN policy_active a ON a.org_id=s.org_id AND a.name=s.name AND a.version=s.version "
            "WHERE s.org_id=? ORDER BY s.name, s.version", (org_id,))
        return [{"name": r["name"], "version": r["version"], "schema_version": r["schema_version"], "note": r["note"], "active": bool(r["active"])} for r in rows]

    def _policy_keys(self, tx, org_id: str, guardrail: bool) -> None:
        self.core.changes.record(tx, org_id, [("policy", org_id)])
        if guardrail:  # inherited deny statements change decisions in every descendant org
            for d in self.core.orgs.descendants(org_id, tx):
                self.core.changes.record(tx, d, [("policy", org_id)])

    def activate_policy(self, org_id: str, name: str, version: int, *, actor: str, approved: Any = None) -> dict:
        _need_approval(approved, f"activating policy {name}@v{version}")
        with self.core.db.tx() as tx:
            row = self._policy_row(tx, org_id, name, version)
            if row["schema_version"] != pol.CURRENT_SCHEMA:
                raise ValidationError("document uses an old schema; migrate it first", code="needs_migration")
            doc = pol.compile_document(json.loads(row["doc"]))
            prev = tx.one("SELECT version FROM policy_active WHERE org_id=? AND name=?", (org_id, name))
            tx.execute(
                "INSERT INTO policy_active(org_id,name,version,activated_at,activated_by) VALUES(?,?,?,?,?) "
                "ON CONFLICT(org_id,name) DO UPDATE SET version=excluded.version, activated_at=excluded.activated_at, activated_by=excluded.activated_by",
                (org_id, name, version, self.core.clock.now(), actor),
            )
            guardrail = doc.guardrail
            if prev:
                guardrail = guardrail or pol.compile_document(json.loads(self._policy_row(tx, org_id, name, prev["version"])["doc"])).guardrail
            self._audit(tx, org_id, actor, "policy.activate", f"{name}@{version}", {"previous": prev["version"] if prev else None})
            self.core.events.emit(tx, org_id, "privilege_change", detail={"policy": name, "version": version, "by": actor})
            self._policy_keys(tx, org_id, guardrail)
            findings = [f.to_dict() for f in pol.analyze(self._active_docs(tx, org_id))]
        return {"name": name, "version": version, "previous": prev["version"] if prev else None, "findings": findings}

    def deactivate_policy(self, org_id: str, name: str, *, actor: str, approved: Any = None) -> None:
        _need_approval(approved, f"deactivating policy {name}")
        with self.core.db.tx() as tx:
            a = tx.one("SELECT version FROM policy_active WHERE org_id=? AND name=?", (org_id, name))
            if a is None:
                raise NotFound("policy set is not active")
            doc = pol.compile_document(json.loads(self._policy_row(tx, org_id, name, a["version"])["doc"]))
            tx.execute("DELETE FROM policy_active WHERE org_id=? AND name=?", (org_id, name))
            self._audit(tx, org_id, actor, "policy.deactivate", name, {"version": a["version"]})
            self._policy_keys(tx, org_id, doc.guardrail)

    def rollback_policy(self, org_id: str, name: str, *, actor: str, approved: Any = None) -> dict:
        with self.core.db.snapshot() as tx:
            a = tx.one("SELECT version FROM policy_active WHERE org_id=? AND name=?", (org_id, name))
            if a is None:
                raise NotFound("policy set is not active")
            prev = tx.agg("SELECT MAX(version) AS v FROM policy_sets WHERE org_id=? AND name=? AND version<? AND schema_version=?",
                          (org_id, name, a["version"], pol.CURRENT_SCHEMA))["v"]
        if prev is None:
            raise StateError("no earlier version to roll back to")
        return self.activate_policy(org_id, name, prev, actor=actor, approved=approved)

    def migrate_policy(self, org_id: str, name: str, version: int, *, actor: str, dry_run: bool = False) -> dict:
        with self.core.db.snapshot() as tx:
            row = self._policy_row(tx, org_id, name, version)
        old = json.loads(row["doc"])
        new = pol.migrate_document(old)
        report = {"from_schema": row["schema_version"], "to_schema": pol.CURRENT_SCHEMA, "statements": len(new["statements"]),
                  "document": new, "new_version": None}
        if row["schema_version"] == pol.CURRENT_SCHEMA or dry_run:
            return report
        out = self.put_policy(org_id, name, new, note=f"migrated from v{version} (schema {row['schema_version']})", actor=actor)
        report["new_version"] = out["version"]
        report["findings"] = out["findings"]
        return report

    def _active_docs(self, tx, org_id: str) -> list[tuple[str, pol.PolicyDoc]]:
        out = []
        chain = self.core.orgs.ancestors(org_id, tx)
        for oid in chain:
            for r in tx.all("SELECT s.name, s.version, s.doc FROM policy_active a JOIN policy_sets s ON s.org_id=a.org_id AND s.name=a.name AND s.version=a.version WHERE a.org_id=?", (oid,)):
                d = pol.compile_document(json.loads(r["doc"]))
                if oid == org_id or d.guardrail:
                    out.append((f"{r['name']}@v{r['version']}" + ("" if oid == org_id else f"(org {oid})"), d))
        return out

    def analyze(self, org_id: str) -> list[dict]:
        with self.core.db.snapshot() as tx:
            return [f.to_dict() for f in pol.analyze(self._active_docs(tx, org_id))]

    # ------------------------------------------------------------------ delegation
    def delegate(self, org_id: str, delegator: str, delegatee: str, actions: list[str], scope: str, *, ttl_seconds: float,
                 redelegate: bool = False, actor: str) -> dict:
        if not isinstance(actions, list) or not 1 <= len(actions) <= 20:
            raise ValidationError("actions must be a list of 1..20 concrete action names")
        acts = sorted({check_action(a) for a in actions})
        check_ref(scope)
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int | float) or not 0 < ttl_seconds <= MAX_DELEGATION_SECONDS:
            raise ValidationError(f"ttl_seconds must be in (0, {MAX_DELEGATION_SECONDS}]")
        if delegator == delegatee:
            raise ValidationError("cannot delegate to oneself")
        now = self.core.clock.now()
        with self.core.db.tx() as tx:
            self._org_active(tx, org_id)
            for p in (delegator, delegatee):
                row = tx.one("SELECT org_id, state, kind FROM principals WHERE id=?", (p,))
                if row is None or row["org_id"] != org_id or row["state"] != "active":
                    raise NotFound("principal not found")
            for a in acts:
                if not self.core.authorizer.holds(tx, org_id, delegator, a, scope, chained=True):
                    raise ValidationError(f"delegator does not currently hold {a} on {scope}", code="cannot_delegate")
            did = new_id("dlg_")
            tx.execute("INSERT INTO delegations(id,org_id,delegator,delegatee,actions,scope,expires_at,redelegate,state,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       (did, org_id, delegator, delegatee, json.dumps(acts), scope, now + ttl_seconds, int(bool(redelegate)), "active", actor, now))
            self._audit(tx, org_id, actor, "delegation.create", did, {"delegator": delegator, "delegatee": delegatee, "actions": acts, "scope": scope})
            self.core.changes.record(tx, org_id, [("deleg", org_id, delegatee)])
            return {"id": did, "delegator": delegator, "delegatee": delegatee, "actions": acts, "scope": scope,
                    "expires_at": now + ttl_seconds, "redelegate": bool(redelegate)}

    def revoke_delegation(self, org_id: str, did: str, *, actor: str) -> None:
        with self.core.db.tx() as tx:
            row = tx.one("SELECT * FROM delegations WHERE id=? AND org_id=?", (did, org_id))
            if row is None:
                raise NotFound("delegation not found")
            tx.execute("UPDATE delegations SET state='revoked' WHERE id=?", (did,))
            self._audit(tx, org_id, actor, "delegation.revoke", did, {})
            self.core.changes.record(tx, org_id, [("deleg", org_id, row["delegatee"])])

    def list_delegations(self, org_id: str, *, principal: str | None = None) -> list[dict]:
        sql = "SELECT * FROM delegations WHERE org_id=?"
        params: list[Any] = [org_id]
        if principal:
            sql += " AND (delegator=? OR delegatee=?)"
            params += [principal, principal]
        return [{"id": r["id"], "delegator": r["delegator"], "delegatee": r["delegatee"], "actions": json.loads(r["actions"]), "scope": r["scope"],
                 "expires_at": r["expires_at"], "redelegate": bool(r["redelegate"]), "state": r["state"]} for r in self.core.db.all(sql + " ORDER BY created_at", params)]

    # ------------------------------------------------------------------ lifecycle hooks
    def purge_subject(self, tx, org_id: str, subject: str) -> None:
        """Remove every grant held by (or delegated to/from) a deleted principal or group."""
        keys: list[tuple] = [("assign", org_id, subject), ("deleg", org_id, subject), ("principal", subject)]
        for r in tx.all("SELECT DISTINCT obj FROM tuples WHERE org_id=? AND subject=?", (org_id, subject)):
            keys.append(("tuples", org_id, r["obj"]))
        tx.execute("DELETE FROM role_assignments WHERE org_id=? AND subject=?", (org_id, subject))
        tx.execute("DELETE FROM tuples WHERE org_id=? AND subject=?", (org_id, subject))
        for r in tx.all("SELECT delegatee FROM delegations WHERE org_id=? AND delegator=? AND state='active'", (org_id, subject)):
            keys.append(("deleg", org_id, r["delegatee"]))
        tx.execute("UPDATE delegations SET state='revoked' WHERE org_id=? AND (delegator=? OR delegatee=?)", (org_id, subject, subject))
        self.core.changes.record(tx, org_id, keys)

    # ------------------------------------------------------------------ simulation dispatch
    def apply_change(self, tx, org_id: str, change: dict, *, actor: str) -> dict:
        """Apply one hypothetical change (simulation only). Approval gates are bypassed; nothing commits."""
        if not isinstance(change, dict) or "op" not in change:
            raise ValidationError("change needs an 'op'")
        op = change["op"]
        c = {k: v for k, v in change.items() if k != "op"}
        approved = ApprovalGrant("simulation")  # simulation never commits, so the approval gate is satisfied explicitly
        try:
            if op == "assign_role":
                self.assign_role(org_id, c["subject"], c["role"], scope=c.get("scope", ""), effect=c.get("effect", "allow"),
                                     expires_at=c.get("expires_at"), not_before=c.get("not_before"), actor=actor, approved=approved)
            elif op == "revoke_assignment":
                self.revoke_assignment(org_id, c["id"], actor=actor)
            elif op == "add_member":
                self.core.groups.add_member(org_id, c["group"], c["member"], expires_at=c.get("expires_at"), actor=actor)
            elif op == "remove_member":
                self.core.groups.remove_member(org_id, c["group"], c["member"], actor=actor)
            elif op == "write_tuple":
                self.write_tuples(org_id, writes=[c["tuple"]], actor=actor)
            elif op == "delete_tuple":
                self.write_tuples(org_id, deletes=[c["tuple"]], actor=actor)
            elif op == "put_resource":
                self.put_resource(org_id, c["ref"], parent_ref=c.get("parent_ref"), attrs=c.get("attrs"), actor=actor)
            elif op == "delete_resource":
                self.delete_resource(org_id, c["ref"], actor=actor)
            elif op == "set_principal_state":
                self.core.principals.transition(org_id, c["principal"], c["state"], actor=actor, reason="simulation")
            elif op == "put_and_activate_policy":
                put = self.put_policy(org_id, c["name"], c["document"], note="simulation", actor=actor)
                self.activate_policy(org_id, c["name"], put["version"], actor=actor, approved=approved)
            elif op == "deactivate_policy":
                self.deactivate_policy(org_id, c["name"], actor=actor, approved=approved)
            elif op == "delegate":
                self.delegate(org_id, c["delegator"], c["delegatee"], c["actions"], c["scope"], ttl_seconds=c.get("ttl_seconds", 3600),
                                  redelegate=c.get("redelegate", False), actor=actor)
            elif op == "revoke_delegation":
                self.revoke_delegation(org_id, c["id"], actor=actor)
            else:
                raise ValidationError(f"unknown simulation op {op!r}")
        except KeyError as exc:
            raise ValidationError(f"change {op!r} is missing field {exc.args[0]!r}") from exc
        return {"op": op}
