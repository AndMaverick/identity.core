"""Organizations (tenants) and organization hierarchies."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from ..errors import Conflict, NotFound, StateError, ValidationError
from ..util import check_str, new_id

if TYPE_CHECKING:
    from ..core import Core

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
MAX_DEPTH = 8
_TRANSITIONS = {"active": {"suspended", "deleted"}, "suspended": {"active", "deleted"}, "deleted": set()}

SEED_ROLES: dict[str, tuple[list[str], bool]] = {
    "org_admin": (["org.*"], True),
    "user_admin": (["org.users.*", "org.groups.*", "org.members.*", "org.sessions.*", "org.approvals.request", "org.approvals.read"], False),
    "auditor": (["org.audit.read", "org.events.read", "org.sessions.read", "org.users.read", "org.groups.read", "org.roles.read", "org.policy.read"], False),
    "approver": (["org.approvals.read", "org.approvals.approve"], False),
}


def public(row: Any) -> dict:
    return {
        "id": row["id"], "slug": row["slug"], "name": row["name"], "parent_id": row["parent_id"], "state": row["state"],
        "attrs": json.loads(row["attrs"]), "created_at": row["created_at"],
    }


class OrgService:
    def __init__(self, core: Core):
        self.core = core

    # ------------------------------------------------------------------ lookup
    def get(self, ref: str) -> dict:
        row = self.core.db.one("SELECT * FROM orgs WHERE id=? OR slug=?", (ref, ref))
        if row is None:
            raise NotFound("organization not found")
        return public(row)

    def ancestors(self, org_id: str, tx=None) -> list[str]:
        """Org ids from `org_id` up to the root (inclusive of both). Cycle-safe and depth-bounded."""
        q = tx.one if tx else self.core.db.one
        out: list[str] = []
        cur: str | None = org_id
        while cur and cur not in out and len(out) <= MAX_DEPTH + 2:
            out.append(cur)
            row = q("SELECT parent_id FROM orgs WHERE id=?", (cur,))
            cur = row["parent_id"] if row else None
        return out

    def descendants(self, org_id: str, tx=None) -> list[str]:
        q = tx.all if tx else self.core.db.all
        out: list[str] = []
        frontier = [org_id]
        while frontier:
            nxt = []
            for o in frontier:
                for r in q("SELECT id FROM orgs WHERE parent_id=?", (o,)):
                    if r["id"] not in out and r["id"] != org_id:
                        out.append(r["id"])
                        nxt.append(r["id"])
            frontier = nxt
        return out

    def is_operational(self, org_id: str, tx=None) -> bool:
        """An org can authenticate and be authorized only if it and every ancestor are active."""
        q = tx.all if tx else self.core.db.all
        chain = self.ancestors(org_id, tx)
        if not chain:
            return False
        rows = q(f"SELECT id, state FROM orgs WHERE id IN ({','.join('?' * len(chain))})", chain)  # noqa: S608 (static fragments only: columns come from an allowlist, values are bound parameters)  # nosec B608
        return len(rows) == len(chain) and all(r["state"] == "active" for r in rows)

    def list(self, *, parent_id: str | None = None, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        if parent_id:
            rows = self.core.db.all("SELECT * FROM orgs WHERE parent_id=? ORDER BY created_at LIMIT ?", (parent_id, limit))
        else:
            rows = self.core.db.all("SELECT * FROM orgs ORDER BY created_at LIMIT ?", (limit,))
        return [public(r) for r in rows]

    # ------------------------------------------------------------------ mutation
    def create(self, slug: str, name: str, *, parent_id: str | None = None, attrs: dict | None = None, actor: str = "operator") -> dict:
        if not isinstance(slug, str) or not SLUG_RE.match(slug):
            raise ValidationError("slug must match [a-z0-9][a-z0-9-]{1,62}")
        check_str(name, "name", max_len=200)
        core = self.core
        now = core.clock.now()
        with core.db.tx() as tx:
            if tx.one("SELECT 1 FROM orgs WHERE slug=?", (slug,)):
                raise Conflict("slug already in use")
            if parent_id:
                parent = tx.one("SELECT id, state FROM orgs WHERE id=?", (parent_id,))
                if parent is None:
                    raise NotFound("parent organization not found")
                if parent["state"] != "active":
                    raise StateError("parent organization is not active")
                if len(self.ancestors(parent_id, tx)) >= MAX_DEPTH:
                    raise ValidationError(f"organization hierarchy deeper than {MAX_DEPTH}")
            oid = new_id("org_")
            tx.execute(
                "INSERT INTO orgs(id,slug,name,parent_id,state,attrs,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                (oid, slug, name, parent_id, "active", json.dumps(attrs or {}, sort_keys=True), now, now),
            )
            for rname, (perms, sensitive) in SEED_ROLES.items():
                tx.execute(
                    "INSERT INTO roles(id,org_id,name,name_norm,permissions,sensitive,created_at) VALUES(?,?,?,?,?,?,?)",
                    (new_id("rol_"), oid, rname, rname, json.dumps(perms), int(sensitive), now),
                )
            core.audit.record(tx, oid, actor, "org.create", oid, {"slug": slug, "parent_id": parent_id})
            core.changes.record(tx, oid, [("org", oid)])
            row = tx.one("SELECT * FROM orgs WHERE id=?", (oid,))
        return public(row)

    def set_state(self, org_id: str, new_state: str, *, actor: str = "operator") -> dict:
        core = self.core
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM orgs WHERE id=?", (org_id,))
            if row is None:
                raise NotFound("organization not found")
            if new_state not in _TRANSITIONS.get(row["state"], set()):
                raise StateError(f"cannot move organization from {row['state']} to {new_state}")
            tx.execute("UPDATE orgs SET state=?, updated_at=? WHERE id=?", (new_state, core.clock.now(), org_id))
            if new_state != "active":
                # Everything in the org and its descendants stops authenticating: invalidate all tokens.
                for oid in [org_id, *self.descendants(org_id, tx)]:
                    core.sessions.revoke_org_sessions(tx, oid, f"org_{new_state}")
                    tx.execute("UPDATE principals SET token_epoch=token_epoch+1 WHERE org_id=?", (oid,))
                    core.changes.record(tx, oid, [("org", org_id), ("org", oid)])
            core.audit.record(tx, org_id, actor, f"org.{new_state}", org_id, {})
            core.changes.record(tx, org_id, [("org", org_id)])
            return public(tx.one("SELECT * FROM orgs WHERE id=?", (org_id,)))

    def reparent(self, org_id: str, new_parent_id: str | None, *, actor: str = "operator") -> dict:
        core = self.core
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM orgs WHERE id=?", (org_id,))
            if row is None:
                raise NotFound("organization not found")
            if new_parent_id:
                if tx.one("SELECT 1 FROM orgs WHERE id=?", (new_parent_id,)) is None:
                    raise NotFound("parent organization not found")
                if new_parent_id == org_id or new_parent_id in self.descendants(org_id, tx):
                    raise ValidationError("reparenting would create a cycle")
                depth_under = 1 + max([len(self.ancestors(d, tx)) - len(self.ancestors(org_id, tx)) for d in self.descendants(org_id, tx)] or [0])
                if len(self.ancestors(new_parent_id, tx)) + depth_under > MAX_DEPTH:
                    raise ValidationError(f"organization hierarchy deeper than {MAX_DEPTH}")
            tx.execute("UPDATE orgs SET parent_id=?, updated_at=? WHERE id=?", (new_parent_id, core.clock.now(), org_id))
            core.audit.record(tx, org_id, actor, "org.reparent", org_id, {"from": row["parent_id"], "to": new_parent_id})
            for oid in [org_id, *self.descendants(org_id, tx)]:
                core.changes.record(tx, oid, [("org", org_id), ("org", oid)])
            return public(tx.one("SELECT * FROM orgs WHERE id=?", (org_id,)))
