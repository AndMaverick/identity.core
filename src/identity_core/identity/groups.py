"""Groups, nested groups and the membership lifecycle (invited -> active <-> suspended -> removed)."""

from __future__ import annotations

import builtins
import json
from typing import TYPE_CHECKING, Any

from ..errors import Conflict, NotFound, StateError, ValidationError
from ..util import check_str, new_id, norm_name

if TYPE_CHECKING:
    from ..core import Core

MEMBER_TRANSITIONS: dict[str, set[str]] = {
    "invited": {"active", "removed"},
    "active": {"suspended", "removed"},
    "suspended": {"active", "removed"},
    "removed": {"invited", "active"},
}
MAX_NESTING = 16


def public_group(row: Any) -> dict:
    return {"id": row["id"], "org_id": row["org_id"], "name": row["name"], "description": row["description"],
            "attrs": json.loads(row["attrs"]), "created_at": row["created_at"]}


def public_member(row: Any) -> dict:
    return {"group_id": row["group_id"], "member_id": row["member_id"], "member_kind": row["member_kind"],
            "state": row["state"], "expires_at": row["expires_at"], "added_by": row["added_by"],
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


class GroupService:
    def __init__(self, core: Core):
        self.core = core

    def _group(self, tx, org_id: str, gid: str):
        row = tx.one("SELECT * FROM groups WHERE id=?", (gid,))
        if row is None or row["org_id"] != org_id:
            raise NotFound("group not found")
        return row

    def get(self, org_id: str, gid: str) -> dict:
        with self.core.db.snapshot() as tx:
            return public_group(self._group(tx, org_id, gid))

    def list(self, org_id: str, *, limit: int = 200) -> list[dict]:
        rows = self.core.db.all("SELECT * FROM groups WHERE org_id=? ORDER BY name_norm LIMIT ?", (org_id, max(1, min(limit, 1000))))
        return [public_group(r) for r in rows]

    def create(self, org_id: str, name: str, *, description: str = "", attrs: dict | None = None, actor: str = "system") -> dict:
        check_str(name, "group name", max_len=128)
        check_str(description or "x", "description", max_len=500)
        with self.core.db.tx() as tx:
            org = tx.one("SELECT state FROM orgs WHERE id=?", (org_id,))
            if org is None:
                raise NotFound("organization not found")
            if org["state"] != "active":
                raise StateError("organization is not active")
            if tx.one("SELECT 1 FROM groups WHERE org_id=? AND name_norm=?", (org_id, norm_name(name))):
                raise Conflict("group name already in use")
            gid = new_id("grp_")
            tx.execute("INSERT INTO groups(id,org_id,name,name_norm,description,attrs,created_at) VALUES(?,?,?,?,?,?,?)",
                       (gid, org_id, name, norm_name(name), description, json.dumps(attrs or {}, sort_keys=True), self.core.clock.now()))
            self.core.audit.record(tx, org_id, actor, "group.create", gid, {"name": name})
            self.core.changes.record(tx, org_id, [("group", gid)])
            return public_group(tx.one("SELECT * FROM groups WHERE id=?", (gid,)))

    def rename(self, org_id: str, gid: str, name: str, *, actor: str) -> dict:
        check_str(name, "group name", max_len=128)
        with self.core.db.tx() as tx:
            self._group(tx, org_id, gid)
            if tx.one("SELECT 1 FROM groups WHERE org_id=? AND name_norm=? AND id<>?", (org_id, norm_name(name), gid)):
                raise Conflict("group name already in use")
            tx.execute("UPDATE groups SET name=?, name_norm=? WHERE id=?", (name, norm_name(name), gid))
            self.core.audit.record(tx, org_id, actor, "group.rename", gid, {"name": name})
            self.core.changes.record(tx, org_id, [("group", gid)])
            return public_group(tx.one("SELECT * FROM groups WHERE id=?", (gid,)))

    def delete(self, org_id: str, gid: str, *, actor: str) -> None:
        with self.core.db.tx() as tx:
            self._group(tx, org_id, gid)
            keys: list[tuple] = [("group", gid), ("memberof", gid)]
            keys += [("memberof", r["member_id"]) for r in tx.all("SELECT member_id FROM group_members WHERE group_id=?", (gid,))]
            tx.execute("DELETE FROM group_members WHERE group_id=? OR member_id=?", (gid, gid))
            self.core.authz_repo.purge_subject(tx, org_id, gid)
            tx.execute("DELETE FROM groups WHERE id=?", (gid,))
            self.core.audit.record(tx, org_id, actor, "group.delete", gid, {})
            self.core.changes.record(tx, org_id, keys)

    # ------------------------------------------------------------------ membership
    def _reachable_groups(self, tx, start: str) -> set[str]:
        """Groups nested (transitively) inside `start`, regardless of membership state. Bounded and cycle-safe."""
        seen: set[str] = set()
        frontier = [start]
        while frontier and len(seen) < 10_000:
            nxt = []
            for g in frontier:
                for r in tx.all("SELECT member_id FROM group_members WHERE group_id=? AND member_kind='group' AND state<>'removed'", (g,)):
                    if r["member_id"] not in seen:
                        seen.add(r["member_id"])
                        nxt.append(r["member_id"])
            frontier = nxt
        return seen

    def add_member(self, org_id: str, gid: str, member_id: str, *, expires_at: float | None = None, invite: bool = False, actor: str) -> dict:
        core = self.core
        with core.db.tx() as tx:
            self._group(tx, org_id, gid)
            core.authz_repo.assert_not_above(tx, org_id, actor, gid, what="adding a member to a group that carries more permissions than the caller holds")
            if member_id.startswith("grp_"):
                kind = "group"
                other = tx.one("SELECT org_id FROM groups WHERE id=?", (member_id,))
                if other is None or other["org_id"] != org_id:
                    raise NotFound("member not found")
                if member_id == gid or gid in self._reachable_groups(tx, member_id):
                    raise ValidationError("nesting would create a cycle")
            elif member_id.startswith(("usr_", "svc_")):
                kind = "principal"
                other = tx.one("SELECT org_id, state FROM principals WHERE id=?", (member_id,))
                if other is None or other["org_id"] != org_id:
                    raise NotFound("member not found")  # cross-tenant membership is impossible
                if other["state"] == "deleted":
                    raise StateError("principal is deleted")
            else:
                raise ValidationError("unrecognised member id")
            now = core.clock.now()
            if expires_at is not None and (not isinstance(expires_at, int | float) or isinstance(expires_at, bool) or expires_at <= now):
                raise ValidationError("expires_at must be in the future")
            target = "invited" if invite else "active"
            cur = tx.one("SELECT * FROM group_members WHERE group_id=? AND member_id=?", (gid, member_id))
            if cur is None:
                tx.execute("INSERT INTO group_members(group_id,member_id,member_kind,state,expires_at,added_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                           (gid, member_id, kind, target, expires_at, actor, now, now))
            else:
                if cur["state"] != "removed" and cur["state"] != target and not (cur["state"] == "invited" and target == "active"):
                    raise StateError(f"member is already {cur['state']}")
                tx.execute("UPDATE group_members SET state=?, expires_at=?, added_by=?, updated_at=? WHERE group_id=? AND member_id=?",
                           (target, expires_at, actor, now, gid, member_id))
            core.audit.record(tx, org_id, actor, "group.member.add", gid, {"member": member_id, "state": target, "expires_at": expires_at})
            core.changes.record(tx, org_id, [("memberof", member_id)])
            return public_member(tx.one("SELECT * FROM group_members WHERE group_id=? AND member_id=?", (gid, member_id)))

    def set_member_state(self, org_id: str, gid: str, member_id: str, new_state: str, *, actor: str) -> dict:
        core = self.core
        with core.db.tx() as tx:
            self._group(tx, org_id, gid)
            cur = tx.one("SELECT * FROM group_members WHERE group_id=? AND member_id=?", (gid, member_id))
            if cur is None:
                raise NotFound("membership not found")
            if new_state not in MEMBER_TRANSITIONS.get(cur["state"], set()):
                raise StateError(f"cannot move membership from {cur['state']} to {new_state}")
            if new_state in ("active", "invited"):
                core.authz_repo.assert_not_above(tx, org_id, actor, gid, what="restoring a member of a group that carries more permissions than the caller holds")
            tx.execute("UPDATE group_members SET state=?, updated_at=? WHERE group_id=? AND member_id=?", (new_state, core.clock.now(), gid, member_id))
            core.audit.record(tx, org_id, actor, f"group.member.{new_state}", gid, {"member": member_id, "from": cur["state"]})
            core.changes.record(tx, org_id, [("memberof", member_id)])
            return public_member(tx.one("SELECT * FROM group_members WHERE group_id=? AND member_id=?", (gid, member_id)))

    def remove_member(self, org_id: str, gid: str, member_id: str, *, actor: str) -> dict:
        return self.set_member_state(org_id, gid, member_id, "removed", actor=actor)

    def remove_member_everywhere(self, tx, org_id: str, member_id: str) -> None:
        tx.execute("UPDATE group_members SET state='removed', updated_at=? WHERE member_id=? AND state<>'removed'", (self.core.clock.now(), member_id))
        self.core.changes.record(tx, org_id, [("memberof", member_id)])

    def members(self, org_id: str, gid: str, *, include_removed: bool = False) -> builtins.list[dict]:
        with self.core.db.snapshot() as tx:
            self._group(tx, org_id, gid)
            sql = "SELECT * FROM group_members WHERE group_id=?" + ("" if include_removed else " AND state<>'removed'") + " ORDER BY member_id"  # noqa: S608 (static fragments only: columns come from an allowlist, values are bound parameters)  # nosec B608
            return [public_member(r) for r in tx.all(sql, (gid,))]

    def effective_groups(self, member_id: str, *, tx=None) -> tuple[set[str], float | None]:
        """Transitive group closure for a principal or group. Returns (group ids, earliest expiry encountered).

        Only active, unexpired memberships count. Cycle-safe by construction (visited set) even if the
        data were corrupted to contain a cycle; the depth bound is MAX_NESTING levels.
        """
        q = tx.all if tx else self.core.db.all
        now = self.core.clock.now()
        seen: set[str] = set()
        earliest: float | None = None
        frontier = [member_id]
        for _ in range(MAX_NESTING):
            nxt = []
            for m in frontier:
                for r in q("SELECT group_id, expires_at FROM group_members WHERE member_id=? AND state='active'", (m,)):
                    if r["expires_at"] is not None:
                        if r["expires_at"] <= now:
                            continue
                        earliest = r["expires_at"] if earliest is None else min(earliest, r["expires_at"])
                    if r["group_id"] not in seen:
                        seen.add(r["group_id"])
                        nxt.append(r["group_id"])
            if not nxt:
                break
            frontier = nxt
        return seen, earliest
