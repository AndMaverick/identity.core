"""Approval workflow for sensitive changes (separation of duties).

A change request names a sensitive operation and its arguments. It executes only after `required`
distinct approvers, none of whom is the requester, approve it. Execution happens once, inside the
approving transaction, using a capability that only this class can mint. A single rejection ends it.
Approvers must hold `org.approvals.approve` on the organization; the API layer enforces that and the
service re-checks it so the rule also holds for in-process callers.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from ..authz.repo import ApprovalGrant
from ..errors import Conflict, NotFound, PermissionDenied, StateError, ValidationError
from ..util import new_id

if TYPE_CHECKING:
    from ..core import Core

KINDS = ("grant_role", "update_role", "activate_policy", "deactivate_policy", "reset_mfa", "delete_principal")


class ApprovalService:
    def __init__(self, core: Core):
        self.core = core

    def _public(self, tx, row) -> dict:
        votes = [{"approver": v["approver"], "decision": v["decision"], "reason": v["reason"], "ts": v["ts"]}
                 for v in tx.all("SELECT * FROM approval_votes WHERE approval_id=? ORDER BY ts, rowid", (row["id"],))]
        return {"id": row["id"], "org_id": row["org_id"], "kind": row["kind"], "payload": json.loads(row["payload"]), "state": row["state"],
                "requested_by": row["requested_by"], "required": row["required"], "created_at": row["created_at"],
                "expires_at": row["expires_at"], "decided_at": row["decided_at"], "result": json.loads(row["result"]) if row["result"] else None,
                "votes": votes}

    # kind -> (required keys, optional keys with their value types). Exactly what an approver reads is what executes.
    _SHAPES: dict[str, tuple[dict[str, type], dict[str, type | tuple]]] = {
        "grant_role": ({"subject": str, "role": str}, {"scope": str, "effect": str, "expires_at": (int, float)}),
        "update_role": ({"role": str}, {"permissions": list, "sensitive": bool}),
        "activate_policy": ({"name": str, "version": int}, {}),
        "deactivate_policy": ({"name": str}, {}),
        "reset_mfa": ({"principal": str}, {}),
        "delete_principal": ({"principal": str}, {}),
    }

    def _validate_payload(self, kind: str, p: Any) -> dict:
        if kind not in KINDS:
            raise ValidationError(f"unknown change kind; expected one of {KINDS}")
        if not isinstance(p, dict):
            raise ValidationError("payload must be an object")
        need, optional = self._SHAPES[kind]
        missing = set(need) - set(p)
        if missing:
            raise ValidationError(f"payload missing {sorted(missing)}")
        unknown = set(p) - set(need) - set(optional)
        if unknown:
            raise ValidationError(f"payload has unknown fields {sorted(unknown)}")
        for key, typ in {**need, **optional}.items():
            if key in p and (not isinstance(p[key], typ) or (isinstance(p[key], bool) and typ is not bool)):
                raise ValidationError(f"payload field {key!r} has the wrong type")
        if kind == "update_role" and "permissions" not in p and "sensitive" not in p:
            raise ValidationError("update_role must change permissions or sensitive")
        return p

    def request(self, org_id: str, kind: str, payload: dict, *, requested_by: str, required: int | None = None) -> dict:
        payload = self._validate_payload(kind, payload)
        core = self.core
        required = core.settings.approvals_required if required is None else required
        if not isinstance(required, int) or isinstance(required, bool) or not core.settings.approvals_required <= required <= 10:
            raise ValidationError(f"required approvals must be an integer between {core.settings.approvals_required} and 10")
        now = core.clock.now()
        with core.db.tx() as tx:
            org = tx.one("SELECT state FROM orgs WHERE id=?", (org_id,))
            if org is None or org["state"] != "active":
                raise NotFound("organization not found")
            rid = new_id("apr_")
            tx.execute("INSERT INTO approvals(id,org_id,kind,payload,state,requested_by,required,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
                       (rid, org_id, kind, json.dumps(payload, sort_keys=True), "pending", requested_by, required, now, now + core.settings.approval_ttl))
            core.audit.record(tx, org_id, requested_by, "approval.request", rid, {"kind": kind, "payload": payload})
            return self._public(tx, tx.one("SELECT * FROM approvals WHERE id=?", (rid,)))

    def get(self, org_id: str, rid: str) -> dict:
        with self.core.db.snapshot() as tx:
            row = tx.one("SELECT * FROM approvals WHERE id=? AND org_id=?", (rid, org_id))
            if row is None:
                raise NotFound("approval not found")
            return self._public(tx, row)

    def list(self, org_id: str, *, state: str | None = None, limit: int = 100) -> list[dict]:
        with self.core.db.snapshot() as tx:
            sql = "SELECT * FROM approvals WHERE org_id=?"
            params: list[Any] = [org_id]
            if state:
                sql += " AND state=?"
                params.append(state)
            sql += " ORDER BY created_at DESC LIMIT ?"
            params.append(max(1, min(limit, 500)))
            return [self._public(tx, r) for r in tx.all(sql, params)]

    def cancel(self, org_id: str, rid: str, *, actor: str) -> dict:
        with self.core.db.tx() as tx:
            row = tx.one("SELECT * FROM approvals WHERE id=? AND org_id=?", (rid, org_id))
            if row is None:
                raise NotFound("approval not found")
            if row["state"] != "pending":
                raise StateError(f"approval is {row['state']}")
            if row["requested_by"] != actor:
                raise PermissionDenied("only the requester can cancel")
            tx.execute("UPDATE approvals SET state='cancelled', decided_at=? WHERE id=?", (self.core.clock.now(), rid))
            self.core.audit.record(tx, org_id, actor, "approval.cancel", rid, {})
            return self._public(tx, tx.one("SELECT * FROM approvals WHERE id=?", (rid,)))

    def decide(self, org_id: str, rid: str, approver: str, decision: str, *, reason: str = "") -> dict:
        if decision not in ("approve", "reject"):
            raise ValidationError("decision must be approve or reject")
        core = self.core
        now = core.clock.now()
        denied: PermissionDenied | None = None  # raised after commit so the security event is not rolled back with the error
        with core.db.tx() as tx:
            row = tx.one("SELECT * FROM approvals WHERE id=? AND org_id=?", (rid, org_id))
            if row is None:
                raise NotFound("approval not found")
            if row["state"] != "pending":
                raise StateError(f"approval is already {row['state']}")
            if now >= row["expires_at"]:
                tx.execute("UPDATE approvals SET state='expired', decided_at=? WHERE id=?", (now, rid))
                core.audit.record(tx, org_id, "system", "approval.expire", rid, {})
                result = "expired"
            elif approver == row["requested_by"]:
                core.events.emit(tx, org_id, "admin_denied", principal_id=approver, detail={"action": "approval.self_decide", "approval": rid})
                denied = PermissionDenied("the requester cannot approve their own change")
                result = "denied"
            elif not core.authorizer.holds(tx, org_id, approver, "org.approvals.approve", f"org:{org_id}"):
                core.events.emit(tx, org_id, "admin_denied", principal_id=approver, detail={"action": "org.approvals.approve", "approval": rid})
                denied = PermissionDenied("approver lacks org.approvals.approve")
                result = "denied"
            elif tx.one("SELECT 1 FROM approval_votes WHERE approval_id=? AND approver=?", (rid, approver)):
                raise Conflict("already voted")
            else:
                tx.execute("INSERT INTO approval_votes(approval_id,approver,decision,reason,ts) VALUES(?,?,?,?,?)", (rid, approver, decision, reason[:500], now))
                core.audit.record(tx, org_id, approver, f"approval.{decision}", rid, {"reason": reason[:200]})
                core.events.emit(tx, org_id, "approval_decided", principal_id=approver, detail={"approval": rid, "decision": decision})
                result = "pending"
                if decision == "reject":
                    tx.execute("UPDATE approvals SET state='rejected', decided_at=? WHERE id=?", (now, rid))
                    result = "rejected"
                else:
                    n = tx.agg("SELECT COUNT(*) AS n FROM approval_votes WHERE approval_id=? AND decision='approve'", (rid,))["n"]
                    if n >= row["required"]:
                        self._execute(tx, row)
                        result = "executed"
            out = self._public(tx, tx.one("SELECT * FROM approvals WHERE id=?", (rid,)))
        if denied is not None:
            raise denied
        if result == "expired":
            raise StateError("approval expired")
        return out

    def _execute(self, tx, row) -> None:
        """Run the change under a capability. Failure marks the request failed and leaves state untouched."""
        core = self.core
        p = json.loads(row["payload"])
        org_id, kind = row["org_id"], row["kind"]
        grant = ApprovalGrant(row["id"])
        actor = f"approval:{row['id']}"
        try:
            with core.db.tx():  # savepoint: a failing change rolls back cleanly
                if kind == "grant_role":
                    out = core.authz_repo.assign_role(org_id, p["subject"], p["role"], scope=p.get("scope", ""), effect=p.get("effect", "allow"),
                                                      expires_at=p.get("expires_at"), actor=actor, approved=grant)
                elif kind == "update_role":
                    out = core.authz_repo.update_role(org_id, p["role"], permissions=p.get("permissions"), sensitive=p.get("sensitive"), actor=actor, approved=grant)
                elif kind == "activate_policy":
                    out = core.authz_repo.activate_policy(org_id, p["name"], int(p["version"]), actor=actor, approved=grant)
                elif kind == "deactivate_policy":
                    core.authz_repo.deactivate_policy(org_id, p["name"], actor=actor, approved=grant)
                    out = {}
                elif kind == "reset_mfa":
                    core.mfa.reset(org_id, p["principal"], actor=actor, tx=tx)
                    out = {}
                else:
                    core.principals.transition(org_id, p["principal"], "deleted", actor=actor, reason="approved deletion", tx=tx)
                    out = {}
            tx.execute("UPDATE approvals SET state='executed', decided_at=?, result=? WHERE id=?", (core.clock.now(), json.dumps(out), row["id"]))
            core.audit.record(tx, org_id, actor, "approval.execute", row["id"], {"kind": kind})
        except Exception as exc:  # execution failure is recorded, not hidden
            tx.execute("UPDATE approvals SET state='failed', decided_at=?, result=? WHERE id=?",
                       (core.clock.now(), json.dumps({"error": getattr(exc, "code", "error"), "message": str(exc)}), row["id"]))
            core.audit.record(tx, org_id, actor, "approval.failed", row["id"], {"kind": kind, "error": str(exc)})
