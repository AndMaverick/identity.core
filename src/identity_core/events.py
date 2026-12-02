"""Security event reporting: classified, queryable, org-scoped, and counted in metrics."""

from __future__ import annotations

import json
from typing import Any

from .audit import scrub
from .clock import Clock
from .db import Database, Tx
from .errors import ValidationError
from .metrics import Metrics

SEVERITY = {
    "login_failure": "info",
    "login_success": "info",
    "account_lockout": "warning",
    "mfa_failure": "warning",
    "mfa_enrolled": "info",
    "mfa_reset": "warning",
    "refresh_reuse": "critical",
    "auth_code_reuse": "critical",
    "token_rejected": "info",  # nosec B105
    "session_revoked": "info",
    "recovery_requested": "info",
    "recovery_completed": "warning",
    "password_changed": "info",  # nosec B105
    "password_rehashed": "info",  # nosec B105
    "key_rotated": "warning",
    "key_revoked": "critical",
    "cross_tenant_attempt": "critical",
    "privilege_change": "warning",
    "admin_denied": "warning",
    "approval_decided": "info",
    "federation_failure": "warning",
    "audit_tamper_detected": "critical",
    "provisioning_denied": "warning",
}


class SecurityEvents:
    def __init__(self, db: Database, clock: Clock, metrics: Metrics):
        self.db, self.clock, self.metrics = db, clock, metrics

    def emit(self, tx: Tx, org_id: str, kind: str, *, principal_id: str | None = None, ip: str | None = None,
             detail: dict[str, Any] | None = None, severity: str | None = None) -> None:
        sev = severity or SEVERITY.get(kind, "info")
        tx.execute(
            "INSERT INTO security_events(org_id,ts,kind,severity,principal_id,ip,detail) VALUES(?,?,?,?,?,?,?)",
            (org_id, self.clock.now(), kind, sev, principal_id, ip, json.dumps(scrub(detail or {}), sort_keys=True)),
        )
        self.metrics.inc("identity_security_events_total", kind=kind, severity=sev)

    def query(self, org_id: str, *, kind: str | None = None, since: float | None = None,
              min_severity: str | None = None, limit: int = 100) -> list[dict]:
        order = {"info": 0, "warning": 1, "critical": 2}
        if min_severity is not None and min_severity not in order:
            raise ValidationError("min_severity must be info, warning or critical")
        sql = "SELECT * FROM security_events WHERE org_id=?"
        params: list[Any] = [org_id]
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        if since is not None:
            sql += " AND ts>=?"
            params.append(since)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        rows = [
            {"id": r["id"], "ts": r["ts"], "kind": r["kind"], "severity": r["severity"], "principal_id": r["principal_id"],
             "ip": r["ip"], "detail": json.loads(r["detail"])}
            for r in self.db.all(sql, params)
        ]
        if min_severity:
            rows = [r for r in rows if order[r["severity"]] >= order[min_severity]]
        return rows

    def summary(self, org_id: str, *, since: float | None = None) -> dict:
        sql = "SELECT kind, severity, COUNT(*) AS n FROM security_events WHERE org_id=?"
        params: list[Any] = [org_id]
        if since is not None:
            sql += " AND ts>=?"
            params.append(since)
        sql += " GROUP BY kind, severity"
        by_kind = {f"{r['kind']}": r["n"] for r in self.db.all(sql, params)}
        return {"by_kind": by_kind, "total": sum(by_kind.values())}
