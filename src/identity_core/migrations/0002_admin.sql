-- 0002: administration: tamper-evident audit chain, security events, approvals, provisioning credentials.

CREATE TABLE audit_log(
  org_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  ts REAL NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT NOT NULL,
  prev_mac TEXT NOT NULL,
  mac TEXT NOT NULL,
  PRIMARY KEY(org_id, seq)
);

CREATE TABLE security_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id TEXT NOT NULL,
  ts REAL NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL CHECK(severity IN ('info','warning','critical')),
  principal_id TEXT,
  ip TEXT,
  detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX security_events_org ON security_events(org_id, ts);
CREATE INDEX security_events_kind ON security_events(org_id, kind, ts);

CREATE TABLE approvals(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','executed','rejected','expired','cancelled','failed')),
  requested_by TEXT NOT NULL,
  required INTEGER NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  decided_at REAL,
  result TEXT
);
CREATE INDEX approvals_org ON approvals(org_id, state);

CREATE TABLE approval_votes(
  approval_id TEXT NOT NULL REFERENCES approvals(id),
  approver TEXT NOT NULL,
  decision TEXT NOT NULL CHECK(decision IN ('approve','reject')),
  reason TEXT NOT NULL DEFAULT '',
  ts REAL NOT NULL,
  PRIMARY KEY(approval_id, approver)
);

CREATE TABLE provisioning_tokens(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  secret_mac TEXT NOT NULL,
  created_at REAL NOT NULL,
  revoked_at REAL,
  last_used_at REAL
);
