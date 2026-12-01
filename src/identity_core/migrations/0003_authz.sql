-- 0003: authorization: roles, assignments, resource hierarchy, relation tuples, policies, delegation.

CREATE TABLE org_revision(
  org_id TEXT PRIMARY KEY,
  revision INTEGER NOT NULL
);

CREATE TABLE roles(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  name_norm TEXT NOT NULL,
  permissions TEXT NOT NULL,
  sensitive INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL,
  UNIQUE(org_id, name_norm)
);

CREATE TABLE role_assignments(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  subject TEXT NOT NULL,
  role_id TEXT NOT NULL REFERENCES roles(id),
  scope TEXT NOT NULL DEFAULT '',
  effect TEXT NOT NULL CHECK(effect IN ('allow','deny')),
  not_before REAL,
  expires_at REAL,
  created_by TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE INDEX role_assignments_subject ON role_assignments(org_id, subject);
CREATE INDEX role_assignments_role ON role_assignments(role_id);

CREATE TABLE resources(
  org_id TEXT NOT NULL REFERENCES orgs(id),
  ref TEXT NOT NULL,
  parent_ref TEXT,
  attrs TEXT NOT NULL DEFAULT '{}',
  created_at REAL NOT NULL,
  PRIMARY KEY(org_id, ref)
);
CREATE INDEX resources_parent ON resources(org_id, parent_ref);

CREATE TABLE tuples(
  org_id TEXT NOT NULL REFERENCES orgs(id),
  obj TEXT NOT NULL,
  relation TEXT NOT NULL,
  subject TEXT NOT NULL,
  subject_relation TEXT NOT NULL DEFAULT '',
  expires_at REAL,
  created_by TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY(org_id, obj, relation, subject, subject_relation)
);
CREATE INDEX tuples_subject ON tuples(org_id, subject, subject_relation);

CREATE TABLE namespaces(
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  version INTEGER NOT NULL,
  config TEXT NOT NULL,
  updated_at REAL NOT NULL,
  PRIMARY KEY(org_id, name)
);

CREATE TABLE policy_sets(
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  version INTEGER NOT NULL,
  schema_version INTEGER NOT NULL,
  doc TEXT NOT NULL,
  doc_hash TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at REAL NOT NULL,
  PRIMARY KEY(org_id, name, version)
);

CREATE TABLE policy_active(
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  version INTEGER NOT NULL,
  activated_at REAL NOT NULL,
  activated_by TEXT NOT NULL,
  PRIMARY KEY(org_id, name)
);

CREATE TABLE delegations(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  delegator TEXT NOT NULL,
  delegatee TEXT NOT NULL,
  actions TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at REAL NOT NULL,
  redelegate INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL CHECK(state IN ('active','revoked')),
  created_by TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE INDEX delegations_delegatee ON delegations(org_id, delegatee, state);
CREATE INDEX delegations_delegator ON delegations(org_id, delegator);
