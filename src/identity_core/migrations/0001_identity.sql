-- 0001: identity management and authentication state.
-- Timestamps are REAL epoch seconds. JSON columns hold canonical JSON text.

CREATE TABLE meta(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE orgs(
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  parent_id TEXT REFERENCES orgs(id),
  state TEXT NOT NULL CHECK(state IN ('active','suspended','deleted')),
  attrs TEXT NOT NULL DEFAULT '{}',
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE INDEX orgs_parent ON orgs(parent_id);

CREATE TABLE principals(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  kind TEXT NOT NULL CHECK(kind IN ('user','service')),
  username TEXT NOT NULL,
  username_norm TEXT NOT NULL,
  email TEXT,
  display_name TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('pending','active','suspended','locked','disabled','deleted')),
  password_hash TEXT,
  password_updated_at REAL,
  token_epoch INTEGER NOT NULL DEFAULT 0,
  attrs TEXT NOT NULL DEFAULT '{}',
  external_id TEXT,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  UNIQUE(org_id, username_norm)
);
CREATE INDEX principals_org ON principals(org_id);
CREATE UNIQUE INDEX principals_external ON principals(org_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE service_secrets(
  id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(id),
  secret_mac TEXT NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL,
  revoked_at REAL
);
CREATE INDEX service_secrets_principal ON service_secrets(principal_id);

CREATE TABLE groups(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  name_norm TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  attrs TEXT NOT NULL DEFAULT '{}',
  created_at REAL NOT NULL,
  UNIQUE(org_id, name_norm)
);

CREATE TABLE group_members(
  group_id TEXT NOT NULL REFERENCES groups(id),
  member_id TEXT NOT NULL,
  member_kind TEXT NOT NULL CHECK(member_kind IN ('principal','group')),
  state TEXT NOT NULL CHECK(state IN ('invited','active','suspended','removed')),
  expires_at REAL,
  added_by TEXT,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  PRIMARY KEY(group_id, member_id)
);
CREATE INDEX group_members_member ON group_members(member_id);

CREATE TABLE sessions(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  principal_id TEXT NOT NULL REFERENCES principals(id),
  state TEXT NOT NULL CHECK(state IN ('active','revoked','expired')),
  created_at REAL NOT NULL,
  last_seen_at REAL NOT NULL,
  idle_expires_at REAL NOT NULL,
  absolute_expires_at REAL NOT NULL,
  ip TEXT,
  user_agent TEXT,
  auth_methods TEXT NOT NULL DEFAULT '[]',
  revoked_at REAL,
  revoked_reason TEXT,
  rotated_from TEXT
);
CREATE INDEX sessions_principal ON sessions(principal_id, state);
CREATE INDEX sessions_org ON sessions(org_id, state);

CREATE TABLE refresh_tokens(
  id TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  session_id TEXT NOT NULL REFERENCES sessions(id),
  principal_id TEXT NOT NULL REFERENCES principals(id),
  secret_mac TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('active','used','revoked')),
  client_id TEXT,
  scope TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL
);
CREATE INDEX refresh_family ON refresh_tokens(family_id);
CREATE INDEX refresh_session ON refresh_tokens(session_id);

CREATE TABLE revoked_tokens(
  jti TEXT PRIMARY KEY,
  expires_at REAL NOT NULL,
  revoked_at REAL NOT NULL,
  reason TEXT NOT NULL
);

CREATE TABLE signing_keys(
  kid TEXT PRIMARY KEY,
  alg TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('pending','active','retired','revoked')),
  public_jwk TEXT NOT NULL,
  private_sealed BLOB NOT NULL,
  created_at REAL NOT NULL,
  activated_at REAL,
  retired_at REAL,
  verify_until REAL,
  revoked_at REAL
);

CREATE TABLE mfa_totp(
  principal_id TEXT PRIMARY KEY REFERENCES principals(id),
  secret_sealed BLOB NOT NULL,
  confirmed INTEGER NOT NULL DEFAULT 0,
  last_step INTEGER NOT NULL DEFAULT -1,
  created_at REAL NOT NULL
);

CREATE TABLE recovery_codes(
  id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(id),
  code_mac TEXT NOT NULL,
  created_at REAL NOT NULL,
  used_at REAL
);
CREATE INDEX recovery_codes_principal ON recovery_codes(principal_id);

CREATE TABLE mfa_challenges(
  id TEXT PRIMARY KEY,
  secret_mac TEXT NOT NULL,
  principal_id TEXT NOT NULL REFERENCES principals(id),
  org_id TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  ip TEXT,
  user_agent TEXT,
  consumed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE recovery_requests(
  id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL REFERENCES principals(id),
  secret_mac TEXT NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL,
  requested_ip TEXT
);

CREATE TABLE login_throttle(
  key_mac TEXT PRIMARY KEY,
  failures INTEGER NOT NULL,
  locked_until REAL NOT NULL,
  last_failure_at REAL NOT NULL
);

CREATE TABLE oauth_clients(
  client_id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('public','confidential')),
  secret_mac TEXT,
  redirect_uris TEXT NOT NULL DEFAULT '[]',
  scopes TEXT NOT NULL DEFAULT '[]',
  state TEXT NOT NULL CHECK(state IN ('active','disabled')),
  created_at REAL NOT NULL
);

CREATE TABLE auth_codes(
  code_id TEXT PRIMARY KEY,
  secret_mac TEXT NOT NULL,
  client_id TEXT NOT NULL REFERENCES oauth_clients(client_id),
  principal_id TEXT NOT NULL REFERENCES principals(id),
  session_id TEXT NOT NULL REFERENCES sessions(id),
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  scope TEXT NOT NULL,
  nonce TEXT,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL,
  family_id TEXT
);

CREATE TABLE federation_providers(
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  config TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('active','disabled')),
  created_at REAL NOT NULL,
  PRIMARY KEY(org_id, name)
);

CREATE TABLE federation_links(
  org_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  subject TEXT NOT NULL,
  principal_id TEXT NOT NULL REFERENCES principals(id),
  created_at REAL NOT NULL,
  PRIMARY KEY(org_id, provider, subject)
);

CREATE TABLE federation_states(
  state_mac TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  nonce TEXT NOT NULL,
  verifier_sealed BLOB NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL
);

CREATE TABLE notifications(
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload_sealed BLOB NOT NULL,
  created_at REAL NOT NULL
);
