# Data model

SQLite, schema versions 1 to 4 (`src/identity_core/migrations/`), applied in order, each in its own transaction, with a SHA-256 checksum recorded in `schema_migrations`. A modified applied migration, or a database newer than the software, is refused. The table list below is read from a freshly migrated database; regenerate it with the snippet at the end if the schema changes.

Conventions: ids are prefixed random strings (`org_`, `usr_`/`svc_`, `ses_`, `rt_`, `cod_`, `prv_`, `cli_`, `mfc_`, `jti_`, ...); times are Unix seconds (REAL); opaque secrets are never stored, only `HMAC-SHA256(purpose subkey, secret)`; values that must be recovered (TOTP seeds, federation client secrets, signing private keys, notification payloads) are sealed with AES-256-GCM under a purpose subkey, with a context-bound associated value. Every tenant table carries `org_id` and every query filters on it.

| Table | Purpose | Columns |
|---|---|---|
| `orgs` | Tenant tree | id PK, slug, name, parent_id, state, attrs, created_at, updated_at |
| `org_revision` | Per-organization change counter (consistency tokens) | org_id PK, revision |
| `principals` | Users and service identities | id PK, org_id, kind, username, username_norm, email, display_name, state, password_hash, password_updated_at, token_epoch, attrs, external_id, created_at, updated_at |
| `service_secrets` | Service identity secrets (MAC only), two live at most | id PK, principal_id, secret_mac, created_at, expires_at, revoked_at |
| `groups` | Groups | id PK, org_id, name, name_norm, description, attrs, created_at |
| `group_members` | Membership lifecycle and nesting | group_id PK, member_id PK, member_kind, state, expires_at, added_by, created_at, updated_at |
| `sessions` | Interactive sessions | id PK, org_id, principal_id, state, created_at, last_seen_at, idle_expires_at, absolute_expires_at, ip, user_agent, auth_methods, revoked_at, revoked_reason, rotated_from |
| `refresh_tokens` | Rotating refresh tokens by family | id PK, family_id, session_id, principal_id, secret_mac, state, client_id, scope, created_at, expires_at, used_at |
| `revoked_tokens` | Revoked access token ids until they would expire | jti PK, expires_at, revoked_at, reason |
| `login_throttle` | Progressive lockout, keyed by keyed hash | key_mac PK, failures, locked_until, last_failure_at |
| `mfa_totp` | TOTP seed (sealed), replay guard | principal_id PK, secret_sealed, confirmed, last_step, created_at |
| `mfa_challenges` | Pending MFA completions | id PK, secret_mac, principal_id, org_id, attempts, created_at, expires_at, ip, user_agent, consumed |
| `recovery_codes` | Single-use MFA recovery codes (MAC) | id PK, principal_id, code_mac, created_at, used_at |
| `recovery_requests` | Recovery and invitation tokens (MAC) | id PK, principal_id, secret_mac, created_at, expires_at, used_at, requested_ip |
| `notifications` | Encrypted outbox (recovery and invitation messages) | id PK, org_id, principal_id, kind, payload_sealed, created_at |
| `signing_keys` | Token signing key ring | kid PK, alg, state, public_jwk, private_sealed, created_at, activated_at, retired_at, verify_until, revoked_at |
| `roles`, `role_assignments` | RBAC | roles: id PK, org_id, name, name_norm, permissions, sensitive, created_at; role_assignments: id PK, org_id, subject, role_id, scope, effect, not_before, expires_at, created_by, created_at |
| `resources` | Resource hierarchy and attributes | org_id PK, ref PK, parent_ref, attrs, created_at |
| `tuples`, `namespaces` | ReBAC | tuples: org_id, obj, relation, subject, subject_relation (all PK), expires_at, created_by, created_at; namespaces: org_id PK, name PK, version, config, updated_at |
| `policy_sets`, `policy_active` | Versioned policy documents and the active version | policy_sets: org_id, name, version (PK), schema_version, doc, doc_hash, note, created_by, created_at; policy_active: org_id PK, name PK, version, activated_at, activated_by |
| `delegations` | Time-bounded delegation | id PK, org_id, delegator, delegatee, actions, scope, expires_at, redelegate, state, created_by, created_at |
| `approvals`, `approval_votes` | Separation-of-duties workflow | approvals: id PK, org_id, kind, payload, state, requested_by, required, created_at, expires_at, decided_at, result; approval_votes: approval_id, approver (PK), decision, reason, ts |
| `oauth_clients` | OAuth clients | client_id PK, org_id, name, kind, secret_mac, redirect_uris, scopes, state, created_at |
| `auth_codes` | Authorization codes (MAC), single use | code_id PK, secret_mac, client_id, principal_id, session_id, redirect_uri, code_challenge, scope, nonce, created_at, expires_at, used_at, family_id |
| `federation_providers`, `federation_links`, `federation_states` | Outbound OIDC | providers: org_id, name (PK), kind, config, state, created_at; links: org_id, provider, subject (PK), principal_id, created_at; states: state_mac PK, org_id, provider, nonce, verifier_sealed, created_at, expires_at, used_at |
| `provisioning_tokens` | SCIM credentials (MAC) | id PK, org_id, name, secret_mac, created_at, revoked_at, last_used_at, provider |
| `audit_log` | Tamper-evident chain per organization | org_id, seq (PK), ts, actor, action, target, detail, prev_mac, mac |
| `security_events` | Classified security events | id PK, org_id, ts, kind, severity, principal_id, ip, detail |
| `meta`, `schema_migrations` | Internal | meta: key PK, value; schema_migrations: version PK, name, checksum, applied_at |

## Retention

`identity-core prune` (and `POST /v1/operator/housekeeping/prune`) expires stale sessions. Other tables grow without automatic deletion: audit entries are never deleted (deleting would break the chain), and `security_events`, `revoked_tokens`, expired codes and challenges are not pruned automatically. This is a documented limitation.

## Regenerate the table list

```python
from identity_core.db import open_database
c = open_database(":memory:")._conn
for (name,) in c.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%' order by name"):
    print(name, [r[1] for r in c.execute(f"pragma table_info({name})")])
```
