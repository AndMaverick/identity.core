# API reference

Base URL is the server's address (the `issuer` setting is the public URL used in tokens and discovery). All bodies are JSON (`application/json`) except the OAuth token, revocation and introspection endpoints (form encoded) and SCIM (`application/scim+json` is accepted and returned). Request bodies are strict: unknown fields are rejected, wrong types are rejected, duplicate keys and non-finite numbers are rejected, bodies over `max_body_bytes` (256 KiB default) get `413`.

## Conventions

**Authentication classes**

| Class | Credential |
|---|---|
| `none` | Public: health, discovery, login, token endpoints (the token endpoint authenticates the client itself), federation start and callback |
| `bearer` | `Authorization: Bearer <access token>` obtained from `/v1/auth/login` (or an OAuth grant with the `api` scope for service identities). ID tokens, refresh tokens and SCIM credentials are not accepted |
| `operator` | `Authorization: Bearer <IDENTITY_CORE_OPERATOR_TOKEN>`: platform-level organization and key management, no access to tenant data |
| `scim` | `Authorization: Bearer prv_<id>.<secret>`, a provisioning credential of one organization |

**Tenant routes** live under `/v1/orgs/{org}` where `{org}` must be the caller's own organization id; anything else is a `404` indistinguishable from a missing organization. Each route also requires the permission in the table below, evaluated by the authorization engine on resource `org:<id>`; a denial is `403 forbidden` and is recorded as a security event.

**Errors** have a stable shape (SCIM routes use the SCIM error schema instead):

```json
{"error": "invalid_credentials", "message": "invalid credentials", "request_id": "5f2c9a0b7d1e4c33"}
```

Common statuses: `400` validation, `401` unauthenticated or invalid token (always the generic `invalid_token`), `403` permission or scope, `404` not found (including other tenants), `409` conflict or state, `413` too large, `415` content type, `429` rate limited or locked (with `Retry-After`), `503` draining or load shedding. Every response carries `X-Request-Id` and a W3C `traceparent`, and security headers (`Cache-Control: no-store`, `X-Content-Type-Options`, `Content-Security-Policy: default-src 'none'`, `Referrer-Policy: no-referrer`, ...). `Strict-Transport-Security` is sent only when `issuer` is https.

**Rate limits**: token bucket per (class, client address): `general` 600 per minute, `auth` 30 per minute (login, MFA, refresh, recovery, token endpoint, password change) by default, configurable.

**Pagination**: list routes accept `limit` (default 100, maximum 500) and, where ordering allows, `after`; responses are `{"items": [...], "count": n}`.

## Examples

Create an organization with its first administrator (operator credential), sign in, and ask an authorization question:

```
POST /v1/operator/orgs
Authorization: Bearer <operator token>
{"slug": "acme", "name": "Acme", "admin": {"username": "root", "password": "correct-horse-battery-9X", "email": "root@acme.test"}}
-> 201 {"organization": {"id": "org_..."}, "admin": {...}}

POST /v1/auth/login
{"org": "acme", "username": "root", "password": "correct-horse-battery-9X"}
-> 200 {"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 600, "scope": "", "refresh_token": "rt_...", "session_id": "ses_..."}
   or {"mfa_required": true, "mfa_token": "mfc_...", "mfa_methods": ["totp", "recovery_code"]}  (then POST /v1/auth/mfa)

POST /v1/orgs/org_.../authz/check
Authorization: Bearer eyJ...
{"subject": "usr_...", "action": "doc.read", "resource": "doc:42", "context": {"hour": 10}}
-> 200 {"allowed": true, "reason": "allowed", "matched": [...], "explanation": "...", "zookie": "...", "revision": 12, "cached": false}
```

Authorization request fields: `subject` (omit to ask about yourself), `action` (`dotted.name`), `resource` (`type:id`), optional `context` (at most 32 scalar keys, available to policies as `env.*`), optional consistency token `at_least` (a `zookie` returned by an earlier write or check). `check-many` takes a list of such queries; `simulate` takes `changes` (hypothetical administrative operations) and `queries` and returns decisions before and after without changing anything.

Sensitive operations (granting roles marked `sensitive`, activating policies, ...) return `409 approval_required`; the change is requested through `/approvals`, approved by a different administrator holding `org.approvals.approve`, and executes exactly once when the required number of distinct approvals is reached.

## Routes

The tables below are generated from the router by `tools/gen_api_doc.py` (a test fails if they drift from the code). The "Handler" column is the first line of the handler's docstring or its name; behaviour is described in [PROTOCOLS.md](PROTOCOLS.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

<!-- routes:begin (produced by tools/gen_api_doc.py) -->

120 routes. Columns: authentication class, rate-limit class, request body type, tenant permission checked through the authorization engine.

### Operations and discovery

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| GET | `/healthz` | none | general | none |  | healthz |
| GET | `/readyz` | none | general | none |  | readyz |
| GET | `/metrics` | none | general | none |  | metrics |
| GET | `/.well-known/openid-configuration` | none | general | none |  | discovery |
| GET | `/.well-known/jwks.json` | none | general | none |  | jwks |

### Authentication

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| POST | `/v1/auth/login` | none | auth | json |  | login |
| POST | `/v1/auth/mfa` | none | auth | json |  | mfa |
| POST | `/v1/auth/refresh` | none | auth | json |  | refresh |
| POST | `/v1/auth/logout` | bearer | general | none |  | logout |
| POST | `/v1/auth/recovery/request` | none | auth | json |  | recovery request |
| POST | `/v1/auth/recovery/complete` | none | auth | json |  | recovery complete |

### OAuth 2.0 and OpenID Connect

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| GET | `/v1/oauth/authorize` | bearer | general | none |  | The caller is an authenticated user (bearer token from the login API); this server ships no login page |
| POST | `/v1/oauth/token` | none | auth | form |  | token |
| POST | `/v1/oauth/revoke` | none | auth | form |  | revoke |
| POST | `/v1/oauth/introspect` | none | auth | form |  | introspect |
| GET | `/v1/oauth/userinfo` | bearer | general | none |  | userinfo |

### Federation (relying party)

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| GET | `/v1/federation/{org}/{provider}/login` | none | auth | none |  | fed login |
| GET | `/v1/federation/{org}/{provider}/callback` | none | auth | none |  | fed callback |

### Self service

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| GET | `/v1/me` | bearer | general | none |  | me |
| GET | `/v1/me/sessions` | bearer | general | none |  | my sessions |
| DELETE | `/v1/me/sessions/{id}` | bearer | general | none |  | kill my session |
| POST | `/v1/me/password` | bearer | auth | json |  | change password |
| POST | `/v1/me/mfa/enroll` | bearer | auth | none |  | mfa enroll |
| POST | `/v1/me/mfa/confirm` | bearer | auth | json |  | mfa confirm |
| POST | `/v1/me/authz/check` | bearer | general | json |  | Any authenticated caller may ask what they themselves may do. Asking about someone else needs org.authz.check |

### Operator

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| GET | `/v1/operator/orgs` | operator | general | none |  | op orgs |
| POST | `/v1/operator/orgs` | operator | general | json |  | Create an organization and, optionally, its first administrator (the bootstrap is an operator act and is audited as such) |
| GET | `/v1/operator/orgs/{ref}` | operator | general | none |  | op org get |
| POST | `/v1/operator/orgs/{ref}/state` | operator | general | json |  | op org state |
| GET | `/v1/operator/keys` | operator | general | none |  | op keys |
| POST | `/v1/operator/keys/stage` | operator | general | json |  | op key stage |
| POST | `/v1/operator/keys/rotate` | operator | general | json |  | op key rotate |
| POST | `/v1/operator/keys/{kid}/revoke` | operator | general | none |  | op key revoke |
| POST | `/v1/operator/housekeeping/prune` | operator | general | none |  | op prune |

### SCIM 2.0

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| GET | `/scim/v2/ServiceProviderConfig` | scim | scim | none |  | spc |
| GET | `/scim/v2/ResourceTypes` | scim | scim | none |  | resource types |
| GET | `/scim/v2/Schemas` | scim | scim | none |  | schemas |
| GET | `/scim/v2/Users` | scim | scim | none |  | users list |
| POST | `/scim/v2/Users` | scim | scim | json |  | users create |
| GET | `/scim/v2/Users/{id}` | scim | scim | none |  | users get |
| PUT | `/scim/v2/Users/{id}` | scim | scim | json |  | users put |
| PATCH | `/scim/v2/Users/{id}` | scim | scim | json |  | users patch |
| DELETE | `/scim/v2/Users/{id}` | scim | scim | none |  | users delete |
| GET | `/scim/v2/Groups` | scim | scim | none |  | groups list |
| POST | `/scim/v2/Groups` | scim | scim | json |  | groups create |
| GET | `/scim/v2/Groups/{id}` | scim | scim | none |  | groups get |
| PUT | `/scim/v2/Groups/{id}` | scim | scim | json |  | groups put |
| PATCH | `/scim/v2/Groups/{id}` | scim | scim | json |  | groups patch |
| DELETE | `/scim/v2/Groups/{id}` | scim | scim | none |  | groups delete |

### Tenant administration

| Method | Path | Auth | Limit | Body | Permission | Handler |
|---|---|---|---|---|---|---|
| GET | `/v1/orgs/{org}` | bearer | general | none |  | org get |
| GET | `/v1/orgs/{org}/users` | bearer | general | none | `org.users.read` | users list |
| POST | `/v1/orgs/{org}/users` | bearer | general | json | `org.users.create` | users create |
| GET | `/v1/orgs/{org}/users/{id}` | bearer | general | none | `org.users.read` | users get |
| PATCH | `/v1/orgs/{org}/users/{id}` | bearer | general | json | `org.users.update` | users update |
| POST | `/v1/orgs/{org}/users/{id}/state` | bearer | general | json | `org.users.state` | users state |
| POST | `/v1/orgs/{org}/users/{id}/invite` | bearer | general | none | `org.users.update` | users invite |
| POST | `/v1/orgs/{org}/users/{id}/sessions/kill-all` | bearer | general | none | `org.sessions.kill` | users kill sessions |
| POST | `/v1/orgs/{org}/services` | bearer | general | json | `org.users.create` | services create |
| POST | `/v1/orgs/{org}/services/{id}/secrets` | bearer | general | json | `org.users.update` | services add secret |
| DELETE | `/v1/orgs/{org}/services/{id}/secrets/{secret_id}` | bearer | general | none | `org.users.update` | services revoke secret |
| GET | `/v1/orgs/{org}/groups` | bearer | general | none | `org.groups.read` | groups list |
| POST | `/v1/orgs/{org}/groups` | bearer | general | json | `org.groups.create` | groups create |
| GET | `/v1/orgs/{org}/groups/{id}` | bearer | general | none | `org.groups.read` | groups get |
| PATCH | `/v1/orgs/{org}/groups/{id}` | bearer | general | json | `org.groups.update` | groups rename |
| DELETE | `/v1/orgs/{org}/groups/{id}` | bearer | general | none | `org.groups.delete` | groups delete |
| GET | `/v1/orgs/{org}/groups/{id}/members` | bearer | general | none | `org.members.read` | members list |
| POST | `/v1/orgs/{org}/groups/{id}/members` | bearer | general | json | `org.members.add` | members add |
| POST | `/v1/orgs/{org}/groups/{id}/members/{member}/state` | bearer | general | json | `org.members.update` | members state |
| DELETE | `/v1/orgs/{org}/groups/{id}/members/{member}` | bearer | general | none | `org.members.remove` | members remove |
| GET | `/v1/orgs/{org}/roles` | bearer | general | none | `org.roles.read` | roles list |
| POST | `/v1/orgs/{org}/roles` | bearer | general | json | `org.roles.create` | roles create |
| GET | `/v1/orgs/{org}/roles/{id}` | bearer | general | none | `org.roles.read` | roles get |
| PATCH | `/v1/orgs/{org}/roles/{id}` | bearer | general | json | `org.roles.update` | roles update |
| DELETE | `/v1/orgs/{org}/roles/{id}` | bearer | general | none | `org.roles.delete` | roles delete |
| GET | `/v1/orgs/{org}/assignments` | bearer | general | none | `org.roles.read` | assignments list |
| POST | `/v1/orgs/{org}/assignments` | bearer | general | json | `org.roles.assign` | assignments create |
| DELETE | `/v1/orgs/{org}/assignments/{id}` | bearer | general | none | `org.roles.assign` | assignments delete |
| GET | `/v1/orgs/{org}/resources` | bearer | general | none | `org.resources.read` | resources list |
| POST | `/v1/orgs/{org}/resources` | bearer | general | json | `org.resources.write` | resources put |
| DELETE | `/v1/orgs/{org}/resources` | bearer | general | none | `org.resources.write` | resources delete |
| GET | `/v1/orgs/{org}/tuples` | bearer | general | none | `org.tuples.read` | tuples list |
| POST | `/v1/orgs/{org}/tuples/write` | bearer | general | json | `org.tuples.write` | tuples write |
| PUT | `/v1/orgs/{org}/namespaces` | bearer | general | json | `org.tuples.write` | namespaces put |
| GET | `/v1/orgs/{org}/namespaces` | bearer | general | none | `org.tuples.read` | namespaces list |
| GET | `/v1/orgs/{org}/namespaces/{name}` | bearer | general | none | `org.tuples.read` | namespaces get |
| GET | `/v1/orgs/{org}/policies` | bearer | general | none | `org.policy.read` | policies list |
| POST | `/v1/orgs/{org}/policies` | bearer | general | json | `org.policy.write` | Stores a new immutable version. Activation is a sensitive change and goes through /approvals |
| GET | `/v1/orgs/{org}/policies/analyze` | bearer | general | none | `org.policy.read` | policies analyze |
| GET | `/v1/orgs/{org}/policies/{name}` | bearer | general | none | `org.policy.read` | policies get |
| POST | `/v1/orgs/{org}/policies/{name}/migrate` | bearer | general | json | `org.policy.write` | policies migrate |
| GET | `/v1/orgs/{org}/delegations` | bearer | general | none | `org.delegations.read` | delegations list |
| POST | `/v1/orgs/{org}/delegations` | bearer | general | json | `org.delegations.write` | A caller may delegate their own permissions to someone else without any admin right; delegating for another needs org.delegations.write |
| DELETE | `/v1/orgs/{org}/delegations/{id}` | bearer | general | none | `org.delegations.write` | delegations revoke |
| POST | `/v1/orgs/{org}/authz/check` | bearer | general | json | `org.authz.check` | authz check |
| POST | `/v1/orgs/{org}/authz/check-many` | bearer | general | json | `org.authz.check` | authz check many |
| POST | `/v1/orgs/{org}/authz/expand` | bearer | general | json | `org.policy.read` | authz expand |
| POST | `/v1/orgs/{org}/authz/simulate` | bearer | general | json | `org.policy.read` | authz simulate |
| GET | `/v1/orgs/{org}/sessions` | bearer | general | none | `org.sessions.read` | sessions list |
| DELETE | `/v1/orgs/{org}/sessions/{id}` | bearer | general | none | `org.sessions.kill` | sessions kill |
| GET | `/v1/orgs/{org}/audit` | bearer | general | none | `org.audit.read` | audit query |
| GET | `/v1/orgs/{org}/audit/verify` | bearer | general | none | `org.audit.read` | audit verify |
| GET | `/v1/orgs/{org}/events` | bearer | general | none | `org.events.read` | events query |
| GET | `/v1/orgs/{org}/events/summary` | bearer | general | none | `org.events.read` | events summary |
| GET | `/v1/orgs/{org}/approvals` | bearer | general | none | `org.approvals.read` | approvals list |
| POST | `/v1/orgs/{org}/approvals` | bearer | general | json | `org.approvals.request` | approvals request |
| GET | `/v1/orgs/{org}/approvals/{id}` | bearer | general | none | `org.approvals.read` | approvals get |
| POST | `/v1/orgs/{org}/approvals/{id}/decision` | bearer | general | json |  | approvals decide |
| POST | `/v1/orgs/{org}/approvals/{id}/cancel` | bearer | general | none |  | approvals cancel |
| GET | `/v1/orgs/{org}/oauth/clients` | bearer | general | none | `org.clients.read` | clients list |
| POST | `/v1/orgs/{org}/oauth/clients` | bearer | general | json | `org.clients.write` | clients register |
| POST | `/v1/orgs/{org}/oauth/clients/{id}/state` | bearer | general | json | `org.clients.write` | clients state |
| GET | `/v1/orgs/{org}/federation/providers` | bearer | general | none | `org.federation.read` | providers list |
| POST | `/v1/orgs/{org}/federation/providers` | bearer | general | json | `org.federation.write` | providers register |
| POST | `/v1/orgs/{org}/federation/providers/{name}/state` | bearer | general | json | `org.federation.write` | providers state |
| GET | `/v1/orgs/{org}/federation/links` | bearer | general | none | `org.federation.read` | links list |
| POST | `/v1/orgs/{org}/federation/links` | bearer | general | json | `org.federation.write` | links create |
| DELETE | `/v1/orgs/{org}/federation/links` | bearer | general | none | `org.federation.write` | links delete |
| GET | `/v1/orgs/{org}/provisioning/tokens` | bearer | general | none | `org.provisioning.read` | prov list |
| POST | `/v1/orgs/{org}/provisioning/tokens` | bearer | general | json | `org.provisioning.write` | prov create |
| DELETE | `/v1/orgs/{org}/provisioning/tokens/{id}` | bearer | general | none | `org.provisioning.write` | prov revoke |

<!-- routes:end -->

## Python client

`identity_core.client.Client` wraps the API: https or loopback only (plain http to other hosts is refused unless `allow_insecure`), redirects never followed, transparent single refresh on `401` for expired tokens, bounded retries for idempotent `GET` on `429/503/connection errors` honouring a capped `Retry-After`, typed `ApiError(status, code, message, request_id)`, `MfaRequired`. See `tests/test_client.py` for usage against a live server.

## Command line

`identity-core` (all commands print JSON and return exit status 0, 1 on failure, 2 on usage errors). Secrets are never accepted as arguments.

| Command | Purpose |
|---|---|
| `keygen` | Print a new master key and operator token (not stored anywhere) |
| `check-config` | Validate settings for serving |
| `migrate` | Apply migrations and run `PRAGMA integrity_check` |
| `serve` | Run the HTTP server (SIGTERM or SIGINT drains gracefully) |
| `org create --slug S --name N [--admin-username U --admin-email E --password-file F or --password-stdin]` | Create an organization and, optionally, its administrator in one transaction |
| `org list` | List organizations |
| `keys list or stage or rotate or revoke [--kid K --alg A --overlap-seconds N]` | Signing key ring |
| `audit-verify [--org O --expect-head H --expect-count N]` | Verify the audit chains |
| `prune` | Expire stale sessions |
| `backup DEST` / `restore SOURCE [--force --discard-previous]` | Online consistent backup; restore with the server stopped |
