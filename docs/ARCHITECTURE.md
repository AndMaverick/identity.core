# Architecture

identity.core is one Python process around one SQLite database. Everything described here is implemented and covered by the test suite (see [TESTING.md](TESTING.md)); things deliberately absent are listed in [LIMITATIONS.md](../LIMITATIONS.md).

## 1. Shape of the system

```mermaid
flowchart LR
  subgraph clients
    U[Browser or app] ; S[Service] ; IDP[External IdP via SCIM] ; OP[Operator]
  end
  U & S & IDP & OP -->|HTTP, TLS terminated in front| H
  subgraph process["identity-core serve (one process)"]
    H[server/http.py\nsocket layer] --> A[server/app.py\nApp.handle]
    A --> R[Router: 120 routes\nframework.py]
    R --> RT[routes_public / routes_admin / routes_scim]
    RT --> C[Core: composition root]
    C --> AUTHN[authn: login, tokens, oauth, mfa,\nrecovery, federation]
    C --> AUTHZ[authz: engine, rebac, expr,\npolicy, cache, repo]
    C --> ID[identity: orgs, principals,\ngroups, sessions]
    C --> ADM[admin: approvals, SCIM]
    AUTHN & AUTHZ & ID & ADM --> DB[(db.py\nSQLite, WAL)]
    C --> V[vault.py: HKDF, HMAC, AES-GCM]
    C --> K[crypto: JWS, key ring]
  end
  AUTHN -.->|SSRF-hardened HTTPS| EXT[(Federated OIDC providers)]
```

Layers, from the outside in:

| Layer | Module | Responsibility |
|---|---|---|
| Socket | `server/http.py` | Framework-free `http.server` handler: body limits, header duplicate refusal, framing checks, keep-alive, load shedding, graceful drain, client IP (`X-Forwarded-For` only if configured). No `Server` header. |
| Application | `server/app.py`, `server/framework.py` | `App.handle(Request) -> Response` is a pure function of its inputs, so the whole API is testable without sockets. Authentication class dispatch (`none`, `bearer`, `operator`, `scim`), per-class and per-client token-bucket rate limits, strict JSON and form parsing, error mapping, security headers, W3C trace context, structured redacted logs, Prometheus metrics by route template. |
| Routes | `server/routes_*.py` | 120 routes. Tenant routes bind the path organization to the caller's own, then require a named permission through the same authorizer that protects customer data. |
| Services | `authn/`, `authz/`, `identity/`, `admin/` | All business rules. Services take a `Core` and never touch HTTP. |
| Persistence | `db.py`, `migrations/*.sql` | One serialized connection, explicit transactions, ordered checksummed migrations, single-writer file lock, online backup. |
| Cryptography | `vault.py`, `crypto/` | Subkeys by purpose from one master key (HKDF-SHA256), keyed hashes (HMAC-SHA256), sealing (AES-256-GCM); JWS/JWK glue and the signing key ring over the `cryptography` library. No primitive is implemented in this repository. |

`core.py` is the composition root: it builds every service around the same database, vault and clock. The clock is injectable (`clock.py`), which is how every expiry, lockout and rotation rule is tested without sleeping.

## 2. Request lifecycle

```mermaid
sequenceDiagram
  participant C as Client
  participant H as http.py
  participant A as App.handle
  participant T as TokenService
  participant Z as Authorizer
  participant D as SQLite
  C->>H: HTTP request
  H->>H: size, framing, duplicate headers
  H->>A: Request
  A->>A: route match, rate limit (class, client), content type
  A->>T: verify_access(bearer)
  T->>D: revocation, principal, org chain, session (one snapshot)
  A->>Z: check(org, subject, permission, org:ID)
  Z->>D: evaluate (cache hit skips this)
  A->>A: handler runs the service call
  A-->>C: JSON, security headers, request id, traceparent
```

Unauthenticated, unknown and malformed requests all produce the same shapes of error; token failures return a generic `invalid_token` while the specific internal reason is only counted in metrics.

## 3. Authentication

### Password login

```mermaid
sequenceDiagram
  participant C as Client
  participant L as AuthService.login
  participant D as SQLite
  C->>L: org, username, password
  L->>D: tx 1: throttle check, count the attempt (before verifying)
  L->>L: verify Argon2id outside any transaction (constant work for unknown users)
  L->>D: tx 2: record outcome (event, throttle reset, MFA challenge or session + tokens)
  L-->>C: tokens, or mfa_required + mfa_token, or a uniform 401
```

Design points: the attempt is counted before verification so parallel guesses cannot outrun the lockout; the expensive hash runs outside the database lock; every outcome is recorded in one transaction and errors are raised only after it commits, so a failed attempt's throttle bump and security event are never rolled back by the error that reports them.

### Tokens

Access tokens are JWS compact JWTs (`typ: at+jwt`, ES256 or EdDSA) with `iss, sub, aud, org, jti, iat, nbf, exp, scope, te, pk, amr` and optional `sid, client_id`. Verification order is fixed: structure and algorithm allowlist, key resolution (the key record decides the algorithm, never the header), signature, registered claims, token type, then state: revocation list, principal exists and is in the claimed organization, principal active, `te` equals the principal's `token_epoch`, kind matches, organization and every ancestor active, and for users an active session that belongs to the principal. Bumping `token_epoch` (password reset, suspension, organization suspension) therefore kills every outstanding access token at once; no list of revoked tokens is needed for that case.

Refresh tokens are opaque (`rt_<id>.<secret>`), stored as keyed hashes, rotated on every use within a family; presenting an already-used token revokes the family and the session and raises a `refresh_reuse` security event.

### Other flows

MFA (TOTP with replay protection, single-use recovery codes, challenge attempts bounded), recovery and invitation (single-use keyed-hash tokens, identical responses for unknown accounts, recovery never disables MFA), service identities (two live secrets for rotation, MAC stored), OAuth/OIDC provider and relying-party federation: see [PROTOCOLS.md](PROTOCOLS.md).

## 4. Authorization

One engine serves both the administration surface of identity.core itself (`org.users.create`, ...) and customer resources (`doc.read` on `doc:42`).

```mermaid
flowchart TD
  Q[check org, subject, action, resource, context] --> V{valid names?}
  V -- no --> D0[deny invalid_request]
  V -- yes --> O{org and ancestors active?}
  O -- no --> D1[deny org_inactive]
  O -- yes --> P{subject exists in THIS org?}
  P -- no/other org --> D2[deny unknown_subject / cross_tenant, event recorded]
  P -- yes --> S{subject active?}
  S -- no --> D3[deny subject_inactive]
  S -- yes --> G[collect: RBAC via groups, policy statements incl. ancestor guardrails, ReBAC relations, delegations]
  G --> X{any matching deny?}
  X -- yes --> DD[DENY explicit_deny]
  X -- no --> Y{any matching allow?}
  Y -- yes --> AA[ALLOW]
  Y -- no --> DF[DENY default_deny]
```

Combining rule: deny overrides, default deny. A failure while evaluating a *deny* source (bad condition, ReBAC budget exhausted) counts as a match (fail closed); a failure in an *allow* source counts as no match. Models:

- **RBAC** roles with permission patterns (`doc.*`), assigned to principals or groups, scoped to resource patterns, allow or deny, with `not_before` and `expires_at`; nested groups with a bounded depth and cycle safety.
- **ABAC** policy documents (schema 2, legacy schema 1 migratable) with statements: effect, action and resource patterns, subject selectors, and a `condition` in a small non-`eval` expression language (no attribute access on host objects, no arithmetic, no regex, bounded size and depth). Policies are versioned; activation of sensitive changes goes through the approval workflow. A document may be a *guardrail*: its deny statements apply to every descendant organization, its allow statements are ignored there.
- **ReBAC** Zanzibar-style tuples (`object#relation@subject`, usersets) with namespaces and rewrites (`this`, computed, tuple-to-userset, union, intersection, exclusion), cycle tolerance, depth and visit budgets.
- **Delegation** with expiry, bounded chain depth, valid only while the delegator is currently allowed.
- **Resource hierarchy** `doc:1 -> folder:f -> ...` so grants and denies on an ancestor apply below it.

**Tenant isolation** is structural: the request carries the organization, the subject must belong to it, and every row read is filtered by it (the `Reader` is the single read path). There is no cross-organization allow path. A subject from another organization is denied with `cross_tenant` and a security event is recorded.

### Decision cache and consistency

```mermaid
sequenceDiagram
  participant W as Writer (any admin change)
  participant B as ChangeBus
  participant K as DecisionCache
  participant R as Reader (check)
  W->>B: record(tx, org, dependency keys)  (bumps org revision in the same transaction)
  Note over B: on commit: publish keys with a global tick
  B->>K: drop entries depending on those keys
  R->>B: tick = snapshot BEFORE reading
  R->>R: evaluate, tracking every dependency key read
  R->>K: store only if no dependency key was published after tick
```

Each cached decision records the dependency keys it read and the earliest time at which a time-bounded grant it relied on changes validity. Invalidation is precise (inverted index) and synchronous with commit; the "snapshot tick before reading" rule closes the read-old-then-store-after-invalidate race. Responses carry a `zookie` (an organization revision); passing it back as `at_least` gives read-your-writes and refuses (`StaleReadError`) a token newer than this node's state. `tests/test_authz_cache.py` checks cached against uncached evaluation on randomized operation sequences and under concurrent churn.

`simulate` applies hypothetical changes inside a transaction that is always rolled back and compares decisions before and after; it changes nothing and bypasses approval gates only because nothing commits.

## 5. Organizations and hierarchy

Organizations form a tree (maximum depth 8). `is_operational` requires the organization and every ancestor to be `active`; suspending an organization revokes sessions and bumps the token epoch of every principal in it and its descendants. `OrgService.reparent` exists as a library operation (cycle and depth checks, cache invalidation); it is not exposed through the HTTP API or the CLI.

## 6. Persistence

SQLite in WAL mode, one connection guarded by a re-entrant lock, `BEGIN IMMEDIATE` for every transaction, nested use as savepoints, `synchronous=FULL` by default. A POSIX advisory lock enforces a single writer process per database file, which is what makes the in-process decision cache safe. See [ADR 0002](adr/0002-sqlite-persistence.md) and [DATA_MODEL.md](DATA_MODEL.md).

## 7. Audit and events

Two separate records. The **audit log** is per-organization, append-only, and tamper-evident: each entry carries `HMAC(audit key, canonical entry || previous MAC)`. `audit-verify` detects modified, deleted, reordered and inserted entries; truncation of the tail is detectable given an externally stored checkpoint (`--expect-head`, `--expect-count`). Someone who holds the master key can re-chain (stated in [SECURITY.md](../SECURITY.md)). **Security events** (login failures, lockouts, refresh reuse, cross-tenant attempts, denied approvals, ...) are classified by severity, queryable per organization and counted in metrics.

## 8. Concurrency model

`ThreadingHTTPServer` with a bounded number of concurrent connections (excess connections are shed with `503`), one thread per connection, and one database connection serialized by a lock. Argon2 verification releases the interpreter lock and runs outside the database lock, so concurrent logins use both CPUs while authorization and token checks serialize on the connection. Measured behaviour is in [BENCHMARKS.md](BENCHMARKS.md).
