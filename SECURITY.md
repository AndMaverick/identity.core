# Security model

Status: newly developed software, no production use, **an independent security review has been performed (docs/REVIEW.md, round 4); no external penetration test has.** Everything under "Verification" was done by the developers with the tools named. Treat the claims below as claims backed by those tests, not as assurance.

## 1. What is protected

| Asset | Why it matters |
|---|---|
| Credentials: password hashes, TOTP seeds, recovery codes, client and service secrets, SCIM credentials, refresh tokens | Account takeover |
| Signing keys (private) | Forging any token |
| The master key | Unseals TOTP seeds, signing keys, federation secrets, outbox; keys every MAC (so also every stored secret hash) |
| Tenant data and the authorization model | Cross-tenant disclosure; privilege escalation |
| The audit log | Evidence |
| Availability of authentication | Everything downstream stops |

## 2. Actors and trust boundaries

```mermaid
flowchart LR
  Anon[Anonymous internet client] -->|login, token, recovery, federation callback| P
  User[Authenticated user or service] -->|bearer token| P
  Adm[Tenant administrator] -->|bearer token + permission| P
  IdP[External IdP / SCIM client] -->|prv_ credential| P
  Op[Operator] -->|operator token| P
  subgraph TB1[Trust boundary: the process and its host]
    P[identity-core] --> DB[(SQLite file)]
    P --> MK[[master key in environment]]
  end
  P -->|HTTPS, SSRF-filtered| Ext[Federated IdPs]
  Proxy[TLS-terminating reverse proxy] --- P
```

Assumed trusted: the host operating system and the users who can read the process environment or the database file; the TLS-terminating proxy; the operator. Assumed hostile: every network client, every tenant administrator with respect to other tenants, every federated identity provider's responses, every SCIM client with respect to other organizations.

## 3. Threats and controls

| Threat | Control | Evidence |
|---|---|---|
| Online password guessing and credential stuffing | Argon2id (default m=64 MiB, t=3, p=4; floors m>=19 MiB, t>=2 enforced); attempt counted *before* verification so parallel guesses cannot outrun lockout; progressive lockout keyed by a keyed hash of (org, normalized username) so unknown names throttle identically; per-client rate limit on the `auth` class; uniform error and equal hashing work for unknown accounts | `tests/test_authn.py` (lockout, concurrent guesses, timing equalisation), `tests/test_api.py` |
| Account enumeration | Same response and similar work for unknown user, wrong password, unknown organization, unknown recovery identifier, unknown OAuth client | `tests/test_authn.py`, `tests/test_api.py` |
| Token forgery and algorithm confusion | Algorithm allowlist (ES256, EdDSA; RS256 verify-only for federation); the key record decides the algorithm, the header never does; `none`, HS* and header-supplied keys refused; `typ` checked so ID and refresh tokens are not bearer credentials | `tests/test_tokens_keys.py`, `tests/test_vectors.py` (RFC test vectors), `tests/test_fuzz.py` |
| Stolen access token | Short lifetime (default 600 s, maximum 3600); stateful checks on every use: revocation, principal and organization state, session, `token_epoch`; revocation by `jti` | `tests/test_tokens_keys.py`, `tests/test_oauth_lifecycle.py` |
| Stolen refresh token | Rotation with reuse detection that kills the family and session; bound to the issuing client; idle and absolute session limits | `tests/test_authn.py`, `tests/test_oauth_lifecycle.py` |
| Authorization code interception | PKCE S256 mandatory; single-use codes, 60 s; exact redirect URI match; replay revokes the grant | `tests/test_oauth.py`, `tests/test_oauth_lifecycle.py` |
| Open redirect / header injection | Redirect URIs are validated at registration (printable ASCII, no CRLF, no fragments, no userinfo, https or loopback http) and never used on mismatch | `tests/test_oauth.py`, `tests/test_fuzz.py` |
| OIDC mix-up and ID token misuse (federation) | Single-use state bound to org and provider, RFC 9207 `iss` check, nonce, PKCE, `aud`/`azp`, algorithm allowlist tied to key type | `tests/test_federation.py` |
| SSRF via federation endpoints | Resolve once, refuse private/loopback/link-local/reserved/multicast (incl. IPv4-mapped IPv6), connect to the checked address, no redirects, size cap, JSON only | `tests/test_federation.py` |
| Account takeover through federation linking | Linking by email only when explicitly enabled, email asserted verified, domain allowlisted; JIT provisioning off by default | `tests/test_federation.py` |
| Cross-tenant access | Organization is part of every request and every query; the subject must belong to the request's organization; path organization must equal the caller's (else 404); tokens carry `org` and are checked against the principal's row; OAuth clients and SCIM credentials are organization-bound; every foreign-id probe returns not found | `tests/test_api_matrix.py` (793 generated cases over 10 actors), `tests/test_authz_engine.py`, `tests/test_scim_http.py`, `tests/test_oauth_lifecycle.py` |
| Privilege escalation via administration | Every tenant route requires a named permission checked by the same engine; sensitive operations need a second, different approver; self-approval refused; a privilege ceiling stops identity actors from granting, denying, revoking, joining or taking over credentials of subjects holding administrative permissions they lack; approvals expire; a payload is frozen after request | `tests/test_approvals.py`, `tests/test_api.py` |
| Policy injection / expression abuse | Conditions are parsed by a small non-`eval` language: no host attribute access, no arithmetic, no regex, size and depth bounded; subject attributes cannot overwrite built-in fields (`id`, `kind`, `org`) | `tests/test_expr.py`, `tests/test_authz_engine.py` (spoofing test), `tests/test_fuzz.py` |
| Stale cached authorization | Precise synchronous invalidation, consistency tokens, "snapshot before read" ordering, time-bounded entries expire on schedule | `tests/test_authz_cache.py` (randomized equivalence, churn) |
| SQL injection | Every value is a bound parameter. The 5 f-string SQL sites interpolate only constant fragments, allowlisted column names or placeholder lists, and each carries an inline justification (`noqa: S608`, `nosec B608`) | bandit, ruff `S608`, `tests/test_fuzz.py` (SCIM filters) |
| Request smuggling, oversize, slow clients | Chunked bodies refused, duplicate framing headers refused, body and header limits, per-connection timeouts, bounded connections with load shedding | `tests/test_server_socket.py` (28 tests over real sockets) |
| Denial of service | Rate limits per class and client (memory-bounded), body limits, bounded expression/ReBAC/hierarchy budgets, bounded SCIM page and patch sizes. Argon2 cost is a built-in amplifier: see Residual risks | `tests/test_server_socket.py`, `tests/test_api.py` |
| Information leakage in logs and responses | Structured logs redact keys containing password, secret, token, authorization, code, verifier, assertion, cookie, key; unhandled errors return a generic body; no `Server` header; token failures return a generic error | `tests/test_api.py` |
| Audit tampering | Per-organization HMAC chain; `audit-verify` detects modification, deletion, reordering, insertion; tail truncation with an external checkpoint | `tests/test_vault_audit.py` |
| Database theft | Passwords as Argon2id; opaque secrets only as HMAC under a key not in the database; TOTP seeds, signing keys, federation secrets and outbox payloads AES-256-GCM sealed with bound associated data | `tests/test_vault_audit.py`, `tests/test_authn.py` |
| Timing side channels | Constant-time comparison of secrets and MACs; constant work for unknown principals and clients (test measures the difference) | `tests/test_authn.py`, `tests/test_oauth.py` |
| Key compromise | Signing key staging, rotation with overlap, immediate revocation; master key is purpose-separated by HKDF | `tests/test_tokens_keys.py`, `tests/test_cli.py` |

## 4. Cryptography inventory

All primitives come from `cryptography` (OpenSSL) and `argon2-cffi`; none is implemented in this repository. Argon2id (passwords); HKDF-SHA256 (subkeys by purpose from the 32-byte master key); HMAC-SHA256 (opaque-secret storage, audit chain, throttle keys, TOTP and recovery code verification inputs); AES-256-GCM with random 96-bit nonces (sealing); ES256, Ed25519 (EdDSA) signatures and RS256 verification (JWS); SHA-256/SHA-512 for `at_hash` and PKCE. TOTP and HOTP use the standard library HMAC and are checked against RFC 4226 and RFC 6238 vectors. Randomness is `os.urandom` / `secrets`.

## 5. Verification performed (this repository, December 2026)

Exact figures and dates are in [DOSSIER.md](DOSSIER.md) and [docs/TESTING.md](docs/TESTING.md). In summary: a test suite of more than 1,700 tests including adversarial token verification, a generated negative-authorization matrix over every route and 10 actors, real-socket tests, and property-based fuzzers (run at the default 150 examples per property in every full run and once at 5,000); line and branch coverage measured; `bandit` (no medium or high findings remain; low and medium findings are individually suppressed with a written reason, see `grep -rn nosec src`); `ruff` (rules E, F, W, B, S, UP, I) and `mypy` clean; `pip-audit` on the dependency set with no known vulnerabilities at the time of the run. Not performed: independent code review, penetration test, coverage-guided fuzzing, formal verification, side-channel measurement beyond the timing-equalisation test, interoperability testing with third-party products.

## 6. Residual risks and operator responsibilities

1. **TLS is not terminated by this server.** Run it behind a TLS-terminating proxy and set `issuer` to the https URL (this also enables HSTS). Without TLS, bearer tokens and passwords cross the network in clear text.
2. **The master key is the root of trust.** Losing it makes sealed data and every stored secret hash unusable (all outstanding tokens, codes and secrets stop working; signing keys are lost); leaking it lets an attacker unseal TOTP seeds and signing keys and re-chain the audit log. It is read from the environment (or a config file the operator protects). There is no HSM or KMS integration and no master key rotation procedure.
3. **Account lockout can be used for denial of service** against a known username (5 failures lock for 30 s, doubling to 1 h), by design; the per-client rate limit bounds the attacker's rate but not their number of addresses.
4. **Argon2 is a CPU and memory amplifier** (64 MiB per concurrent verification). The `auth` rate limit and the connection cap are the mitigation; size memory as connections x 64 MiB at worst.
5. **Single process, single writer.** The decision cache and rate limiter are in-process; running two processes against one database file is refused by a file lock. Rate-limit state is lost on restart.
6. **Forwarded addresses.** `trust_forwarded_for` takes the last `X-Forwarded-For` entry; enable it only behind a proxy that overwrites the header, otherwise clients can choose their rate-limit bucket and logged address.
7. **No consent or login UI**; the OAuth authorize endpoint expects an authenticated bearer session, so a hosting application must implement login and consent safely (CSRF, clickjacking) itself.
8. **Introspection** is available to every confidential client of the organization for any token of that organization (not only tokens issued to the caller).
9. **Service identity scopes** are chosen by the caller at the token endpoint up to any well-formed value; a scope only ever narrows what the token may do (the management API requires `api`), authorization still comes from the engine.
10. **Backups contain every sealed secret and MAC**; protect them like the database and keep the master key elsewhere.

## 7. Static analysis suppressions

`grep -rn "nosec\|noqa: S" src` lists every suppressed finding; each is on the line it applies to, with the reason. As of this revision: 5 SQL-construction sites (`S608`/`B608`; constant fragments, allowlisted column names or placeholder lists only, values always bound), 6 protocol-label false positives (`B105`: strings such as the token type `"Bearer"` and security event names, not credentials), 2 deliberate swallow-and-continue sites in ReBAC subject parsing (`S112`/`B112`: a malformed reference cannot match), 2 deliberate swallow sites (`S110`/`B110`: readiness reporting, and reporting a cross-tenant event must never alter a decision). 15 `# type: ignore` comments remain: the `cryptography` key-type unions in `crypto/jws.py` (the algorithm is checked first), the `http.server` override and attribute seams in `server/http.py`, `federation.py`'s dynamic connection base class, and four return-type narrowings.

## 8. Reporting

Report suspected vulnerabilities privately to the maintainer at AndMaverick LLC; do not open public issues for them. Include the version (`identity-core version`), the request and the observed result. There is no bounty programme and no response-time commitment.
