# identity.core status

Checkpoint, not a release. Newly developed software; no production use. All numbers below were measured in this working tree.

## Measured
- Test suite: 360 tests collected, 360 passed (`python -m pytest`, about 20 seconds, Python 3.13).
- Source: about 6,350 lines under `src/`, about 2,870 lines under `tests/` (wc -l, includes blank lines and comments).
- Coverage, bandit, pip-audit, mypy, ruff, benchmarks: unmeasured so far.

## Implemented and verified by tests
- Persistence: SQLite (WAL), ordered migrations 0001 to 0003 with checksums, single-writer process lock, online backup.
- Key vault (HKDF subkeys, HMAC-keyed secret hashing, AES-GCM sealing); strict JWS/JWK over `cryptography` (ES256, EdDSA sign and verify, RS256 verify only), checked against RFC 4226, RFC 6238, RFC 7515 A.3, RFC 8037 A.4 and RFC 7638 vectors.
- Signing key ring: staged key, rotation with overlap, emergency revocation, JWKS content.
- Token verification: alg none, HS* confusion, header alg versus key alg, forbidden headers, kid handling, expiry, nbf, aud, iss, token type, revocation, session, account and org state, token epoch.
- Argon2id passwords with rehash on parameter change, policy, lockout with progressive backoff, TOTP and single-use recovery codes, refresh rotation with reuse detection (including a concurrent test), session rotation, kill and inspection, account recovery and invitation, service identities with two-secret rotation.
- Organizations and hierarchy, groups with nesting and membership lifecycle, account lifecycle state machine.
- Authorization: RBAC with scoped inheritance and explicit deny, ABAC expression language with fuzzing, policy documents with versioning, schema 1 to 2 migration and static conflict analysis, guardrail policies across the org hierarchy, Zanzibar-style tuples with rewrites and cycle-safe check and expand, delegation, decision explanation, dependency-tracked decision cache with consistency tokens, rollback-based simulation.
- Randomized cached versus uncached equivalence (hypothesis) and real-thread concurrency tests, including a check that the harness detects a removed invalidation.
- Tamper-evident per-org audit chain (keyed MAC), security event store.
- Defects found and fixed with regression tests: non-string credentials raised TypeError; service secret MAC computed over the wrong input; Unicode digits crashed the expression lexer; resource hierarchy depth could exceed the evaluation walk and drop an ancestor deny.

## Partial
- `authn/oauth.py` (authorization code with PKCE, client credentials, refresh grant, id tokens, discovery, userinfo) is written and imports, but has NO tests yet. Treat as unverified.
- `admin/approvals.py` is written and used by the policy and role code paths, but its own workflow (separation of duties, expiry, rejection) has no dedicated tests.

## Not started
OIDC relying-party federation adapter and local simulated IdP, SCIM-like provisioning, HTTP server (routing, validation, rate limiting, metrics, logging, graceful shutdown), CLI, typed client, negative authorization matrix at the API level, token and HTTP body fuzzers, coverage measurement, bandit and pip-audit runs, benchmarks, lockfile, Dockerfile, compose, CI workflow, all documentation (README is a stub), ADRs, DOSSIER.md, tools/ measurement script, dependency inventory.

## Next steps in order
1. Tests for oauth.py (PKCE S256 only, redirect exact match, code single use and reuse revocation, client auth, cross-tenant client, id_token claims and at_hash, discovery); fix defects found.
2. Tests for approvals (requester cannot approve, distinct approvers, expiry, reject, execution capability, failure recording).
3. Federation OIDC relying party plus tests/support simulated IdP (nonce, aud, iss, alg none, HS256, unknown kid, state replay).
4. SCIM-like provisioning.
5. HTTP server, CLI, client; API-level negative matrix generated over actors, orgs, resources, actions and credential states.
6. Fuzzers, coverage (line and branch), bandit, pip-audit, benchmarks under bench/.
7. Lockfile, Dockerfile, compose, CI, docs, ADRs, DOSSIER.md.

## Run
```
python3 -m venv .venv && . .venv/bin/activate
pip install -e . pytest pytest-cov hypothesis coverage bandit pip-audit
python -m pytest
./tools/check_hygiene.sh
```
