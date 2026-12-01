# identity.core status

Checkpoint, not a release. Newly developed software; no production use. All numbers below were measured in this working tree.

## Measured
- Test suite: 1,697 collected; 1,695 passed, 2 skipped (the skips are deliberate: destructive session routes in the generated matrix, covered elsewhere). `IDENTITY_FUZZ_EXAMPLES=40 python -m pytest` takes about 60 seconds on a shared 2 CPU machine (Python 3.13).
- Source: 9,977 lines under `src/`, 7,526 lines under `tests/` (wc -l, includes blank lines and comments).
- Coverage, branch coverage, bandit, pip-audit, mypy, ruff, benchmarks: unmeasured so far. No coverage figure is claimed.

## Implemented and verified by tests
- Persistence: SQLite (WAL), ordered migrations 0001 to 0004 with checksums, single-writer process lock, online backup.
- Key vault, JWS/JWK over `cryptography` (ES256, EdDSA sign and verify, RS256 verify only) checked against published RFC vectors; signing key ring with staging, rotation with overlap, revocation, JWKS.
- Token verification adversarial suite (alg none, HS* confusion, header versus key alg, kid, expiry, nbf, aud, iss, typ, revocation, session, account and org state, epoch).
- Argon2id passwords, lockout, TOTP and recovery codes, refresh rotation with reuse detection, sessions, recovery and invitation, service identities with two-secret rotation.
- Organizations, groups, lifecycle; authorization (RBAC, ABAC, ReBAC tuples, policies with versioning, guardrails, delegation, cache with invalidation, simulate, explain).
- Approvals workflow with dedicated tests (strict payload shapes, self-approval refused, distinct approvers, expiry, denial recorded as security events).
- OAuth 2.0 and OIDC provider: code with PKCE S256 only, exact redirect matching (CRLF and non-ASCII refused), single-use codes with replay revoking the grant, client credentials, refresh, revoke, introspect, userinfo, discovery, at_hash, constant-work client authentication.
- OIDC relying-party federation (state, nonce, PKCE, algorithm allowlist, SSRF-hardened transport, JIT provisioning, opt-in linking, RFC 9207 issuer check) with a simulated IdP in `tests/support/idp.py`.
- SCIM 2.0 subset (Users, Groups, filters, PATCH, ETags, If-Match, bound provisioning credentials).
- HTTP server: framework-free `App.handle`, routing with 120 routes, strict JSON and form parsing, per-class per-client rate limits, structured redacted logs, W3C trace context, Prometheus metrics by route template, security headers, graceful drain. Tested in-process (`tests/test_api.py`, 67 tests), by a matrix generated from the router over 10 actors (`tests/test_api_matrix.py`, 793 cases) and over real sockets (`tests/test_server_socket.py`, 28 tests: body limits, smuggling shapes, slow clients, load shedding, Expect 100-continue, forwarded-for trust, graceful shutdown).
- CLI (`identity-core`: serve, migrate, keygen, check-config, org create/list, keys, audit-verify, prune, backup, restore) with 13 tests; secrets only via environment, file or stdin.
- Python client (`client.py`): https or loopback only, redirects never followed, transparent refresh, bounded GET retries; tested against a live loopback server (16 tests).
- Property-based fuzzing (`tests/test_fuzz.py`): token parsing and mutation, algorithm confusion, JSON loader, SCIM filters, redirect and scope parsers, arbitrary HTTP requests, arbitrary bodies to every authenticated JSON route, token and authorize endpoints. Default 150 examples per property, set with `IDENTITY_FUZZ_EXAMPLES`; only 40 per property were run in the last full run.
- Defects found and fixed with regression tests: non-string credentials raised TypeError; service secret MAC over the wrong input; Unicode digits crashed the expression lexer; resource depth dropped an ancestor deny; redirect URI with CRLF accepted; unknown-client path did less work than known-client; denial events lost on rollback; GET audit/verify returned 500 (wrong field name); organization bootstrap with a rejected administrator left a half-created organization (now one transaction, in both the CLI and the operator route); server software name advertised in a Server header.

## Partial
- Fuzzers have only been run at a small example budget; no long run has been done. No coverage-guided fuzzing.
- Test helper edge: one test stub server prints a harmless connection reset to stderr.

## Not started
Coverage and branch coverage measurement (target 85 percent or more, report the real figure), bandit, pip-audit, ruff and mypy runs with fixes or justifications, benchmarks under `bench/`, lockfile, Dockerfile, compose, CI workflow, docs set (README is a stub; ARCHITECTURE, SECURITY and threat model, DEPLOYMENT, SCIM, OAuth, API reference, LIMITATIONS, operations including backup and restore), ADRs under `docs/adr/` (db.py refers to `0002-sqlite-persistence.md`), licence and dependency inventory, `tools/` measurement script, DOSSIER.md.

## Next steps in order
1. `coverage run -m pytest` with branch coverage; report the real figure; add tests for the gaps.
2. bandit, ruff, mypy; fix or justify each finding (ruff S105 false positives are expected). pip-audit if the network permits.
3. A longer fuzz run (`IDENTITY_FUZZ_EXAMPLES=5000`), recorded with its duration.
4. Benchmarks under `bench/` (login, token verify, authz check cached and uncached, HTTP round trip), reported as measured with hardware noted.
5. Lockfile, Dockerfile, compose, CI.
6. Docs set, ADRs, licence and dependency inventory, tools/ measurement script, DOSSIER.md; rewrite this file with final measured numbers.

## Run
```
python3 -m venv .venv && . .venv/bin/activate
pip install -e . pytest pytest-cov hypothesis coverage bandit ruff mypy
IDENTITY_FUZZ_EXAMPLES=40 python -m pytest
./tools/check_hygiene.sh
identity-core keygen   # then export IDENTITY_CORE_MASTER_KEY and IDENTITY_CORE_OPERATOR_TOKEN
identity-core serve
```
