# Testing

Everything on this page was measured in this working tree (Python 3.13, 2 vCPU shared machine, see [BENCHMARKS.md](BENCHMARKS.md) for the hardware). Figures that were not measured are stated as such.

## Results

| Item | Result |
|---|---|
| Tests collected | 1,767 (`python tools/measure.py --tests`) |
| Final full run (default fuzz budget, 150 examples per property, all documents present) | 1,765 passed, 2 skipped, 61 s |
| Coverage run (made before the last two documents existed, so 2 document-link tests were deselected) | 1,763 passed, 2 skipped, 2 deselected, 70 s |
| Long fuzz run (`IDENTITY_FUZZ_EXAMPLES=5000`, the 16 tests in `tests/test_fuzz.py`) | 16 passed in 97.66 s, run once |
| Statement coverage | 95.60 percent (7,428 statements, 327 missed) |
| Branch coverage | 89.22 percent (2,524 branches, 272 missed, 250 partial) |
| Combined (coverage.py total, statements and branches) | 93.98 percent |
| ruff (E, F, W, B, S, UP, I) over `src`, `tests`, `bench`, `tools` | no findings |
| mypy over `src` (52 files) | no issues |
| bandit over `src` | 0 findings with suppressions honoured; 15 (10 low, 5 medium, 0 high) with `--ignore-nosec`, each suppressed individually with a written reason at the site (`grep -rn nosec src`) |
| `type: ignore` in `src` | 15, each with a comment |
| `pip-audit` | no known vulnerabilities in the locked dependency set at the time of the run (needs network access to the advisory service; re-run before relying on it) |
| `tools/check_hygiene.sh` | passes (no em dashes, no attribution terms, no key material, no dollar figures) |

The two skipped tests are deliberate: the generated route matrix skips two destructive session routes that are covered by dedicated tests.

Coverage is a measure of which lines and branches ran, not of whether the assertions are strong. A line can run without its outcome being checked.

## Reproduce

```
. .venv/bin/activate
python -m pytest                                    # default: 150 examples per fuzz property
IDENTITY_FUZZ_EXAMPLES=5000 python -m pytest tests/test_fuzz.py    # long fuzz run
coverage run --branch --source=src/identity_core -m pytest -q
coverage report -m
coverage json -o cov.json && python tools/measure.py --coverage cov.json
ruff check src tests bench tools
mypy src
bandit -q -r src
./tools/check_hygiene.sh
python tools/gen_api_doc.py --check
python tools/gen_sbom.py --check
```

Weak Argon2id parameters are used in tests for speed (`allow_weak_password_params`); the benchmark uses production parameters. One test stub server may print a harmless "connection reset by peer" traceback to stderr during the socket tests; it does not fail anything.

## Strategy

| Layer | Files | Purpose |
|---|---|---|
| Vectors | `test_vectors.py` | JWS, JWK, HKDF, HMAC, AES-GCM, TOTP against published RFC vectors |
| Persistence and audit | `test_db.py`, `test_vault_audit.py` | Migrations and checksums, single-writer lock, backup and restore, audit chain tamper detection |
| Tokens and keys | `test_tokens_keys.py` | Adversarial verification: `alg: none`, HS/RS confusion, header versus key algorithm, `kid`, `exp`, `nbf`, `aud`, `iss`, `typ`, revocation, session and account state, epoch |
| Authentication | `test_authn.py` | Passwords, lockout, TOTP, recovery codes, refresh rotation and reuse, sessions, recovery, invitations, service secrets |
| Authorization | `test_authz_engine.py`, `test_authz_cache.py`, `test_expr.py`, `test_simulate_ops.py`, `test_approvals.py`, `test_org_hierarchy.py` | RBAC, ABAC language, ReBAC, delegation, guardrails, deny precedence, cache invalidation (cached and uncached evaluators must agree under random change sequences), simulate, approvals, org tree |
| Protocols | `test_oauth.py`, `test_oauth_lifecycle.py`, `test_federation.py`, `test_scim.py`, `test_scim_http.py` | OAuth and OIDC provider, relying-party federation against a simulated IdP, SCIM, end to end over HTTP |
| HTTP surface | `test_api.py`, `test_api_matrix.py`, `test_server_socket.py` | In-process routes, a matrix generated from the router (every route against 10 actors, 793 cases) checking that unauthorised actors are refused, real sockets (body limits, request smuggling shapes, slow clients, load shedding, `Expect: 100-continue`, forwarded-for trust, graceful shutdown, keep-alive latency) |
| Clients and tools | `test_client.py`, `test_cli.py`, `test_config.py` | Python client (refresh, bounded retries, redirects refused), CLI, settings validation |
| Fuzzing | `test_fuzz.py` | Property-based (hypothesis): token parsing and mutation, algorithm confusion, JSON loader, SCIM filters, redirect and scope parsers, arbitrary HTTP requests, arbitrary bodies to every authenticated JSON route, token and authorize endpoints; the invariant is "no 5xx, no crash, no information leak" |
| Documentation | `test_docs.py` | API table in sync with the router, no em dashes, links resolve, documents named in the README exist |

Tests per file (collected, counting parametrised cases): `test_api_matrix` 793, `test_oauth` 164, `test_federation` 123, `test_expr` 108, `test_authz_engine` 73, `test_scim` 69, `test_api` 68, `test_authn` 65, `test_approvals` 47, `test_tokens_keys` 42, `test_vectors` 32, `test_server_socket` 29, `test_authz_cache` 20, `test_config` 21, `test_client` 16, `test_fuzz` 16, `test_scim_http` 16, `test_cli` 13, `test_simulate_ops` 13, `test_vault_audit` 11, `test_oauth_lifecycle` 10, `test_db` 9, `test_docs` 5, `test_org_hierarchy` 4.

## Tenant isolation and authorization checks

The properties that matter most are tested by construction, not by sampling:

- The route matrix is generated from the router, so a new route without a matching authorization class cannot be added without the matrix exercising it. Each route is called by actors of the wrong class, the wrong tenant, an expired or revoked token, a suspended principal and no credential.
- Cross-tenant tests (`test_api.py`, `test_scim_http.py`, `test_oauth_lifecycle.py`) create two organizations and assert that identifiers from one are indistinguishable from "not found" in the other.
- `test_authz_cache.py` runs random mutation sequences and asserts that the cached and uncached evaluators return the same decision after every step, and that an explicit deny holds at every instant under membership churn.

## Fuzzing

Fuzzers use hypothesis with a per-property example budget from `IDENTITY_FUZZ_EXAMPLES` (default 150). The default budget is used in every full run. One run at 5,000 examples per property passed (97.66 s). This is random property testing; it is not coverage-guided (no AFL, libFuzzer or atheris run), and it was not run for hours or days.

## Coverage by module

Source: `coverage json` from the final full run. Empty `__init__.py` files are omitted.

| Module | Statements | Missed | Branches | Missed | Line % | Branch % |
|---|---:|---:|---:|---:|---:|---:|
| __init__.py | 1 | 0 | 0 | 0 | 100.0 | 100.0 |
| admin/approvals.py | 145 | 0 | 60 | 0 | 100.0 | 100.0 |
| admin/provisioning.py | 491 | 11 | 212 | 15 | 97.8 | 92.9 |
| audit.py | 81 | 2 | 24 | 2 | 97.5 | 91.7 |
| authn/federation.py | 417 | 14 | 166 | 6 | 96.6 | 96.4 |
| authn/login.py | 138 | 5 | 40 | 5 | 96.4 | 87.5 |
| authn/mfa.py | 118 | 11 | 40 | 10 | 90.7 | 75.0 |
| authn/oauth.py | 295 | 2 | 122 | 2 | 99.3 | 98.4 |
| authn/passwords.py | 63 | 2 | 14 | 2 | 96.8 | 85.7 |
| authn/recovery.py | 116 | 4 | 28 | 4 | 96.6 | 85.7 |
| authn/throttle.py | 29 | 0 | 6 | 0 | 100.0 | 100.0 |
| authn/tokens.py | 134 | 5 | 40 | 8 | 96.3 | 80.0 |
| authn/totp.py | 46 | 5 | 14 | 5 | 89.1 | 64.3 |
| authz/cache.py | 75 | 4 | 24 | 2 | 94.7 | 91.7 |
| authz/engine.py | 305 | 9 | 112 | 4 | 97.0 | 96.4 |
| authz/expr.py | 389 | 10 | 208 | 11 | 97.4 | 94.7 |
| authz/patterns.py | 72 | 1 | 40 | 1 | 98.6 | 97.5 |
| authz/policy.py | 186 | 15 | 84 | 11 | 91.9 | 86.9 |
| authz/reader.py | 151 | 5 | 66 | 7 | 96.7 | 89.4 |
| authz/rebac.py | 248 | 22 | 140 | 17 | 91.1 | 87.9 |
| authz/repo.py | 474 | 29 | 194 | 30 | 93.9 | 84.5 |
| changes.py | 53 | 4 | 8 | 1 | 92.5 | 87.5 |
| cli.py | 263 | 16 | 44 | 6 | 93.9 | 86.4 |
| client.py | 200 | 7 | 56 | 5 | 96.5 | 91.1 |
| clock.py | 22 | 0 | 0 | 0 | 100.0 | 100.0 |
| config.py | 111 | 0 | 40 | 0 | 100.0 | 100.0 |
| core.py | 78 | 4 | 6 | 1 | 94.9 | 83.3 |
| crypto/jws.py | 213 | 23 | 108 | 24 | 89.2 | 77.8 |
| crypto/keyring.py | 133 | 4 | 42 | 4 | 97.0 | 90.5 |
| db.py | 197 | 9 | 42 | 5 | 95.4 | 88.1 |
| errors.py | 61 | 0 | 4 | 0 | 100.0 | 100.0 |
| events.py | 40 | 5 | 8 | 3 | 87.5 | 62.5 |
| identity/groups.py | 150 | 14 | 54 | 16 | 90.7 | 70.4 |
| identity/orgs.py | 116 | 5 | 50 | 7 | 95.7 | 86.0 |
| identity/principals.py | 231 | 15 | 84 | 14 | 93.5 | 83.3 |
| identity/sessions.py | 133 | 1 | 34 | 3 | 99.2 | 91.2 |
| metrics.py | 60 | 0 | 24 | 0 | 100.0 | 100.0 |
| server/app.py | 254 | 5 | 92 | 5 | 98.0 | 94.6 |
| server/framework.py | 189 | 12 | 54 | 11 | 93.7 | 79.6 |
| server/http.py | 158 | 14 | 40 | 6 | 91.1 | 85.0 |
| server/routes.py | 2 | 0 | 0 | 0 | 100.0 | 100.0 |
| server/routes_admin.py | 468 | 22 | 32 | 9 | 95.3 | 71.9 |
| server/routes_public.py | 122 | 4 | 24 | 5 | 96.7 | 79.2 |
| server/routes_scim.py | 77 | 2 | 10 | 2 | 97.4 | 80.0 |
| util.py | 74 | 2 | 26 | 2 | 97.3 | 92.3 |
| vault.py | 49 | 3 | 8 | 1 | 93.9 | 87.5 |

What the uncovered lines are: defensive guards that cannot be reached through the public interface without breaking an internal invariant (82 lines are excluded from the denominator: 13 `pragma: no cover` markers at operating-system failure sites such as `OSError` on `setsockopt`, plus the patterns `if TYPE_CHECKING:`, `raise NotImplementedError` and lines ending in `...` from `pyproject.toml`), error branches of rarely used routes, and some TOTP, JWS and group-membership edge conditions. The lowest modules are `events.py` (87.5 percent of lines, 62.5 percent of branches), `authn/totp.py` (89.1, 64.3), `crypto/jws.py` (89.2, 77.8) and `identity/groups.py` (90.7, 70.4). No coverage threshold is enforced in CI beyond the figure being reported.

## Not done

- Independent review, penetration testing, coverage-guided fuzzing, formal verification, mutation testing.
- Interoperability testing against third-party identity providers, relying parties or SCIM clients; the federation tests use a simulated IdP written for this repository, so they show consistency with the specification as read, not with any product.
- Load or soak tests beyond the benchmark runs; no multi-hour run.
- The Dockerfile, compose file, systemd unit and CI workflow have not been executed (no container runtime or CI runner was available).
