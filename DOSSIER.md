# Technical dossier: identity.core

Status: newly developed, proprietary, no production use, no external users, no deployment history. Snapshot of the working tree after the third development round. Every figure below was measured in this tree with the commands named in [docs/TESTING.md](docs/TESTING.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md); anything not measured says so.

## 1. Purpose and operational use cases

identity.core is a multi-tenant identity, authentication and authorization service delivered as one Python process with one SQLite database. It is intended to be run as an internal identity provider and policy decision point for an organisation's own applications, or embedded as a library.

Implemented use cases (each exercised by tests):

- Tenant (organization) hierarchy up to depth 8, with guardrail policies inherited from parent organizations.
- Users, groups, service identities, sessions; Argon2id passwords, lockout, TOTP and recovery codes, account recovery and invitations (tokens go to an encrypted outbox; see Limitations).
- Short-lived signed access tokens (ES256 or EdDSA) with stateful checks, rotating refresh tokens with reuse detection, key rotation and JWKS.
- Authorization decisions by RBAC, ABAC (a small non-`eval` expression language) and ReBAC (relationship tuples), with deny-overrides and default deny, delegation, versioned policies, a decision cache with precise invalidation, `simulate` and `explain`, and an approvals workflow with separation of duties.
- OAuth 2.0 and OpenID Connect provider (authorization code with PKCE S256, client credentials, refresh, revoke, introspect, userinfo, discovery).
- OpenID Connect relying-party federation with just-in-time provisioning and opt-in linking.
- SCIM 2.0 subset for provisioning from an external system.
- A tamper-evident per-organization audit chain.

Not a use case of this release: consumer login UI, SAML, WebAuthn, clustering, hosting as an internet-facing service without a TLS-terminating proxy. See [LIMITATIONS.md](LIMITATIONS.md).

## 2. Languages and components

Python 3.13 only (standard library `http.server`, `sqlite3`, `hmac`, `secrets`, `ipaddress`, `tomllib`), plus the `cryptography` and `argon2-cffi` packages. SQL (SQLite dialect) in four checksummed migrations. Shell and YAML in packaging (`Dockerfile`, `docker-compose.yml`, CI workflow, systemd unit, `tools/check_hygiene.sh`). Diagrams are Mermaid in the documents.

Components, with the architecture in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): persistence (`db.py`, `migrations`), crypto (`crypto/`: master key and HKDF, sealing, JWS and key ring), identity (`identity/`: organizations, principals, groups, sessions, provisioning), authentication (`authn/`: passwords, lockout, MFA, tokens, recovery), authorization (`authz/`: engine, expression language, ReBAC, policies, cache, simulate, approvals), protocol modules (`oauth.py`, `federation.py`, `scim.py`), the HTTP layer (`server/`: framework, routes, limits, metrics, logging, server), the CLI, the Python client, audit and events.

## 3. Size

Measured with `python tools/measure.py` (physical lines include blanks and comments; "code lines" excludes blank lines and comment-only lines). Parsed with `ast` for the counts.

| | Files | Lines | Code lines | Classes | Functions and methods |
|---|---:|---:|---:|---:|---:|
| Application (`src/identity_core`) | 52 | 10,035 | 8,414 | 115 | 733 |
| Tests (`tests`) | 30 | 8,395 | 6,663 | 20 | 741 |
| Benchmarks (`bench`) | 2 | 414 | 343 | 1 | 23 |
| Tools (`tools`) | 3 | 291 | 238 | 0 | 16 |

The application has 120 HTTP routes and four migrations. Test lines are measured separately from application lines, as required; the tests are about 84 percent of the application's physical line count.

## 4. Testing: methodology and results

Methodology is in [docs/TESTING.md](docs/TESTING.md): published-vector tests for cryptography, an adversarial token-verification suite, per-module tests, protocol tests against a simulated IdP, a negative-authorization matrix generated from the router (every route against 10 actors, 793 cases), real-socket tests, and property-based fuzzers.

| Item | Result |
|---|---|
| Tests collected | 1,767 |
| Final full run, default fuzz budget (150 examples per property), all documents present | 1,765 passed, 2 skipped (deliberate), 61 s |
| Coverage run (made before the last two documents existed, so 2 document-link tests were deselected) | 1,763 passed, 2 skipped, 2 deselected, 70 s |
| Long fuzz run, 5,000 examples per property | 16 of 16 passed, 97.66 s, run once |
| ruff (E, F, W, B, S, UP, I), mypy | 0 findings, 0 errors over 52 source files |
| bandit | 0 findings with suppressions; 15 low or medium findings without them, each suppressed at its site with a reason |

The final regression run is recorded in [STATUS.md](STATUS.md).

## 5. Coverage

Measured with coverage.py with branch coverage over `src/identity_core`: statements 95.60 percent (7,428; 327 missed), branches 89.22 percent (2,524; 272 missed), combined 93.98 percent. Per-module table in [docs/TESTING.md](docs/TESTING.md). The lowest modules are `events.py`, `authn/totp.py`, `crypto/jws.py` and `identity/groups.py`. Coverage shows that code ran, not that assertions are strong; mutation testing was not done.

## 6. Benchmarks and hardware

Two recorded runs of `bench/bench_identity.py`, rendered in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) with the raw data in `bench/results.json` and `bench/results_run2.json`. Hardware: shared virtual machine, Intel Xeon 2.30 GHz, 2 vCPU, 8 GiB, Linux 6.18, Python 3.13.18; four other builders ran on the same machine, so the load average was 3.4 to 7.7 during the runs. Argon2id at production parameters (64 MiB, t=3, p=4). File database, WAL, `synchronous=FULL`.

Headline medians: Argon2id verify 260 ms (run 1) and 361 ms (run 2); full login 315 ms and 322 ms; access token verification 0.12 ms; authorization check 0.14 ms uncached and 0.004 ms on a cache hit; policy evaluation 0.07 ms (1 statement) to 1.5 ms (500 statements); HTTP round trip 0.17 ms (`/healthz`) to about 0.5 ms (authenticated); sustained authenticated HTTP throughput roughly 900 to 2,100 requests per second with the load generator on the same two CPUs; HTTP login about 3 to 5 per second. Not measured: large data sets, memory use, long runs, crash recovery time, other hardware.

## 7. Defects discovered and corrected

All were found by the developers' own tests, probes, fuzzers or tools, and each has a regression test. None was found by an external party. They are recorded in the commit history (section 12).

Round 1 and 2 (security and correctness):

1. Non-string credentials (numbers, lists, null) raised `TypeError` in authentication instead of a refusal.
2. The service-secret MAC was computed over the wrong input.
3. Unicode decimal digits crashed the policy expression lexer.
4. Resource hierarchy depth handling dropped an ancestor's explicit deny.
5. An OAuth redirect URI containing CR or LF was accepted.
6. The unknown-client path in OAuth did less work than the known-client path (timing difference).
7. Denial events (`admin_denied`) were lost when the surrounding transaction rolled back.
8. `GET audit/verify` returned 500 (wrong field name).
9. Organization bootstrap with a rejected administrator left a half-created organization; now one transaction in both the CLI and the operator route.
10. The server advertised its software name in a `Server` header.
11. OAuth token request `client_id` mismatch handling, the `at_hash` for EdDSA ID tokens, nondeterministic vote order in approvals, and approval payload shapes not strictly validated (commit subjects `1af68d1`, `cb35d20`).

Round 3:

12. Every HTTP response on a keep-alive connection was delayed about 44 ms by Nagle's algorithm interacting with delayed ACK (found by the benchmark; fixed with `TCP_NODELAY`, regression test).
13. Latent `None` dereferences on rows assumed present and `assert` statements used as runtime checks (which vanish under `python -O`) were replaced by explicit checks or typed accessors; 98 type suppressions were removed by a typed request context. These were found by mypy and bandit; no exploit path was demonstrated for them.

Round 4 (independent review, docs/REVIEW.md, commit 5bf5705): 12 defects, 6 high, 3 medium, 3 low, all fixed with regression tests.
14. R4-01 client refresh token replay at the first-party endpoint. 15. R4-02, R4-04, R4-05, R4-12 administrative privilege escalation and lockout through role, e-mail, secret, group and state changes (privilege ceiling). 16. R4-03 ReBAC namespace `org`. 17. R4-06, R4-07 recovery lifting a lock and surviving a password or e-mail change. 18. R4-09 database and backup file permissions. 19. R4-08, R4-10, R4-11 malformed input producing 5xx or a dropped connection.
After round 4: 1,834 tests passed and 2 skipped, coverage 94 percent combined, source 10,169 lines, tests 8,897 lines in 32 files; ruff, mypy, bandit clean; pip-audit no known vulnerabilities. Benchmarks not rerun (hot paths unchanged).

Round 3 verification of OAuth lifecycle, SCIM over HTTP, organization hierarchy, cross-tenant access and the simulate operations (43 new tests across those areas) **found no new authentication, authorization or tenant-isolation defect.** That is a statement about what those tests could reach, not proof of absence.

## 8. Security verification performed

See [SECURITY.md](SECURITY.md) for the threat model and control-to-test mapping. Performed: the test strategy above, static analysis (bandit, ruff `S` rules, mypy), `pip-audit` on the dependency set (no known vulnerabilities at the time of the run; it requires network access to the advisory service and must be re-run), a hygiene gate for secrets and attribution, and a timing-equalisation test for unknown principals and clients.

Not performed: independent code review, penetration test, coverage-guided fuzzing, formal verification, side-channel analysis beyond the timing test, interoperability tests with real identity providers or SCIM clients, tests of the container image or CI workflow. This repository must not be described as security audited.

## 9. Dependencies and licences

Runtime: argon2-cffi 25.1.0 (MIT), argon2-cffi-bindings 26.2.0 (MIT), cffi 2.1.1 (MIT-0), cryptography 50.0.2 (Apache-2.0 OR BSD-3-Clause), pycparser 3.12 (BSD-3-Clause), typing-extensions 4.16.0 (PSF-2.0). The tool set used for development (not shipped) is listed with licences in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md); the SBOM is `sbom.cdx.json` (CycloneDX 1.5) and the pins are `requirements.lock` and `requirements-dev.lock`, all produced by `tools/gen_sbom.py`. Licences are as declared in package metadata; this is an inventory, not legal advice. identity.core itself is proprietary ([LICENSE](LICENSE), [NOTICE.md](NOTICE.md)).

## 10. Limitations and remaining work

Full list in [LIMITATIONS.md](LIMITATIONS.md). The ones that matter most:

- Recovery and invitation tokens are written to an encrypted outbox, but the standalone server has no delivery path (library call `core.outbox.drain()` only). Not built.
- Single process, single node; no TLS (use a proxy); no login or consent UI; no master key rotation.
- Dockerfile, compose file, systemd unit and CI workflow were written and reviewed but never executed.
- Federation and SCIM were tested only against simulators written for the test suite.
- No soak, crash-under-load, or large-data tests; no coverage-guided fuzzing.

## 11. Development provenance

This software was developed for and is owned by AndMaverick LLC, in three rounds. All commits are authored as AndMaverick and carry the commit date 2026-12-01. There is no earlier history, no prior release, no deployment and no customer or user. Third-party code is limited to the dependencies in section 9. No history was rewritten.

## 12. Engineering history (git log, all authored by AndMaverick)

| Round | Commits | Content |
|---|---|---|
| 1 | `35a20e9`, `791f638`, `e74100c` | Foundation (persistence, key vault, JWS, audit chain, identity and authn), authorization engine, OAuth/OIDC provider (committed untested) |
| 2 | `1af68d1` to `cc6dd73` (15 commits) | OAuth tests and fixes, approvals tests and fixes, federation, SCIM, HTTP server, route matrix, socket tests, CLI, client, fuzzers |
| 3 | `28df048`, `8c47d8e`, `876f0c5`, `4dfcaaf`, `79e93d7`, `f392358`, then the final commit | Static-analysis closure, typed context, SCIM/hierarchy/lifecycle tests, benchmarks and the keep-alive fix, packaging, documentation set, ADRs (written retrospectively and marked so), this dossier |

`git log` is the authoritative record; the hashes above are from it.

## 13. Evolution index and upgrade verification

[docs/EVOLUTION.md](docs/EVOLUTION.md) indexes the documented defects with their fixing commits, source files and regression tests, lists the design changes visible in `git log`, the subsystems that combine several concerns, the open engineering problems kept on purpose, and the reproduction commands. Two items from the final pass of Round 5 are recorded there with their results: a database written by the code of commit `2a813c1` (schema version 3) was opened by the current code (schema version 4) and kept working, and the Round IV refresh-token replay (R4-01) was reproduced on that old code and refused on the same data by the current code (`tests/test_upgrade_from_history.py`, 1 test, passed). `pip-audit` on `requirements.lock` was run once more: no known vulnerabilities found. The full suite, coverage and benchmarks were not rerun.
