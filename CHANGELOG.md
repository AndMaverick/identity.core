# Changelog

All dates are the dates of the commits in this repository's history (`git log`). Nothing has been released or deployed; `0.1.0` is the version in `pyproject.toml`.

## Round 5 (history index, upgrade check)

Added
- `docs/EVOLUTION.md`, `tests/test_upgrade_from_history.py` and `tests/support/upgrade_phase.py` (database created by commit `2a813c1` opened by the current code). No application code changed.

## Round 4 (independent security review)

Fixed (details and evidence: docs/REVIEW.md)
- Client refresh tokens could be replayed at the first-party refresh endpoint (client binding was only checked when a client id was passed).
- Privilege ceiling for identity actors: role creation and edit, role assignment, deny and revoke, group membership and nesting, e-mail and secret changes, and state changes can no longer reach subjects with administrative permissions the actor does not hold.
- `org` is a reserved ReBAC namespace.
- Recovery issues tokens only for active accounts, activates only pending ones, and is cancelled by a password or e-mail change.
- Database, WAL and backup files are created private.
- Malformed input (non-ASCII digits in Content-Length, unknown min_severity, wrongly typed bodies and provider fields) returns client errors, not 500.

Changed
- `tools/check_hygiene.sh` keeps its denylist ROT13-encoded, scans NUL-safe file lists and fails if it scans nothing.

Added
- `tests/test_review_round4.py` (43 tests), `tests/test_hygiene.py` (26 tests), `docs/REVIEW.md`.

## Round 3 (completion): measurement, hardening, documentation

Fixed
- Every keep-alive response was delayed by about 40 ms (44 ms measured) because headers and body were sent as two writes with Nagle's algorithm enabled; `TCP_NODELAY` is now set on accepted connections. Regression test `test_keep_alive_requests_are_not_delayed_by_nagle_and_delayed_ack`. Median HTTP round trip: 44 ms before, 0.17 to 0.5 ms after (see docs/BENCHMARKS.md).
- Latent `None` dereferences made explicit (session row lookup in token verification, provisioning credential row, service secret row); `assert` statements in request handling replaced by explicit invariant checks that survive `python -O`.

Changed
- `Ctx.org` and `Ctx.actor` replace 98 `# type: ignore` comments in the route modules; the whole of `src/` is clean under `mypy` and `ruff`; bandit reports nothing unsuppressed and every suppression carries its reason on the line.
- Typed `Tx.agg`/`Database.agg` for rows that must exist.

Added
- Tests: SCIM end to end over HTTP (`tests/test_scim_http.py`), OAuth lifecycle and cross-tenant behaviour (`tests/test_oauth_lifecycle.py`), organization hierarchy and reparenting (`tests/test_org_hierarchy.py`), documentation consistency (`tests/test_docs.py`).
- `bench/bench_identity.py` (reproducible benchmarks, production Argon2id parameters), `tools/measure.py`, `tools/gen_api_doc.py`, `tools/gen_sbom.py`.
- Documentation set, ADRs, SBOM (CycloneDX 1.5), dependency licence inventory, lock files, Dockerfile, compose file, systemd unit, CI workflow (the packaging files are untested, see LIMITATIONS).

## Round 2 (HTTP, federation, SCIM, CLI, client, fuzzing)

Commits `ee1d86b` to `cc6dd73`: HTTP server with 120 routes, rate limiting, metrics, logs and graceful drain; OAuth revoke and introspect; negative-authorization matrix; real-socket tests; Python client; CLI; property-based fuzzers; SCIM 2.0; OIDC relying party federation. Defects found and fixed in this round are listed in [STATUS.md](STATUS.md) and [DOSSIER.md](DOSSIER.md).

## Round 1 (foundation, authorization, OAuth provider)

Commits `35a20e9` to `1af68d1`: SQLite persistence with migrations, key vault, JWS and key ring, audit chain, identity and authentication services, authorization engine (RBAC, hierarchy, ABAC, ReBAC, delegation, policy versioning, cache), OAuth 2.0 / OIDC provider, approvals.
