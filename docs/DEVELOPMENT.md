# Development

## Environment

Python 3.13 (the code uses 3.13 typing and library behaviour; `requires-python = ">=3.13"`). Runtime dependencies are `argon2-cffi` and `cryptography`; everything else is development tooling.

```
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.lock && pip install --no-deps -e .
```

## Layout

```
src/identity_core/
  core.py            composition root (wires every service)
  config.py          Settings, validation, environment and file loading
  db.py, migrations/ SQLite, transactions, ordered migrations
  vault.py           HKDF subkeys, HMAC, AES-GCM sealing
  crypto/            jws.py (JWS/JWK glue), keyring.py (signing key lifecycle)
  authn/             passwords, throttle, login, mfa/totp, tokens, oauth, federation, recovery
  authz/             engine, reader, cache, repo, policy, expr, rebac, patterns
  identity/          orgs, principals, groups, sessions
  admin/             approvals, provisioning (SCIM)
  server/            http (sockets), app (dispatch), framework (types, router, limits, logs), routes_*.py
  cli.py, client.py  command line; Python client
tests/               26 files; tests/support has the in-process HTTP client and the simulated IdP
bench/               bench_identity.py and recorded results
tools/               measure.py, gen_api_doc.py, gen_sbom.py, check_hygiene.sh
docs/                this documentation; docs/adr/ decision records
```

## The checks (run all before committing)

```
ruff check .                              # E, F, W, B, S, UP, I
mypy src                                  # strict-ish, no errors allowed
bandit -r src -q                          # no unsuppressed findings
python tools/gen_api_doc.py --check       # docs/API.md matches the router
python tools/gen_sbom.py --check          # SBOM, DEPENDENCIES.md, lock files match the environment
./tools/check_hygiene.sh                  # repository hygiene rules
python -m pytest                          # default fuzz budget: 150 examples per property
coverage run -m pytest && coverage report # line and branch coverage
```

`IDENTITY_FUZZ_EXAMPLES=40` gives a quick run; `=5000` a long fuzz run.

## Conventions that matter

- **Every state-changing path is one transaction** that also records its audit entry, its security event where relevant, and its `ChangeBus.record(...)` for cache invalidation. If you add a write that can change an authorization decision and forget the change record, `tests/test_authz_cache.py` is the net that should catch it, not a guarantee.
- **Never raise inside a transaction for an outcome that must be recorded** (failed login, denied approval): record, commit, then raise. See `authn/login.py`.
- **Tenant isolation**: every query on tenant data filters by `org_id`; a foreign id is `NotFound`, never `PermissionDenied` (do not reveal existence). New routes need the permission check (`ctx.require(...)`) and appear automatically in `tests/test_api_matrix.py`, which generates negative-authorization cases from the router.
- **Time** comes from `core.clock`, never `time.time()`, so tests can control it.
- **SQL**: bound parameters only. If a fragment must be interpolated it is a constant or an allowlisted name, with `# noqa: S608  # nosec B608` and the reason on the same line.
- **No em dashes, no dollar figures, no tool attribution** in any file (`tools/check_hygiene.sh`).
- **Do not claim what is not measured**: update `docs/TESTING.md`, `docs/BENCHMARKS.md` and `DOSSIER.md` from tool output (`tools/measure.py`, `coverage`, `bench/bench_identity.py`).

## Adding a route

Add the handler in `server/routes_admin.py` (or `routes_public.py`, `routes_scim.py`) with `@R.add(method, path, auth=..., limit=..., body=...)`; call `ctx.require("org.thing.verb")` for tenant routes; use `ctx.only(...)` and `ctx.field(...)` for strict input; use `ctx.org` and `ctx.actor`. Then `python tools/gen_api_doc.py` and run the tests (the matrix picks the route up).

## Adding a migration

Create `migrations/000N_name.sql` (next number, contiguous, no `;` inside string literals). Never edit an applied migration (its checksum is verified). Update `docs/DATA_MODEL.md`.

## Releasing

There is no release process yet: the version is `0.1.0` and nothing has been published. See [CHANGELOG.md](../CHANGELOG.md).
