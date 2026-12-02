# identity.core

Identity, authentication and authorization platform for multi-tenant software: organizations, users and service identities, password and MFA login, sessions and refresh tokens, an OAuth 2.0 / OpenID Connect provider, OIDC federation to external identity providers, SCIM 2.0 provisioning, and a policy engine that combines roles, attribute conditions and relationship tuples under deny-overrides semantics. One Python 3.13 process, one SQLite database, two runtime dependencies (`cryptography`, `argon2-cffi`).

Proprietary to AndMaverick LLC; all rights reserved ([LICENSE](LICENSE), [NOTICE.md](NOTICE.md)). **Newly developed software with no production use and no independent security review.** Read [LIMITATIONS.md](LIMITATIONS.md) before relying on it.

## What it does

- **Authentication**: Argon2id passwords with progressive lockout, TOTP and recovery codes, rotating refresh tokens with reuse detection, sessions, account recovery and invitation, service identities with two-secret rotation. Tokens are ES256 or EdDSA JWTs verified against server state.
- **Authorization**: RBAC with nested groups and resource hierarchy, ABAC conditions in a non-`eval` expression language, ReBAC tuples (Zanzibar-style), delegation, versioned policies with guardrails inherited from parent organizations, precise decision caching with consistency tokens, `simulate` and `explain`, separation-of-duties approvals for sensitive changes.
- **Protocols**: OAuth 2.0 authorization code with mandatory PKCE, client credentials, refresh, revocation, introspection, discovery, JWKS, ID tokens; OIDC relying party federation with SSRF-hardened transport; SCIM 2.0 Users and Groups.
- **Operations**: 120-route HTTP API, CLI, Python client, structured logs, Prometheus metrics, graceful drain, online backup, tamper-evident audit chain, signing key rotation without downtime.

## Quick start

```
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r requirements.lock && pip install --no-deps -e .
identity-core keygen          # then export IDENTITY_CORE_MASTER_KEY and IDENTITY_CORE_OPERATOR_TOKEN
identity-core serve
```

Full walkthrough: [docs/QUICKSTART.md](docs/QUICKSTART.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | Install, configure, first organization, first request, Python client |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, request, login and authorization flows, cache design (with diagrams) |
| [docs/PROTOCOLS.md](docs/PROTOCOLS.md) | OAuth/OIDC provider, federation and SCIM: what is implemented and how it was verified |
| [docs/API.md](docs/API.md) | Conventions, examples, generated table of all 120 routes, client and CLI |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Tables, conventions, retention |
| [SECURITY.md](SECURITY.md) | Threat model, controls with evidence, cryptography inventory, residual risks |
| [LIMITATIONS.md](LIMITATIONS.md) | What is not done, not verified, or deliberately out of scope |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Configuration, monitoring, keys, backup and restore, upgrades, incident playbooks |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Container, systemd, reverse proxy, first-day checklist |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Symptoms, causes, fixes |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Layout, checks, conventions |
| [docs/TESTING.md](docs/TESTING.md) | Test strategy, measured results, coverage, fuzzing, static analysis |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Measured performance, hardware and load, how to reproduce |
| [docs/adr/](docs/adr/README.md) | Architecture decision records |
| [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md), `sbom.cdx.json` | Dependency licences, CycloneDX software bill of materials |
| [DOSSIER.md](DOSSIER.md) | Technical dossier: measurements, history, defects found, verification performed |
| [docs/EVOLUTION.md](docs/EVOLUTION.md) | Defect and correction index with commits and tests, design changes, open problems, reproduction |
| [CHANGELOG.md](CHANGELOG.md), [STATUS.md](STATUS.md) | History and current state |

## Verify it yourself

```
pip install -r requirements-dev.lock && pip install --no-deps -e .
python -m pytest                                   # whole suite, default fuzz budget
coverage run -m pytest && coverage report          # line and branch coverage
ruff check . && mypy src && bandit -r src -q       # static checks
python bench/bench_identity.py                     # benchmarks (about 1.5 minutes)
python tools/measure.py --tests                    # size and count measurements
```

The figures quoted in this repository come from those commands; see [docs/TESTING.md](docs/TESTING.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for the numbers and the conditions.
