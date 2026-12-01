# Operations

Runbooks for the running service. Deployment is in [DEPLOYMENT.md](DEPLOYMENT.md); symptoms and fixes in [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

## Configuration

Settings come from defaults, then an optional `--config file.toml|.json`, then `IDENTITY_CORE_<NAME>` environment variables (highest priority). Unknown keys are an error. `identity-core check-config` prints the effective values (secrets masked) and exits non-zero if invalid. Defaults that matter:

| Setting | Default | Notes |
|---|---|---|
| `db_path` | `identity-core.db` | Directory is created. The file lock `<db>.lock` sits beside it. |
| `synchronous` | `FULL` | `NORMAL` trades durability of the last commits on power loss for speed; `FULL` fsyncs every commit. |
| `issuer` | `http://127.0.0.1:8443` | Must be the public URL clients use; https enables HSTS. Tokens carry it and verification requires it. |
| `audience` | `identity.core` | Audience of access tokens. |
| `signing_alg` | `ES256` | or `EdDSA`. |
| `access_ttl` / `refresh_ttl` | 600 s / 14 days | `access_ttl` at most 3600. |
| `session_idle` / `session_absolute` | 8 h / 7 days | |
| `password_time_cost`, `password_memory_kib`, `password_parallelism` | 3, 65536, 4 | Floors: memory 19 MiB, time 2. |
| `lockout_max_failures`, `lockout_base_seconds`, `lockout_max_seconds` | 5, 30, 3600 | Doubling backoff. |
| `rate_limit_per_minute`, `auth_rate_limit_per_minute` | 600, 30 | Per client address and class. |
| `max_body_bytes`, `request_timeout` | 262144, 15 s | |
| `trust_forwarded_for` | false | Only behind a proxy that overwrites `X-Forwarded-For`. |
| `metrics_public` | false | When false, `/metrics` needs the operator token. |
| `shutdown_grace_seconds` | 10 | |

Secrets: `IDENTITY_CORE_MASTER_KEY` (32 bytes, base64url) and `IDENTITY_CORE_OPERATOR_TOKEN` (at least 32 characters) are required to serve.

## Health, readiness, metrics, logs

- `GET /healthz` is liveness. `GET /readyz` returns 200 only when the core is up, the database answers and a signing key exists; it returns 503 while draining.
- `GET /metrics` (Prometheus text). Series: `identity_http_requests_total{route,method,status}`, `identity_http_request_seconds` (histogram), `identity_http_in_flight`, `identity_login_total{result}`, `identity_token_rejected_total`, `identity_refresh_reuse_total`, `identity_rate_limited_total`, `identity_authz_decisions_total{decision,reason}`, `identity_authz_cache_total{result}`, `identity_authz_eval_seconds`, `identity_security_events_total{kind,severity}`, `identity_federation_total`, `identity_unhandled_errors_total`. Routes are labelled by template, never by raw path.
- Logs are one JSON object per line on stdout: `ts, level, event, request_id, trace_id, span_id, method, route, status, duration_ms, ip, bytes`. Keys that look like secrets are redacted. Incoming W3C `traceparent` is continued.
- Alert candidates (suggested, not shipped): `identity_security_events_total{severity="critical"}` increasing (refresh reuse, authorization code reuse, cross-tenant attempts, key revocation, audit tamper), `identity_unhandled_errors_total` increasing, `/readyz` failing, sustained `identity_rate_limited_total`.

## CLI versus a running server

The database has a single-writer lock. Every CLI command that opens the database (`migrate`, `org create`, `org list`, `keys`, `audit-verify`, `prune`) **fails with "database ... is open in another process" while `serve` is running**; verified by running them against a live server. Use them on a stopped instance, or use the HTTP equivalents while serving: `/v1/operator/orgs`, `/v1/operator/keys`, `/v1/operator/housekeeping/prune` (operator token) and `/v1/orgs/{org}/audit/verify` (tenant administrator). `backup` is the exception: it reads through SQLite's backup API and works against a running server. `restore` requires the server to be stopped.

## Signing keys

States: pending (published in JWKS, not signing) -> active -> retired (verify-only until `verify_until`) -> expired; `revoked` is immediate and terminal.

```
# CLI (server stopped) or the same operations under /v1/operator/keys while it runs
identity-core keys list
identity-core keys stage [--alg ES256|EdDSA]      # publish the next key so relying parties can cache it first
identity-core keys rotate [--overlap-seconds N]   # activate the staged key; the old one keeps verifying for the overlap
identity-core keys revoke --kid KID               # compromise: effective at once, a replacement is activated
```

The overlap must cover `access_ttl + clock_leeway` (enforced). Rotation through the HTTP routes needs no restart or downtime. Federation-style consumers fetch `/.well-known/jwks.json` (cached five minutes), so stage a key at least that long before activating it.

## Backup and restore

```
identity-core backup /backups/identity-$(date +%F).db       # online, consistent (SQLite backup API); works while the server runs; mode 0600; integrity-checked
identity-core restore /backups/identity-2026-12-01.db       # server MUST be stopped; refuses a failing, non-identity or newer-schema backup
identity-core restore SRC --force                           # replace an existing database; the previous file is kept beside it unless --discard-previous
```

A backup is useless without the master key and exposes sealed secrets to anyone who also has the key: store the key separately from backups. After a restore, tokens issued after the backup time were lost with the data they referenced; sessions created since are gone and users sign in again. Test a restore periodically; `tests/test_cli.py` covers the round trip, including that the audit chain verifies afterwards.

## Audit verification

```
identity-core audit-verify                         # all organizations; exit 1 if any chain is broken
identity-core audit-verify --org acme --expect-head HEAD --expect-count N
```

Record `head` and `count` outside the database periodically (for example in your log system); supplying them later detects truncation of the tail, which the chain alone cannot.

## Housekeeping

`identity-core prune` (or `POST /v1/operator/housekeeping/prune`) expires stale sessions; schedule it (for example hourly). Other tables are not pruned automatically ([LIMITATIONS.md](../LIMITATIONS.md)); `PRAGMA wal_checkpoint` happens on clean close.

## Upgrades

`identity-core migrate` applies new migrations (and is also applied on start). A database newer than the software, or a modified applied migration, stops startup with a clear error: roll the software forward, not the database back. Take a backup before upgrading. There is no downgrade path.

## Capacity guidance (from measurements, not guarantees)

Each concurrent login needs 64 MiB for Argon2id and about 0.25 s of CPU (see [BENCHMARKS.md](BENCHMARKS.md)); bound it with `auth_rate_limit_per_minute` and the proxy's connection limits. Authorization and token checks are sub-millisecond in-process and are limited by the single database connection and the Python interpreter; the benchmarks give the measured HTTP throughput on a two-vCPU machine.

## Incident playbooks

- **Suspected signing key compromise**: `keys revoke --kid`; all tokens signed by it are rejected at once; users sign in again. Rotate the master key only by migrating to a new deployment (there is no in-place procedure).
- **Suspected master key leak**: treat as full compromise of sealed data: issue a new deployment with a new master key, reset every password, re-enrol MFA, re-register federation secrets and clients. Existing databases cannot be re-keyed in place.
- **Compromised user**: `POST /v1/orgs/{org}/users/{id}/state` to `suspended` (bumps the token epoch: every access and refresh token dies), `sessions/kill-all`, then investigate with `/events` and `/audit`.
- **Compromised service secret**: add the second secret, switch the service, revoke the old one (`DELETE .../secrets/{secret_id}`).
- **Refresh token reuse alert** (`refresh_reuse`, critical): the family is already revoked; contact the user, check the source address in the event.
- **Cross-tenant attempt alert**: someone presented an identifier from another organization; review `GET /v1/orgs/{org}/events?kind=cross_tenant_attempt`.
