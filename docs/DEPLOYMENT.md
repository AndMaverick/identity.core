# Deployment

identity.core is one process and one database file. A deployment is: the process, a persistent volume for the database, a TLS-terminating reverse proxy, secrets, and backups.

## Topology

```mermaid
flowchart LR
  Internet --> P[Reverse proxy: TLS, connection and rate limits]
  P -->|http, loopback or private network| S[identity-core serve :8443]
  S --> V[(Volume: identity-core.db, -wal, -shm, .lock)]
  S -.->|HTTPS egress only to registered IdPs| X[Federated IdPs]
  M[Prometheus] -->|operator token| S
  B[Backup job] -->|identity-core backup| V
```

Run exactly one instance per database. A second process on the same file is refused by the lock; there is no failover mode.

## Requirements

- Python 3.13 (or the container image), CPU with Argon2 memory available: plan 64 MiB per concurrent login plus about 100 MB base.
- A TLS-terminating proxy. Set `IDENTITY_CORE_ISSUER` to the public https URL; the proxy forwards to the service. If the proxy overwrites `X-Forwarded-For`, set `IDENTITY_CORE_TRUST_FORWARDED_FOR=true` so rate limits and logs see client addresses (otherwise leave it false).
- Persistent storage on a local filesystem that supports POSIX locks and fsync (not a network filesystem). Back up the directory with `identity-core backup`, not by copying a live file.
- Egress to federated identity providers only if you use federation; the service refuses private and loopback destinations.

## Container

```
docker build -t identity-core:0.1.0 .
identity-core keygen > identity.env.json   # then write identity.env as KEY=value lines (see below)
docker compose up -d
```

`identity.env`:
```
IDENTITY_CORE_MASTER_KEY=...
IDENTITY_CORE_OPERATOR_TOKEN=...
```
Create the first organization against the volume before exposing the service (the CLI needs the database lock, so run it with the service stopped, or call `POST /v1/operator/orgs` with the operator token once it is up):

```
docker compose run --rm --no-deps -T identity-core org create --slug acme --name Acme --admin-username root --password-stdin < pw.txt
```

The image runs as uid 10001 with a read-only root filesystem (the compose file mounts a tmpfs on `/tmp`), listens on 0.0.0.0:8443 inside the container, stores data in the `/data` volume and has a `HEALTHCHECK` on `/healthz`. Publish the port to the proxy only (`127.0.0.1:8443:8443` in the compose file).

### Status of the container packaging

**The Dockerfile, `docker-compose.yml`, systemd unit and CI workflow were written and reviewed but never built or run**: no container daemon or CI runner was available in the environment where the software was developed. The application commands they invoke (`pip install` from the lock file, `identity-core serve`, the health URL) were each run manually (see [QUICKSTART.md](QUICKSTART.md)). Expect to fix small packaging errors on first build, and record the result in [CHANGELOG.md](../CHANGELOG.md).

## Bare metal or VM (systemd)

```
python3.13 -m venv /opt/identity-core/venv
/opt/identity-core/venv/bin/pip install -r requirements.lock
/opt/identity-core/venv/bin/pip install --no-deps .
useradd --system --home /var/lib/identity-core identity
install -d -o identity -g identity -m 700 /etc/identity-core
# /etc/identity-core/identity.env (mode 600): IDENTITY_CORE_MASTER_KEY=..., IDENTITY_CORE_OPERATOR_TOKEN=..., IDENTITY_CORE_ISSUER=https://id.example.com
install -m 644 deploy/identity-core.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now identity-core
```

`deploy/config.example.toml` shows a settings file for non-secret values.

## Reverse proxy checklist

TLS 1.2+ only, HSTS is sent by the service when `issuer` is https; forward `Host`, overwrite `X-Forwarded-For`; limit request body size to at most `max_body_bytes`; do not cache responses (the service sends `Cache-Control: no-store`; the JWKS and discovery documents are cacheable for five minutes); pass `traceparent`; restrict `/metrics` and `/v1/operator/*` to your management network in addition to their credentials; apply connection and request-rate limits (the in-process limiter is per address and per process).

## First-day checklist

1. `identity-core check-config` exits 0 and `warnings` is empty.
2. `/readyz` returns 200 through the proxy.
3. Create the first organization; sign in; fetch `/.well-known/openid-configuration` and confirm `issuer` is the public https URL.
4. Take a backup; restore it into a scratch directory; run `audit-verify` against the restored copy.
5. Store `keys.json`/`identity.env` in your secret manager and remove the local copies.
6. Schedule: `prune` hourly (HTTP route or CLI on a stopped instance), `backup` daily, `audit-verify` with a recorded head weekly.
7. Wire alerts ([OPERATIONS.md](OPERATIONS.md)).
