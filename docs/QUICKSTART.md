# Quick start

Five minutes from a clean checkout to a signed-in request. Every command below was run as written (Linux, Python 3.13) while preparing this document; output is abbreviated.

## 1. Install

```
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r requirements.lock
pip install --no-deps -e .
identity-core version
```

(`pip install -e .` also works; the lock file pins the versions the tests were run with. For development add `requirements-dev.lock`, see [DEVELOPMENT.md](DEVELOPMENT.md).)

## 2. Configure

Secrets come only from the environment (or a protected config file), never from command-line arguments.

```
identity-core keygen > keys.json          # new master key and operator token; keep this file secret
export IDENTITY_CORE_MASTER_KEY=$(python3 -c "import json;print(json.load(open('keys.json'))['IDENTITY_CORE_MASTER_KEY'])")
export IDENTITY_CORE_OPERATOR_TOKEN=$(python3 -c "import json;print(json.load(open('keys.json'))['IDENTITY_CORE_OPERATOR_TOKEN'])")
export IDENTITY_CORE_DB_PATH=$PWD/identity.db
export IDENTITY_CORE_ISSUER=http://127.0.0.1:8443   # use the public https URL in real deployments
identity-core check-config                          # prints the effective settings with secrets masked; exit 0 when valid
identity-core migrate                               # creates the database, applies migrations, runs an integrity check
```

## 3. Create an organization and its administrator

```
printf 'correct-horse-battery-9X\n' | identity-core org create --slug acme --name Acme \
    --admin-username root --admin-email root@acme.test --password-stdin
```

The organization, its seed roles and the administrator are created in one transaction.

## 4. Run and use it

```
identity-core serve &
curl -s localhost:8443/readyz
# {"status":"ready","checks":{"core":true,"database":true,"signing_key":true}}

TOKEN=$(curl -s -X POST localhost:8443/v1/auth/login -H 'content-type: application/json' \
  -d '{"org":"acme","username":"root","password":"correct-horse-battery-9X"}' | python3 -c "import json,sys;print(json.load(sys.stdin)['access_token'])")
curl -s localhost:8443/v1/me -H "Authorization: Bearer $TOKEN"
curl -s localhost:8443/.well-known/jwks.json
curl -s localhost:8443/metrics -H "Authorization: Bearer $IDENTITY_CORE_OPERATOR_TOKEN" | head
```

Stop it with SIGTERM or Ctrl-C: readiness fails, in-flight requests finish (up to `shutdown_grace_seconds`), then it exits.

## 5. Next

- Create users, groups, roles, policies: [API.md](API.md) (tenant administration routes) or the Python client (`identity_core.client.Client`).
- Ask authorization questions: `POST /v1/orgs/{org}/authz/check`.
- Production: put TLS in front, set `issuer` to the https URL, read [DEPLOYMENT.md](DEPLOYMENT.md) and [OPERATIONS.md](OPERATIONS.md).
- Using the Python client:

```python
from identity_core.client import Client
c = Client("http://127.0.0.1:8443")           # https or loopback only
c.login("acme", "root", "correct-horse-battery-9X")
role = c.create_role("doc-reader", ["doc.read"])
bob = c.create_user("bob", "another-strong-pass-1", email="bob@acme.test")
c.assign_role(bob["id"], role["id"])
print(c.allowed("doc.read", "doc:1", subject=bob["id"]))   # True
```
