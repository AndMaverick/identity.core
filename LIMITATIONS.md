# Known limitations and remaining work

Round 4: the privilege ceiling (docs/REVIEW.md) protects subjects holding administrative permissions (`*`, `org.*`); a holder of a narrower application permission can still delegate it, by design. Benchmarks and the quick start were not rerun after round 4.

Stated plainly so a reviewer does not have to find them. Items are grouped by what they affect.

## Not verified (unmeasured or untested)

- **No independent security review, penetration test, or third-party interoperability test.** The OIDC federation was tested against a simulator written for the tests (`tests/support/idp.py`), never a real provider; SCIM was tested against the test-suite's own HTTP client, never Okta, Entra ID or another real SCIM client.
- **Container image, compose file, systemd unit and CI workflow have not been executed.** No container daemon or CI runner was available where the software was developed. The commands in them were run individually by hand where possible; the files as written are untested.
- **No long-duration soak, memory-growth, or crash-recovery-under-load test.** Backup and restore are tested; kill -9 during write load is not.
- **Benchmarks were taken on a shared two-vCPU virtual machine with other jobs running** (load average recorded in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)). They show orders of magnitude and relative cost, not capacity planning figures. No benchmark was run with a large data set (millions of principals, tuples or audit rows).
- **No coverage-guided fuzzing**; the fuzzers are property-based with random generation.
- Windows is untested (the single-writer lock uses `fcntl`; without it the lock is skipped).

## Architecture limits (by design for this release)

- **Single process, single node.** One SQLite database, one writer process (enforced by a file lock). No clustering, no replication, no horizontal scaling. The decision cache, rate limiter and in-memory metrics are per process.
- **Database throughput is bounded by one serialized connection.** Under HTTP load the server saturates well below what the authorization engine itself can do (see benchmarks).
- **No TLS.** Terminate TLS in front of the server.
- **Python `http.server`** with a thread per connection; adequate for the measured load, not hardened for hostile high-volume traffic. A reverse proxy should enforce connection and request-rate limits as well.
- **No login, consent, account management or recovery UI.** The OAuth authorize endpoint expects an already authenticated bearer session.
- **Mail is not sent, and the standalone server has no delivery path.** Recovery and invitation tokens are written to an encrypted outbox table (`notifications`). Handing them to a delivery worker is the library call `core.outbox.drain()`; no HTTP route or CLI command exposes it (the CLI cannot open the database while `serve` holds the single-writer lock). Recovery and invitation therefore work end to end only when identity.core is embedded as a library by an integrator that drains the outbox; with `identity-core serve` alone, the tokens are generated and sealed but never delivered. This is the most significant functional gap of the release and the first item of remaining work.
- **`OrgService.reparent` and the organization `attrs` are library-only**: no HTTP route or CLI command moves an organization.
- **No master key rotation.** Changing the master key invalidates all sealed data and stored secret hashes.

## Protocol gaps

- OAuth: no implicit, password, device or token-exchange grants; no dynamic client registration; `prompt`, `max_age`, `acr_values`, request objects are ignored; no consent record; no DPoP or mTLS; no refresh scope narrowing; no back-channel logout.
- Federation: OIDC only (no SAML); endpoints are configured explicitly, no discovery-document fetch; no logout propagation.
- SCIM: no bulk, no sort, no `attributes`/`excludedAttributes` projection, no `changePassword`; filter operators limited to `eq ne co sw pr` with `and`; no enterprise user extension; PATCH paths limited to the implemented attribute set.
- WebAuthn/passkeys, SMS or push MFA, adaptive or risk-based authentication, password breach-list checks beyond a small built-in common-password list: not implemented.

## Behaviour a reviewer might challenge

- Account lockout is keyed by (organization, username), so it can be triggered by an attacker (denial of service against a known name). The per-client rate limit bounds the rate per address only.
- Introspection by a confidential client reveals any active token of the same organization, not only tokens issued to that client.
- Service identities may request any well-formed scope; scopes narrow, they never grant.
- Data retention: only sessions are pruned automatically. `security_events`, `revoked_tokens`, expired codes, challenges and federation states accumulate; audit entries are never deleted (deletion would break the chain). A deleted account is tombstoned, not erased, so audit references stay valid.
- Audit chain integrity depends on the master key: a holder of the key can rewrite history undetectably. Tail truncation is only detectable with an externally recorded checkpoint.
- Rate limit buckets are per client address as seen by the server; behind a proxy without `trust_forwarded_for` every client shares the proxy's bucket.
- Errors for rate limiting and lockout (`429`, `Retry-After`) are visible to the caller by design.

## Engineering debt

- Two test helper stubs print a connection-reset traceback to stderr during the suite (harmless; the tests pass).
- 15 `# type: ignore` comments remain in `src/` (listed in [SECURITY.md](SECURITY.md)).
- `server/routes_admin.py` is a long file (about 700 lines) that would be split by area in a later round.
- Branch coverage is measured at the figure in [docs/TESTING.md](docs/TESTING.md); the uncovered branches are listed by `coverage report -m` and are mostly defensive guards, argument-validation edges and error paths of rarely used routes.
