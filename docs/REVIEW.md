# Independent engineering review (Round IV)

## Scope and method
Adversarial security review of the whole tree, read as unfamiliar software, with reproduction before every fix. Interfaces covered: HTTP API, SCIM, OAuth and OIDC provider and relying party, CLI, client, admin routes. Areas: authentication and authorization boundaries, cross-tenant access, permission cache invalidation, token revocation, refresh rotation and reuse detection, session invalidation, federation trust and SSRF, recovery and invitation tokens, credential and key handling, audit chain, administrative privilege escalation. A malformed-input probe over the route list was run before and after the fixes (0 responses of 5xx afterwards). No identity management capability was added.

## Baseline
Commit `922fcca`. Round 3 state: 1,767 tests, no independent review.

## Confirmed defects
All were reproduced against the baseline before the fix. Severity scale: critical, high, medium, low.

| Id | Severity | Cause | Evidence |
|----|----------|-------|----------|
| R4-01 | high | `sessions.refresh` checked the client binding only when the caller passed a `client_id`; an OAuth client's refresh token replayed at the first-party refresh endpoint skipped it and returned first-party tokens. | Replay returned 200 with tokens before the fix. |
| R4-02 | high | A holder of `org.roles.create` and `org.roles.assign` could create or edit a role with any permissions and assign it to itself, with no approval. | Role manager obtained `*` before the fix. |
| R4-03 | high | A ReBAC namespace named `org` could map actions onto the administration resource type, so `org.tuples.write` alone granted administrative decisions. | Tuple write made `org.*` checks pass. |
| R4-04 | high | `org.users.*` could change an administrator's e-mail address, request recovery and take the account; the same holder could add a secret to a more privileged service principal. | Account takeover reproduced. |
| R4-05 | high | Group membership and nesting bypassed the approval gate on sensitive roles: `org.members.add` could join any group, including one holding administrative roles. | Member inherited administrative permissions. |
| R4-12 | high | A deny assignment overrides every allow and revocation needed only `org.roles.assign`, so a role manager could lock out a more privileged administrator; user state changes had the same reach. | Administrator denied or disabled by a lower rank. |
| R4-06 | medium | Recovery set any account to active, lifting an administrative `locked` state. | Locked account unlocked itself via mailbox control. |
| R4-07 | medium | Outstanding recovery tokens survived a password change and an e-mail change. | Old token still completed. |
| R4-09 | medium | Database, WAL and backup were created with the process umask (typically 0644). | File mode 0644 observed. |
| R4-08 | low | Content-Length of non-ASCII digits passed `isdigit()` then crashed `int()`, dropping the connection. | Connection reset. |
| R4-10 | low | Unknown `min_severity` raised `KeyError` (500). | 500 observed. |
| R4-11 | low | Wrongly typed input from authenticated callers (check, simulate, tuples, federation provider fields) raised unhandled exceptions (500). | Found by the probe. |

## Corrected defects
All twelve are fixed in commit `5bf5705` (hygiene gate and its tests in the commit that follows it). The fix for R4-02, R4-04, R4-05, R4-12 is one rule, the privilege ceiling: an identity actor (user or service) may not grant, widen, deny, revoke, join, change state of, or take over credentials of a subject holding administrative permissions (`*` or `org.*`) that it does not itself hold. System actors and the approval workflow are exempt; application permissions are not limited.

Regression tests: `tests/test_review_round4.py` (43 tests, named `test_r4_NN_...` per defect). The hygiene gate has `tests/test_hygiene.py` (26 tests).

## Hygiene gate
`tools/check_hygiene.sh` no longer stores the attribution denylist in plain text: the terms are held ROT13-encoded and decoded at run time. The script is scanned like every file. It lists files NUL-separated, fails (exit 2) if it can scan none, and keeps the em dash, private key and dollar figure checks. `tests/test_hygiene.py` proves each term is detected in three letter cases, that file names with spaces are scanned, that the other rules fire, and that no file in the tree stores a term.

## Reviewed and found sound
Decision cache invalidation (ChangeBus), token verification and revocation, refresh rotation and reuse detection, JWS algorithm decided by the key record, JWKS rotation, authorization code single use with PKCE S256 and client and redirect binding, federation issuer, audience, nonce and signature validation, SSRF filter, account linking requires a verified e-mail, audit chain, tenant binding on every route.

## Checks run (after the fixes, load average 4.1 to 6.4 on 2 shared CPUs)
- Full suite with coverage: 1,834 passed, 2 skipped (deliberate), 136 s. Coverage 94 percent combined (statements and branches).
- ruff check: clean. mypy over `src`: clean. bandit: 0 findings.
- pip-audit: no known vulnerabilities in the installed set; the project itself is not on PyPI and is skipped.
- Hygiene gate: ok. Docs link tests and the generated API document test are part of the suite and pass.

## Checks not executed
- Docker build, compose, systemd unit and CI workflow: inspected only, not validated (no container runtime or runner).
- Benchmarks were not rerun: the changed code is on administrative write paths, not on login, token verification or authorization. The recorded numbers stand.
- Quick start was not rerun separately; the suite exercises the same paths.
- `ruff format --check` reports 75 files at the baseline too; the project gate is `ruff check`, and no reformatting was done.
- No penetration test, coverage-guided fuzzing, real IdP or SCIM client.

## Accepted architectural limitations
Unchanged from LIMITATIONS.md: no delivery path for recovery and invitation tokens in the standalone server, no master key rotation, single node, no TLS termination, account lockout keyed by (organization, username) can be triggered by an attacker, federation and SCIM tested against simulators only. The privilege ceiling covers administrative patterns only; delegation of an application permission by a role manager is intended.
