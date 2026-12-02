# Evolution: defects, corrections, design changes and open problems

This document is an index into the repository's history. Every commit hash below is in `git log` of this repository and was checked with `git show --stat` or `git log -S`. Where a documented defect could not be tied to a commit, that is said. Nothing here is measured against outside products. Sources: [REVIEW.md](REVIEW.md), [../DOSSIER.md](../DOSSIER.md), [../CHANGELOG.md](../CHANGELOG.md), [../LIMITATIONS.md](../LIMITATIONS.md).

History is short: 24 commits, all dated 2026-12-01 or 2026-12-02. For most defects the history reads "module added in one commit, tests and the fix in the next", so the introduction commit of a defect is usually the commit that added the module. Ids of the form R4-nn are the review's own ([REVIEW.md](REVIEW.md)). Ids of the form D<n> are the item numbers in [../DOSSIER.md](../DOSSIER.md) section 7, so they can be cross-checked.

## 1. Defect and correction index

Test names are in `tests/` (file given). "Fix" is the commit whose diff contains the source change.

### 1.1 The strongest twelve

| # | Id | Symptom | Root cause | Fix | Source | Regression tests | Why this is hard |
|---|---|---|---|---|---|---|---|
| 1 | R4-01 | A refresh token issued to an OAuth client, replayed at the first-party refresh endpoint, returned first-party (unrestricted) tokens. | `SessionService.rotate_refresh` compared the client binding only when the caller named a client (`client_id is not None and ...`). | `5bf5705` | `identity/sessions.py` | `test_r4_01_client_refresh_token_cannot_be_used_at_the_first_party_endpoint`, `test_r4_01_first_party_refresh_token_still_works_and_is_refused_at_the_client_endpoint` (`test_review_round4.py`); `test_database_from_an_earlier_commit_opens_migrates_and_keeps_working` (`test_upgrade_from_history.py`, reproduces it on code from `2a813c1`) | Security, protocol binding. The check was correct for every caller that supplied the parameter, so tests written from the caller's side passed. The fix makes the binding symmetric: the stored `client_id` must equal the presented one, `NULL` included. |
| 2 | R4-02, R4-04, R4-05, R4-12 | A holder of narrow administration permissions could mint a role with `*` and assign it to itself; change an administrator's e-mail and take the account through recovery; add a secret to a more privileged service; join a group carrying administrative roles; deny or disable an administrator. | The approval gate looked only at the `sensitive` flag the role creator chose and only at direct assignment. Other routes to the same power (role edit, group membership and nesting, e-mail, secrets, deny assignments, state changes) were unguarded. | `5bf5705` | `authz/repo.py` (`assert_may_grant`, `assert_not_above`, `actor_covers`, `role_patterns`), `identity/groups.py`, `identity/principals.py` | `test_r4_02_*` (4), `test_r4_04_*` (2), `test_r4_05_*` (3), `test_r4_12_*` (3) in `test_review_round4.py` | Security, authorization composition. Four reports with one cause: privilege is reachable by composing individually permitted operations. The rule is a ceiling on what an identity may hand out or act on, with system actors and executed approvals exempt, and it must treat group inheritance, future-dated and scoped assignments, and wildcards correctly. |
| 3 | R4-03 | A ReBAC namespace named `org` could map actions onto the administration resource type, so tuple-writing rights alone produced administrative decisions. | Namespace names were validated against `group` only; the engine consulted the namespace for resource type `org`, which every administration check uses. | `5bf5705` | `authz/rebac.py` (`RESERVED_TYPES`, `compile_namespace`), `authz/engine.py` (`Evaluator.evaluate`) | `test_r4_03_rebac_cannot_define_the_administration_resource_type`, `test_r4_03_ordinary_namespaces_are_unaffected` | Security, policy language reaching the control plane. Fixed in two places: refuse the definition, and never consult a namespace for `org` at evaluation, so a namespace stored before the fix is inert. |
| 4 | R4-06, R4-07 | Recovery lifted an administrative `locked` state; outstanding recovery tokens survived a password change and an e-mail change. | Recovery treated `locked` and `suspended` as recoverable; no code cancelled outstanding `recovery_requests` rows when the credential or e-mail changed. | `5bf5705` | `authn/recovery.py`, `identity/principals.py` (`_cancel_recovery`, `set_password`, update path) | `test_r4_06_*`, `test_r4_07_*` (3) | State-machine integrity. A token is a capability granted before a later state change; every later change that should void it has to do so. |
| 5 | D12 | Every keep-alive response was delayed about 44 ms. | Headers and body were written as two small sends; Nagle's algorithm held the second until the client's delayed ACK. Found by the benchmark, not by a test. | `876f0c5` | `server/http.py` (`_Handler.setup`, `TCP_NODELAY`) | `test_keep_alive_requests_are_not_delayed_by_nagle_and_delayed_ack` (`test_server_socket.py`) | Protocol framing and timing. Correct output, wrong latency, visible only as a latency distribution over many sequential requests on one connection. Median round trip 44 ms before, 0.17 to 0.5 ms after ([BENCHMARKS.md](BENCHMARKS.md)). |
| 6 | D7 | `admin_denied` security events were lost when an approval vote was denied. | The denial was raised inside `with core.db.tx()`, which rolled back the event written a line earlier. | `cb35d20` | `admin/approvals.py` (`ApprovalService.decide`) | `test_approver_must_hold_the_approval_permission_and_denial_is_reported`, `test_self_approval_attempt_is_recorded_as_a_security_event` (`test_approvals.py`) | Transactional integrity. The failure and its evidence are the same control flow. The fix records the event, commits, then raises. |
| 7 | D11 | Vote order in an approval was not deterministic. | Votes were read `ORDER BY ts` alone, which leaves the order of equal timestamps unspecified. | `cb35d20` | `admin/approvals.py` (`_public`: `ORDER BY ts, rowid`) | `test_one_rejection_ends_the_request_and_later_votes_fail` asserts vote order (`test_approvals.py`); no test isolates the timestamp tie | Replay determinism. The result shown to approvers must be reproducible from the stored rows. |
| 8 | D11 | The ID token `at_hash` was wrong for EdDSA. | The hash was precomputed with SHA-256 by the OAuth service for every key type; OpenID registers SHA-512 for Ed25519. | `1af68d1` | `authn/tokens.py` (`issue_id_token`), `authn/oauth.py` | `test_id_token_at_hash_uses_sha512_half_for_eddsa_per_openid_eddsa_registration`, `test_at_hash_binds_the_id_token_to_its_access_token` (`test_oauth.py`) | Protocol correctness. The hash depends on the algorithm of the key chosen at signing time, so the hash and the signature must come from one key resolution (`keyring.signing_key()`). |
| 9 | D6 | Unknown OAuth clients were rejected faster than known clients with a wrong secret. | The keyed secret comparison ran only when the client existed. | `1af68d1` | `authn/oauth.py` (`OAuthService._auth_client`, `_dummy_mac`) | `test_unknown_client_and_wrong_secret_do_the_same_keyed_work`, `test_secret_comparison_goes_through_the_constant_time_helper` (`test_oauth.py`) | Side channel. The test counts keyed work rather than measuring wall time, which is what makes it deterministic. |
| 10 | D5 | A redirect URI containing CR or LF (and other control characters, spaces, unencoded non-ASCII, out-of-range ports) was accepted at client registration. | `_redirect_ok` parsed with `urlsplit` and checked scheme and fragment only. | `1af68d1` | `authn/oauth.py` (`_redirect_ok`) | `test_unsafe_redirect_uris_are_refused_at_registration` (`test_oauth.py`) | Injection into a `Location` header. |
| 11 | D9 | A rejected administrator in organization bootstrap left a half-created organization. | The operator route created the organization, the administrator and the role assignment without an enclosing transaction. | `0e59393` | `server/routes_admin.py` (operator organization create) | `test_failed_admin_bootstrap_leaves_no_half_created_organization` (`test_api.py`) | Crash and failure recovery: partial state after a rejected second step. |
| 12 | R4-09 | Database, WAL and backup files were created with the process umask (observed 0644). | The database, its WAL and the backup target were created by `sqlite3.connect` under the process umask. | `5bf5705` | `db.py` (`create_private_file`, `Database.__init__`, `Database.backup`), `cli.py` (`cmd_backup`) | `test_r4_09_database_and_backup_files_are_created_private`, `test_r4_09_backup_is_never_readable_by_others_even_before_the_final_chmod` | Confidentiality across a time window. Narrowing the mode afterwards leaves a readable interval, so the file is created 0600 before any data is written. |

Recurrence worth noting: R4-08 (below) is the same root cause class as the expression-lexer defect already documented in Round 1 (`str.isdigit()` accepts Unicode digits that `int()` rejects; the regression note is at `tests/test_expr.py:142`). The Round IV diff fixed five more call sites (`server/http.py` twice, `server/framework.py` `Ctx.limit`, `server/routes_admin.py` `policies_get` and `audit_query`).

### 1.2 Other verified defects

| Id | Symptom | Root cause | Fix | Source | Regression test |
|---|---|---|---|---|---|
| R4-08 | Content-Length of non-ASCII digits dropped the connection. | `isdigit()` accepted them, `int()` raised. | `5bf5705` | `server/http.py`, `server/framework.py`, `server/routes_admin.py` | `test_r4_08_non_ascii_digits_in_content_length_are_a_400` |
| R4-10 | Unknown `min_severity` returned 500. | `KeyError` on a dict lookup. | `5bf5705` | `events.py` (`SecurityEvents.query`) | `test_r4_10_unknown_min_severity_is_a_validation_error` |
| R4-11 | Wrongly typed bodies (check, simulate, tuples, federation provider fields) returned 500. | Missing type checks on authenticated input, found by a probe over the route list. | `5bf5705` | `authz/engine.py`, `authz/repo.py`, `authn/federation.py`, `server/routes_admin.py` | `test_r4_11_malformed_input_is_a_client_error_not_a_crash`, `test_r4_11_federation_provider_fields_are_type_checked` |
| D11 | OAuth token request with a body `client_id` differing from the authenticated client was not refused. | The body value was ignored or overrode the authenticated one. | `1af68d1` | `authn/oauth.py` (`OAuthService.token`) | `test_basic_and_body_client_ids_must_agree` |
| D11 | Approval payloads were checked for key presence only; `required` approvals was unbounded. | Validation by key set. | `cb35d20` | `admin/approvals.py` (`_SHAPES`, `_validate_payload`, `request`) | `test_malformed_requests_are_rejected_before_anything_is_stored`, `test_cannot_request_fewer_approvals_than_the_org_minimum` |
| D10 | The `Server` header advertised the software. | `version_string` override. | `7e3c553` | `server/http.py` (`send_response`) | `test_basic_requests_and_keep_alive_reuse_one_connection` (`test_server_socket.py`) and `test_every_response_carries_security_headers_request_id_and_trace_context` (`test_api.py`) assert the header is absent |
| D13 | Latent `None` dereferences and `assert` used as runtime checks. | Found by mypy and bandit; no exploit demonstrated. | `28df048` (16 `assert` lines removed from `src` in that diff) | `authn/tokens.py`, `identity/sessions.py`, `server/framework.py` and others | Covered by the existing suite; no dedicated test |
| D13 | 98 `# type: ignore` comments in route modules. | Untyped request context. | `8c47d8e` (98 removed, 0 added in `src`) | `server/framework.py` (`Ctx.org`, `Ctx.actor`), `server/routes_admin.py` | Static (mypy, ruff) |

### 1.3 Documented in DOSSIER.md, not tied to a commit

These are listed in [../DOSSIER.md](../DOSSIER.md) section 7 but the history cannot show their fix, so they are not claimed here as verified corrections: non-string credentials raising `TypeError` in authentication; the service-secret MAC computed over the wrong input; Unicode decimal digits crashing the expression lexer; resource hierarchy dropping an ancestor's explicit deny. They were fixed before or within the commits that introduced the modules (`35a20e9`, `791f638`). Tests that now cover them exist (`test_expr.py::test_parser_survives_arbitrary_bytes`, `test_authz_engine.py::test_explicit_deny_at_ancestor_beats_allow_at_descendant`, `test_tokens_keys.py::test_non_string_token_rejected`), but whether each failed before a fix was not verified.

`GET audit/verify` returning 500 is named in the subject of `edc11d1`, but that commit's diff contains only `tests/test_api_matrix.py`. The route's history is `ee1d86b` then `8c47d8e`. The fix cannot be shown as a separate change.

## 2. Architectural evolution

Real changes visible in `git log`, each as earlier approach, later approach, commits, reason.

| Area | Earlier | Later | Commits | Why |
|---|---|---|---|---|
| ID token `at_hash` | The OAuth service computed a SHA-256 half hash and passed it to `issue_id_token(at_hash=...)`. | `issue_id_token(access_token=...)` resolves the signing key once, picks SHA-256 or SHA-512 by algorithm, and signs with that same key. | `e74100c` to `1af68d1` | The hash is a function of the algorithm; two key resolutions could disagree during rotation. |
| Client authentication | The keyed comparison was evaluated only for an existing confidential client; the dummy MAC was recomputed per request. | One precomputed `_dummy_mac`; the comparison runs for every request and the outcome is decided after. | `1af68d1` | Equalise work between known and unknown clients. |
| Denial of an approval vote | Raise inside the transaction. | Record the event, set `denied`, commit, then raise. | `cb35d20` | Evidence must outlive the error it reports. |
| Approval payloads | Required-key sets per kind. | Typed shape table (`_SHAPES`) with unknown-field rejection. | `cb35d20` | What the approver reads must be exactly what executes. |
| Organization bootstrap | Create organization, then administrator, as separate transactions. | One outer transaction in the operator route; the CLI `org` command, added in the same commit, uses one transaction too. | `0e59393` | No half-created tenant after a rejected administrator. |
| HTTP response | `version_string()` returned the product name; response written as two sends. | `send_response` without a `Server` header; `TCP_NODELAY` set at connection setup. | `7e3c553`, `876f0c5` | Do not advertise software; remove the 44 ms stall. |
| Request context | `# type: ignore` on every use of the organization and actor on the request. | `Ctx.org` and `Ctx.actor` properties that raise on a violated invariant. | `8c47d8e` | 98 suppressions removed; the invariant is checked in one place. |
| Runtime checks | `assert` statements in request handling. | Explicit checks and typed accessors (`Tx.agg`). | `28df048` | `assert` is removed under `python -O`. |
| Refresh binding | Client binding checked only when the caller named a client. | Binding must be equal in both directions, `NULL` included. | `5bf5705` | R4-01. |
| Recovery | Accounts in `active`, `locked` or `suspended` passed the first check; completing recovery returned `pending` and `locked` accounts to `active`. | Only `active` accounts request recovery; only `pending` is activated on completion. | `5bf5705` | An administrative state is a decision about the account, not a credential problem. |
| Privilege model | Approval required only for roles flagged `sensitive`, on direct assignment. | Privilege ceiling on identity actors across roles, groups, credentials and state; system actors and executed approvals exempt. | `5bf5705` | R4-02, R4-04, R4-05, R4-12. |
| ReBAC reserved names | `group` reserved. | `group` and `org` reserved, and `org` never consulted at evaluation. | `5bf5705` | R4-03. |
| File creation | Process umask. | `create_private_file` (mode 0600, exclusive for backups) before the first write. | `5bf5705` | R4-09. |
| Hygiene gate | Attribution denylist stored in plain text in the script. | ROT13-encoded list decoded at run time, NUL-safe file list, fails if it scans nothing, with `tests/test_hygiene.py`. | `a85cd1c` | The script was scanned by itself and had to contain what it forbids. |
| Schema | Migrations 0001 to 0003 (`35a20e9`). | 0004 `ALTER TABLE provisioning_tokens ADD COLUMN provider` (`f997fc8`), so a provisioning credential can be bound to a federation provider. | `35a20e9`, `f997fc8` | SCIM-created users link to the provider subject. Upgrade path is exercised in section 5. |

## 3. Distinctive material

Subsystems and interactions that exercise multiple concerns at once. Each lists where it lives and the test that exercises it.

1. **Dependency-precise decision cache with a read/invalidate race guard.** `authz/cache.py` (`DecisionCache.put` refuses to store when a dependency key changed after the evaluation began, using the evaluation's snapshot tick), `changes.py` (`ChangeBus.record` publishes only after commit, `key_tick`, `changed_since`), `authz/engine.py` (`Authorizer.check`, consistency tokens: `_parse_zookie`). Tests: `test_cache_refuses_store_when_dependency_changed_during_evaluation`, `test_rolled_back_write_does_not_invalidate_or_bump_revision`, `test_zookie_read_your_writes_and_validation`, `test_concurrent_grant_revoke_converges_and_cache_matches_truth`, `test_cached_and_uncached_evaluators_always_agree` (property based) in `test_authz_cache.py`.
2. **Deny-overrides evaluator across RBAC, hierarchy, ABAC, ReBAC and delegation, failing closed.** `authz/engine.py` (`Evaluator.evaluate`), `authz/rebac.py` (`Checker.check` with `MAX_DEPTH` and `MAX_VISITS`), `authz/expr.py` (non-`eval` expression language with a step budget). Tests: `test_explicit_deny_at_ancestor_beats_allow_at_descendant`, `test_condition_error_fails_closed_for_deny_and_open_for_allow`, `test_rebac_budget_exceeded_fails_closed`, `test_rebac_userset_chain_and_cycle_safety`, `test_step_budget_bounds_evaluation`.
3. **Privilege ceiling.** `authz/repo.py` (`administrative`, `role_patterns`, `actor_covers`, `assert_may_grant`, `assert_not_above`) used from `identity/groups.py` and `identity/principals.py`. The distinctive part is that "what the actor holds" is asked of the decision engine for concrete actions (so denies, policies and delegations count) but computed from role patterns for wildcards. Tests: `tests/test_review_round4.py`.
4. **Refresh rotation with reuse detection and family revocation.** `identity/sessions.py` (`rotate_refresh`), `authn/login.py` (`AuthService.refresh`). Tests: `test_refresh_rotation_and_reuse_revokes_family`, `test_refresh_reuse_only_kills_that_session`, `test_concurrent_refresh_with_same_token_only_one_wins` (`test_authn.py`).
5. **Tamper-evident per-organization audit chain.** `audit.py` (`AuditLog.record`, `verify`, `checkpoint`), keyed MAC chain, tail truncation detectable only against an external checkpoint. Tests: `test_audit_chain_verifies`, `test_audit_tail_truncation_needs_checkpoint`, `test_audit_cannot_be_rechained_without_the_key`.
6. **Approvals with separation of duties and exactly-once execution.** `admin/approvals.py` (`decide`, `_execute`). Test: `test_concurrent_final_approvals_execute_the_change_exactly_once`.
7. **OIDC relying party with SSRF-hardened transport.** `authn/federation.py` (`_check_address`, `HttpTransport`, `validate_id_token`), tested against a simulated IdP (`tests/support/idp.py`). Tests: `test_ssrf_destinations_are_refused_before_any_connection`, `test_redirects_oversize_and_non_json_responses_are_refused`, `test_link_by_email_cannot_rebind_an_already_linked_user_or_resolve_ambiguity`.
8. **Single-writer SQLite with ordered, checksummed migrations.** `db.py` (`migrate`, `Database`, file lock). Refuses a database with a migration this release does not know and one whose applied migration file was edited. Tests: `test_migrations_apply_and_are_idempotent`, `test_modified_migration_is_detected`, `test_failed_migration_rolls_back`, `test_single_writer_process_lock` (`test_db.py`), and the history upgrade test in section 5.
9. **Negative-authorization matrix generated from the router.** `tests/test_api_matrix.py` runs every route against ten actors (793 cases per [../DOSSIER.md](../DOSSIER.md)), so a new route without a gate fails without a hand-written test.

## 4. Unresolved engineering challenges kept on purpose

Each is stated in the repository; none was changed in this pass.

| Item | Kind | Reference |
|---|---|---|
| One serialized SQLite connection and a single writer process; HTTP throughput saturates below what the authorization engine can do. | Scalability limit | [../LIMITATIONS.md](../LIMITATIONS.md) architecture limits, [BENCHMARKS.md](BENCHMARKS.md), ADR 0001 and 0002 |
| `http.server` with a thread per connection; not hardened for hostile high-volume traffic. | Bottleneck | LIMITATIONS.md, ADR 0001 |
| No master key rotation; changing the key invalidates sealed data and stored secret hashes. | Missing capability | LIMITATIONS.md |
| Recovery and invitation tokens are sealed in an outbox with no delivery path in the standalone server. | Functional gap | LIMITATIONS.md; library call `core.outbox.drain()` |
| Account lockout keyed by (organization, username) can be triggered by an attacker. | Open tradeoff | LIMITATIONS.md "Behaviour a reviewer might challenge" |
| Introspection by a confidential client reveals any active token of the same organization. | Open tradeoff | same |
| Retention: only sessions are pruned; `security_events`, `revoked_tokens`, expired codes accumulate; audit rows are never deleted. | Technical debt | same; [DATA_MODEL.md](DATA_MODEL.md) |
| Audit chain integrity depends on the master key; tail truncation needs an external checkpoint. | Design tradeoff | same |
| The privilege ceiling covers administrative patterns only; delegation of an application permission by a role manager is intended. | Deliberate scope | [REVIEW.md](REVIEW.md) |
| `server/routes_admin.py` is 703 lines and would be split by area. | Refactoring candidate | LIMITATIONS.md engineering debt |
| `authz/repo.py` (678 lines) mixes role, assignment, tuple, namespace and policy storage with the ceiling logic. | Refactoring candidate | observed from `wc -l` in this pass |
| 15 `# type: ignore` comments remain in `src`. | Technical debt | [../SECURITY.md](../SECURITY.md); `grep -rn "type: ignore" src` |
| Federation and SCIM were tested only against simulators; no real IdP or SCIM client. | Verification gap | LIMITATIONS.md, [PROTOCOLS.md](PROTOCOLS.md) |
| Container image, compose file, systemd unit and CI workflow were never executed. | Verification gap | LIMITATIONS.md |
| No soak, crash-under-load, large-data or coverage-guided fuzzing tests; recovery from `kill -9` during writes is not tested. | Verification gap | LIMITATIONS.md |
| Benchmarks were taken on a shared 2 vCPU machine with other jobs; they show orders of magnitude, not capacity. | Measurement limit | [BENCHMARKS.md](BENCHMARKS.md) |
| Migrations have been upgraded in one direction and one step only (3 to 4) in the test in section 5. No downgrade path exists. | Verification gap | section 5 |

## 5. Reproducibility

### Commands

```
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.lock && pip install --no-deps -e .
python -m pytest -q                                   # default fuzz budget, 150 examples per property
IDENTITY_FUZZ_EXAMPLES=5000 python -m pytest tests/test_fuzz.py
coverage run --branch --source=src/identity_core -m pytest -q && coverage report -m
ruff check src tests bench tools
mypy src
bandit -q -r src
pip-audit -r requirements.lock --no-deps --disable-pip
./tools/check_hygiene.sh
python tools/gen_api_doc.py --check
python bench/bench_identity.py --out bench/results_mine.json && python bench/render.py bench/results_mine.json
python tools/measure.py
```

Package versions are pinned in `requirements.lock` and `requirements-dev.lock`.

### Upgrade from an earlier commit's database (run in this pass)

`tests/test_upgrade_from_history.py` extracts `src` of commit `2a813c1` with `git archive` (the last commit before migration 0004), runs `tests/support/upgrade_phase.py create` with that code, then runs `... open` with the current tree against the same database file and master key. The old tree and the current tree are separate processes started with `python -I`, and each result records the path of the `identity_core` it imported. The test is skipped if git or the commit is unavailable.

Recorded result (run once, then the test file run once through pytest):

| Check | Old code (`2a813c1`) | Current code |
|---|---|---|
| Schema version | 3 | 4 (migration 0004 applied on open) |
| Audit chain verifies | yes | yes (chain written by the old code) |
| Password logins of two users created by the old code | n/a | both succeed |
| First-party refresh token written by the old code | n/a | accepted |
| OAuth client refresh token replayed at the first-party endpoint (R4-01) | accepted | refused (`TokenError`) |
| The same client refresh token at the client's own endpoint | n/a | accepted |
| Administrator holds `org.users.create`, ordinary user does not | n/a | yes, yes |
| New write after the upgrade | n/a | succeeds |

The test passed on its first complete run. The pytest run took 2.3 seconds. The scope is one upgrade step (schema 3 to 4) over a small data set. It says nothing about an upgrade across Round IV (`922fcca` to `5bf5705`) with data written by the intermediate versions, a failed migration on a large table, or a downgrade.

### Other results from this pass

- `pip-audit -r requirements.lock --no-deps --disable-pip`: "No known vulnerabilities found" (run once; it needs network access to the advisory service). This repeats the earlier statement in [REVIEW.md](REVIEW.md) with a new run on the locked set.
- `ruff check` on the two new files: clean after import ordering was applied.
- Test collection after the new test: 1,837 tests (1,834 passed and 2 skipped in the Round IV run, plus the new one). The full suite was not rerun in this pass.
- Targeted run after the documents were written: `tests/test_docs.py`, `tests/test_hygiene.py` and `tests/test_upgrade_from_history.py` together, 32 passed; `./tools/check_hygiene.sh`: "hygiene ok".

Not run in this pass: the full suite, coverage, benchmarks, mypy, bandit, the long fuzz run, container build. Their latest results are in [TESTING.md](TESTING.md) and [BENCHMARKS.md](BENCHMARKS.md).
