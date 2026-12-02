# identity.core status

State after the round 4 independent security review (docs/REVIEW.md). Newly developed software; no production use; one independent review, no penetration test. All numbers were measured in this working tree (details: [DOSSIER.md](DOSSIER.md), [docs/TESTING.md](docs/TESTING.md), [docs/BENCHMARKS.md](docs/BENCHMARKS.md)).

## Measured
- Source: 52 files, 10,035 lines (8,414 code lines), 115 classes, 733 functions under `src/`. Tests: 30 files, 8,395 lines (6,663 code lines), 20 classes, 741 functions. `python tools/measure.py`.
- Final acceptance run (2026-12-02): full suite 1,835 passed, 0 failed, 2 skipped (deliberate), 51.29 s, load average 1.08 at start and 0.99 at end (2 shared CPUs; a first identical run was not recorded because the default `-qq` option hid its summary). Benchmark rerun recorded in `docs/BENCHMARKS.md` (`bench/results_run3.json`).
- Round 4 run: 1,834 passed, 2 skipped, 136 s, coverage 94 percent combined, ruff, mypy and bandit clean; source 10,169 lines, tests 8,897 lines in 32 files (`tools/measure.py`). The Round 3 figures below are kept for history.
- Tests: 1,767 collected (Round 3). Final full run (no coverage, default fuzz budget of 150 examples per property, after all documents existed): 1,765 passed, 2 skipped (deliberate), 61 s. The coverage run, made before the last two documents existed, deselected the 2 document-link tests: 1,763 passed, 70 s. Fuzz run at 5,000 examples per property: 16 of 16 passed, 97.66 s (once).
- Coverage: statements 95.60 percent, branches 89.22 percent, combined 93.98 percent.
- ruff and mypy: clean. bandit: 0 findings with the 15 individually justified suppressions honoured. pip-audit: no known vulnerabilities in the locked set at the time of the run (needs network; not re-run offline).
- Benchmarks (2 CPU shared machine, production Argon2id parameters, load average 3.4 to 7.7): login about 315 ms, token verify 0.12 ms, authorization 0.14 ms uncached and 0.004 ms cached, HTTP round trip 0.17 to 0.5 ms. See BENCHMARKS.md for conditions.

## Evolution and upgrade check (Round 5 pass)
- [docs/EVOLUTION.md](docs/EVOLUTION.md): defect and correction index with commits and tests, architectural changes from `git log`, distinctive subsystems, open challenges, reproduction commands.
- New test `tests/test_upgrade_from_history.py` (with `tests/support/upgrade_phase.py`): data written by commit `2a813c1` (schema 3) opens with the current code (schema 4); logins, refresh, audit chain and authorization still work; R4-01 reproduced on the old code and refused on the current one. 1 passed in 2.3 s. Collected tests: 1,837 (the full suite was not rerun in this pass).
- `pip-audit -r requirements.lock --no-deps --disable-pip`: no known vulnerabilities found (one run).
- Targeted run after the documents were written: test_docs, test_hygiene and test_upgrade_from_history, 32 passed; hygiene gate ok.

## Delivered
Application and tests as in earlier rounds, plus: README, ARCHITECTURE (diagrams), PROTOCOLS, DATA_MODEL, API (generated, checked by a test), OPERATIONS, DEPLOYMENT, TROUBLESHOOTING, DEVELOPMENT, QUICKSTART, TESTING, BENCHMARKS, SECURITY (threat model), LIMITATIONS, CHANGELOG, NOTICE, 10 ADRs (retrospective), DOSSIER, Dockerfile, compose, systemd unit, CI workflow, lockfiles, CycloneDX SBOM with licences, `tools/measure.py`, `tools/gen_api_doc.py`, `tools/gen_sbom.py`, `bench/`.

## Defects fixed in round 4
Twelve confirmed (six high: client refresh replay, role, ReBAC `org` namespace, e-mail and group escalation, lockout of administrators; three medium: recovery lifting a lock, recovery token survival, world-readable database files; three low: input handling), all fixed with regression tests. See docs/REVIEW.md.

## Defects fixed in round 3
Keep-alive responses delayed about 44 ms (Nagle); latent `None` dereferences and `assert`-as-check removed. No new authentication, authorization or tenant-isolation defect was found by the new OAuth lifecycle, SCIM over HTTP, hierarchy and cross-tenant tests. Earlier rounds' defects are listed in DOSSIER.md.

## Not done / limitations (full list in LIMITATIONS.md)
- No outbox delivery path in the standalone server (recovery and invitation tokens are sealed but never sent unless embedded as a library).
- Dockerfile, compose, systemd unit and CI workflow never executed (no container runtime or CI runner here).
- Federation and SCIM tested only against simulators; no real IdP or SCIM client.
- No independent review, penetration test, coverage-guided fuzzing, soak, crash-under-load or large-data tests; no master key rotation; single node; no TLS.

## Run
```
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.lock && pip install --no-deps -e .
python -m pytest
./tools/check_hygiene.sh
identity-core keygen   # then export IDENTITY_CORE_MASTER_KEY and IDENTITY_CORE_OPERATOR_TOKEN
identity-core serve
```
