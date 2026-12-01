# 0004. Deny overrides, default deny, fail closed on deny sources

Status: accepted (implemented).

## Decision
Any matching deny from any source (RBAC deny assignment, policy deny, ancestor-organization guardrail, ReBAC deny relation) wins; otherwise any matching allow; otherwise deny. If evaluating a deny source fails (bad condition, ReBAC budget exhausted) it counts as a match; a failure in an allow source counts as no match. A subject outside the request's organization is always denied.

## Consequences
Misconfigured deny rules over-deny rather than under-deny; an administrator can always understand a decision from `matched`, `errors`, `near_misses` and the explanation. Cost: no way to express "allow overrides deny" (by design); guardrails from a parent organization cannot be overridden by a child.

## Evidence
`tests/test_authz_engine.py`, `tests/test_authz_cache.py` (explicit deny holds at every instant under membership churn), `tests/test_org_hierarchy.py`.
