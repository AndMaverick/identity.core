# 0009. Tenant isolation as a structural property

Status: accepted (implemented).

## Decision
The organization is part of every authorization request and every row read goes through one reader that filters by it; the subject must belong to the request's organization; tokens carry the organization and it is checked against the principal's row; routes bind the path organization to the caller's own; OAuth clients, SCIM credentials, federation providers and links, groups, roles and tuples are organization-owned. A foreign identifier is reported as not found, never as forbidden, so existence is not revealed. Cross-tenant attempts raise a critical security event.

## Consequences
There is no code path that grants across organizations, so isolation does not depend on every route remembering a check. The organization tree adds one controlled exception: ancestor *guardrails* (deny only) apply downwards.

## Evidence
`tests/test_api_matrix.py` (793 generated cases), `tests/test_scim_http.py`, `tests/test_oauth_lifecycle.py`, `tests/test_authz_engine.py`, `tests/test_org_hierarchy.py`; probes of every cross-organization write path return not found.
