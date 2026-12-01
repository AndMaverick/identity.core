# 0008. Approval workflow for sensitive changes

Status: accepted (implemented).

## Decision
Operations marked sensitive (granting a sensitive role, activating or deactivating policies, resetting MFA, deleting principals, ...) cannot be performed directly: they require an approval request, approved by the configured number of distinct approvers, none of whom is the requester, each holding `org.approvals.approve` at the time of the vote. Execution happens once, inside the final approving transaction, with a capability only the approval service can mint. One rejection ends the request. Requests expire; the payload is frozen after request; denials are recorded as security events.

## Consequences
No single administrator can escalate privilege or weaken policy alone. Small organizations need at least two administrators. The same capability type is used by simulation to bypass the gate in a transaction that is always rolled back.

## Evidence
`tests/test_approvals.py` (including concurrent final approvals executing exactly once), `tests/test_api.py`.
