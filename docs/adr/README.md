# Architecture decision records

These records were written in the third development round, **retrospectively**, from the code and its tests: the decisions were made while the software was built, not documented at the time. Each record states the decision the code embodies, why it is reasonable, what it costs, and where it is verified. None describes something that is not implemented.

| # | Decision |
|---|---|
| [0001](0001-single-process-stdlib-server.md) | One Python process with the standard library HTTP server, and an application that is a pure function of the request |
| [0002](0002-sqlite-persistence.md) | SQLite with one serialized connection and a single-writer lock |
| [0003](0003-secret-storage.md) | Opaque secrets stored as keyed hashes, passwords as Argon2id, recoverable secrets sealed |
| [0004](0004-deny-overrides-fail-closed.md) | Authorization combining: deny overrides, default deny, fail closed on deny sources |
| [0005](0005-precise-cache-invalidation.md) | Decision cache with dependency-precise invalidation and consistency tokens |
| [0006](0006-jwt-with-stateful-checks.md) | Signed JWT access tokens that are still checked against server state |
| [0007](0007-no-eval-expression-language.md) | A small non-eval expression language for attribute conditions |
| [0008](0008-approvals-separation-of-duties.md) | Approval workflow for sensitive changes |
| [0009](0009-tenant-isolation-structural.md) | Tenant isolation as a structural property, not a per-route check |
| [0010](0010-oauth-pkce-only-no-ui.md) | OAuth: PKCE-only code flow, no login or consent UI |

Template: Status, Context, Decision, Consequences, Evidence.
