# 0005. Decision cache with precise invalidation and consistency tokens

Status: accepted (implemented).

## Context
Authorization checks are on the hot path of every request (every tenant route performs at least one). Time-based expiry alone would allow stale grants after a revocation, which is unacceptable for an authorization product.

## Decision
Each decision records the dependency keys it read and the earliest time a time-bounded input changes validity. Writers call `ChangeBus.record(tx, org, keys)` in their own transaction (bumping the org revision durably); on commit the keys are published with a global tick and dependent entries are dropped. A reader takes the tick before reading and a store is refused if any of its keys was published after that tick. Responses carry a zookie (org revision) usable as `at_least`.

## Consequences
Revocation takes effect on the next check without waiting for a TTL. Every write path that can change a decision must record its keys; the randomized equivalence test (cached versus uncached over random operation sequences, and concurrent churn) is the safety net. The cache is per process, which relies on 0002.

## Evidence
`tests/test_authz_cache.py`; cached versus uncached cost in [BENCHMARKS](../BENCHMARKS.md).
