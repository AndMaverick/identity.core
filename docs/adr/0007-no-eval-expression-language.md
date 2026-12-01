# 0007. A small non-eval expression language for conditions

Status: accepted (implemented).

## Decision
Attribute conditions are parsed by a hand-written recursive-descent parser into an AST evaluated by a fixed interpreter: literals, `subject.*`, `resource.*`, `env.*`, `action`, comparisons, `in`, `contains`, `startswith`, `endswith`, `and`/`or`/`not`, a few pure functions. No attribute access on host objects, no arithmetic, no assignment, no regex, no loops; source size, token count, nesting and evaluation steps are bounded. Subject attributes cannot shadow built-in fields.

## Consequences
Policies cannot execute code or take unbounded time (no ReDoS), at the price of expressiveness. Errors in a condition are reported at policy write time and fail closed at evaluation time (0004).

## Evidence
`tests/test_expr.py`, `tests/test_fuzz.py` (the lexer crashed on Unicode digits before the fuzzer found it; fixed with a regression test).
