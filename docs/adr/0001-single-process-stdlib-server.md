# 0001. One Python process, standard library HTTP server, pure application function

Status: accepted (implemented).

## Context
The product must be inspectable by an engineer who did not write it, with a small trusted computing base and no framework behaviour to audit. Throughput requirements were not specified; correctness and testability were.

## Decision
`App.handle(Request) -> Response` is a pure function of its input plus the `Core`; `server/http.py` is a thin `http.server` adapter that enforces framing and size limits. Dependencies are limited to `cryptography` and `argon2-cffi`.

## Consequences
- The entire API (120 routes) is tested in-process (`tests/test_api.py`, `tests/test_api_matrix.py`) and the socket layer separately over real connections (`tests/test_server_socket.py`).
- Throughput is bounded by the interpreter and the standard server (see [BENCHMARKS](../BENCHMARKS.md)); no HTTP/2, no TLS, no async. A reverse proxy is mandatory in production.
- A defect in the adapter that only real sockets reveal was found by measurement in round 3: responses were written as two sends with Nagle enabled, costing about 40 ms per keep-alive request; fixed with `TCP_NODELAY` and a regression test.

## Evidence
`tests/test_server_socket.py`, `bench/bench_identity.py`.
