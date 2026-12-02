# Benchmarks

All numbers on this page were produced by `bench/bench_identity.py` and are stored in `bench/results.json` (run 1) and `bench/results_run2.json` (run 2). The tables below are rendered from those files by `bench/render.py`, so they cannot drift from the data. Nothing here is an estimate.

## Read this first

- **Hardware and load.** A shared virtual machine: Intel Xeon @ 2.30 GHz, **2 vCPU**, 8 GiB, Linux 6.18, Python 3.13.18. Four other builders were using the same machine at the same time; the 1-minute load average was **3.4 at the start of run 1 and 5.2 at its end, 5.0 at the start of run 2 and 7.7 at its end** (on 2 CPUs). Absolute throughput numbers are therefore pessimistic and noisy, which is why two runs are reported. Latency medians (p50) repeat within a few percent between runs for in-process measurements; throughput under concurrency varies by up to 2x.
- **Password hashing uses production parameters**: Argon2id, memory 65536 KiB (64 MiB), time cost 3, parallelism 4 (the defaults of `Settings`; the script asserts this and does not set `allow_weak_password_params`). The test suite uses deliberately weak parameters for speed; the benchmark does not.
- **Durability is the default**: file database, WAL, `synchronous=FULL`, real clock, request logging on (JSON lines to stdout, redirected to a file).
- **Workload.** One organization, one user with a group role, a four-level resource hierarchy and a ReBAC namespace; HTTP measurements use keep-alive connections over loopback against the real server in the same process as the load generator (client threads and server share the two CPUs and the interpreter lock, so the HTTP numbers include the client's cost).
- "Uncached" calls `check_uncached`; "cache hit" repeats the same check through the decision cache. The policy sweep builds a policy with N statements that all match on action and resource but whose condition is false, plus one that grants, so N conditions are evaluated.
- Spikes: nearly every series shows a p99 of about 4 ms regardless of what is measured (a 4 ms scheduler slice looks likely on a contended shared VM; this is a hypothesis, not verified).
- **Not measured:** large data sets (millions of principals, tuples, audit rows), long-duration behaviour, memory consumption, recovery time after a crash, multi-node behaviour (not supported), TLS cost (terminated elsewhere), any hardware other than the above.

## Headline numbers (median of the in-process runs unless stated)

| What | Result | Source row |
|---|---|---|
| Argon2id verify at production parameters (parallelism 4) | 260 ms median in run 1, 361 ms in run 2 (higher load) | password/verify |
| Full password login (in process) | 315 ms (run 1) and 322 ms (run 2) median | login |
| Access token verification (signature plus state checks) | about 0.12 ms, about 4,000 to 4,600 per second on one thread | token_verify |
| Authorization check, uncached, RBAC through a group | about 0.14 ms | authz/rbac_group_uncached |
| Authorization check, cache hit | about 0.004 ms (over 110,000 per second) | authz/rbac_cached |
| Policy evaluation, 1 / 11 / 101 / 500 statements, uncached | about 0.07 / 0.10 / 0.34 / 1.5 ms median | policy/* |
| HTTP round trip, keep-alive, `GET /healthz` | about 0.17 to 0.20 ms median | roundtrip healthz |
| HTTP round trip, authenticated `GET /v1/me` or an authorization check | about 0.46 to 0.59 ms median (0.5 to 1.1 ms for check) | roundtrip me, check |
| HTTP sustained, authenticated, 2 vCPU shared with the client | roughly 900 to 2,100 requests per second across the series and both runs | concurrent/me, check |
| HTTP logins (Argon2id) | about 3 to 5 per second regardless of client concurrency (CPU bound; throughput did not rise with 2 and 4 client threads on this 2 vCPU machine) | concurrent/login |

Concurrency findings (observed): requests do not scale beyond about 2 client threads, as expected with one serialized database connection and the interpreter lock; latency grows roughly linearly with the number of concurrent clients while throughput stays flat (1 thread: 0.5 ms p50; 16 threads: 7 to 11 ms p50). No request failed in any series (the "Non-200" line under each table is 0).

## A defect the benchmark found

The first quick benchmark run showed a median of **44 ms for every HTTP request**, including `/healthz`, which is impossible for the work done. Cause: the response headers and body were written as two sends and Nagle's algorithm held the second until the client's delayed ACK (about 40 ms) on every keep-alive request. Fix: `TCP_NODELAY` on accepted connections (`server/http.py`), regression test `test_keep_alive_requests_are_not_delayed_by_nagle_and_delayed_ack`. After the fix the median is 0.17 ms for `/healthz`. The "before" data (quick mode, so smaller iteration counts) is kept in `bench/history/quick_before_nodelay_fix.json`.

## Results

<!-- results:begin (produced by bench/render.py) -->

#### Run 1 (bench/results.json)

Intel(R) Xeon(R) Processor @ 2.30GHz, 2 vCPU, 8023 MiB, Python 3.13.18, argon2-cffi 25.1.0, cryptography 50.0.2. Load average (1, 5, 15 min) at start 3.43, 2.77, 1.92; at end 5.24, 3.45, 2.23. Duration 73.7 s.

| Measurement | n | p50 ms | p95 ms | p99 ms | max ms | ops/s |
|---|---:|---:|---:|---:|---:|---:|
| Argon2id hash (m=64 MiB, t=3, p=4) | 20 | 278.518 | 324.484 | 394.401 | 394.401 | 4 |
| Argon2id verify (same parameters) | 20 | 260.367 | 288.911 | 305.319 | 305.319 | 4 |
| Full login: lookup, verify, session, token set (in process) | 20 | 315.294 | 379.962 | 476.049 | 476.049 | 3 |
| Access token verification (in process) | 5000 | 0.119 | 0.209 | 4.244 | 8.298 | 4080 |
| Authorization, RBAC via group, uncached | 3000 | 0.141 | 0.202 | 4.301 | 9.455 | 3387 |
| Authorization, same check, cache hit | 15000 | 0.004 | 0.004 | 0.009 | 4.131 | 119054 |
| Authorization, default deny, uncached | 3000 | 0.079 | 0.116 | 4.215 | 8.188 | 6075 |
| Authorization, RBAC + ReBAC 3 parents, uncached | 3000 | 0.146 | 0.239 | 4.333 | 17.714 | 3584 |
| Authorization, ReBAC only, 3 parent hops, uncached | 3000 | 0.131 | 0.184 | 4.243 | 8.637 | 4161 |
| Policy evaluation, 1 statement(s), all but the last with a false condition, uncached | 1000 | 0.073 | 0.103 | 4.146 | 11.688 | 7011 |
| Policy evaluation, 11 statement(s), all but the last with a false condition, uncached | 1000 | 0.102 | 0.139 | 4.187 | 4.231 | 5750 |
| Policy evaluation, 101 statement(s), all but the last with a false condition, uncached | 1000 | 0.336 | 4.405 | 5.439 | 12.419 | 1474 |
| Policy evaluation, 500 statement(s), all but the last with a false condition, uncached | 1000 | 1.460 | 6.574 | 13.505 | 22.793 | 389 |
| Simulate one hypothetical change and one query | 300 | 0.338 | 4.412 | 4.590 | 16.439 | 1334 |
| HTTP round trip, 1 connection: healthz | 3000 | 0.170 | 0.287 | 3.883 | 5.668 | 4149 |
| HTTP round trip, 1 connection: me | 3000 | 0.458 | 0.982 | 5.186 | 9.325 | 1575 |
| HTTP round trip, 1 connection: check | 3000 | 0.506 | 2.432 | 4.852 | 5.957 | 1397 |
| HTTP round trip, 1 connection: self_check | 3000 | 0.457 | 1.433 | 4.753 | 8.881 | 1591 |
| HTTP me, 1 concurrent client thread(s) | 3000 | 0.506 | 3.871 | 5.757 | 10.102 | 1057 |
| HTTP me, 2 concurrent client thread(s) | 3000 | 0.939 | 2.791 | 6.055 | 11.976 | 1687 |
| HTTP me, 4 concurrent client thread(s) | 3000 | 1.698 | 4.265 | 9.869 | 17.922 | 1937 |
| HTTP me, 8 concurrent client thread(s) | 3000 | 3.491 | 9.619 | 13.074 | 21.994 | 1879 |
| HTTP me, 16 concurrent client thread(s) | 2992 | 6.908 | 12.203 | 17.762 | 34.115 | 2093 |
| HTTP check, 1 concurrent client thread(s) | 3000 | 0.505 | 0.798 | 3.525 | 9.358 | 1700 |
| HTTP check, 2 concurrent client thread(s) | 3000 | 0.991 | 2.537 | 5.526 | 14.133 | 1634 |
| HTTP check, 4 concurrent client thread(s) | 3000 | 1.848 | 4.218 | 7.113 | 30.040 | 1874 |
| HTTP check, 8 concurrent client thread(s) | 3000 | 5.346 | 10.928 | 15.855 | 23.201 | 1325 |
| HTTP check, 16 concurrent client thread(s) | 2992 | 9.332 | 20.706 | 32.403 | 59.143 | 1470 |
| HTTP login, 1 concurrent client thread(s) | 10 | 209.340 | 249.052 | 249.052 | 249.052 | 4 |
| HTTP login, 2 concurrent client thread(s) | 20 | 431.654 | 531.323 | 536.093 | 536.093 | 5 |
| HTTP login, 4 concurrent client thread(s) | 40 | 864.721 | 1078.231 | 1145.198 | 1145.198 | 5 |

Non-200 responses during the HTTP sections: 0.

#### Run 2 (bench/results_run2.json)

Intel(R) Xeon(R) Processor @ 2.30GHz, 2 vCPU, 8023 MiB, Python 3.13.18, argon2-cffi 25.1.0, cryptography 50.0.2. Load average (1, 5, 15 min) at start 4.96, 4.30, 3.04; at end 7.68, 5.32, 3.52. Duration 96.4 s.

| Measurement | n | p50 ms | p95 ms | p99 ms | max ms | ops/s |
|---|---:|---:|---:|---:|---:|---:|
| Argon2id hash (m=64 MiB, t=3, p=4) | 20 | 459.410 | 1012.573 | 1249.294 | 1249.294 | 2 |
| Argon2id verify (same parameters) | 20 | 360.737 | 444.626 | 460.657 | 460.657 | 3 |
| Full login: lookup, verify, session, token set (in process) | 20 | 321.983 | 479.507 | 488.195 | 488.195 | 3 |
| Access token verification (in process) | 5000 | 0.118 | 0.202 | 4.210 | 8.309 | 4601 |
| Authorization, RBAC via group, uncached | 3000 | 0.143 | 0.365 | 4.332 | 14.060 | 3064 |
| Authorization, same check, cache hit | 15000 | 0.004 | 0.005 | 0.009 | 5.155 | 113324 |
| Authorization, default deny, uncached | 3000 | 0.081 | 0.163 | 2.119 | 18.721 | 6515 |
| Authorization, RBAC + ReBAC 3 parents, uncached | 3000 | 0.142 | 0.246 | 4.293 | 12.264 | 3750 |
| Authorization, ReBAC only, 3 parent hops, uncached | 3000 | 0.132 | 0.185 | 4.258 | 8.343 | 3957 |
| Policy evaluation, 1 statement(s), all but the last with a false condition, uncached | 1000 | 0.073 | 0.103 | 0.353 | 0.925 | 12106 |
| Policy evaluation, 11 statement(s), all but the last with a false condition, uncached | 1000 | 0.103 | 0.132 | 0.374 | 0.749 | 8819 |
| Policy evaluation, 101 statement(s), all but the last with a false condition, uncached | 1000 | 0.345 | 4.440 | 12.437 | 56.553 | 1042 |
| Policy evaluation, 500 statement(s), all but the last with a false condition, uncached | 1000 | 1.518 | 5.598 | 9.499 | 32.513 | 451 |
| Simulate one hypothetical change and one query | 300 | 0.356 | 3.936 | 7.266 | 8.255 | 1280 |
| HTTP round trip, 1 connection: healthz | 3000 | 0.202 | 2.170 | 4.344 | 16.739 | 2188 |
| HTTP round trip, 1 connection: me | 3000 | 0.588 | 3.181 | 4.950 | 56.754 | 982 |
| HTTP round trip, 1 connection: check | 3000 | 1.066 | 7.998 | 17.995 | 37.112 | 430 |
| HTTP round trip, 1 connection: self_check | 3000 | 0.571 | 2.159 | 6.709 | 23.751 | 1157 |
| HTTP me, 1 concurrent client thread(s) | 3000 | 0.483 | 0.861 | 10.135 | 111.376 | 1166 |
| HTTP me, 2 concurrent client thread(s) | 3000 | 0.889 | 3.427 | 7.442 | 52.064 | 1544 |
| HTTP me, 4 concurrent client thread(s) | 3000 | 1.723 | 5.814 | 9.933 | 21.042 | 1781 |
| HTTP me, 8 concurrent client thread(s) | 3000 | 3.392 | 6.832 | 10.239 | 18.281 | 2068 |
| HTTP me, 16 concurrent client thread(s) | 2992 | 8.935 | 19.562 | 27.957 | 52.648 | 1543 |
| HTTP check, 1 concurrent client thread(s) | 3000 | 0.526 | 4.218 | 5.877 | 10.430 | 896 |
| HTTP check, 2 concurrent client thread(s) | 3000 | 1.217 | 5.266 | 8.445 | 41.198 | 1127 |
| HTTP check, 4 concurrent client thread(s) | 3000 | 3.111 | 7.101 | 9.203 | 47.946 | 1099 |
| HTTP check, 8 concurrent client thread(s) | 3000 | 6.405 | 13.732 | 17.808 | 27.651 | 1088 |
| HTTP check, 16 concurrent client thread(s) | 2992 | 10.806 | 26.534 | 76.769 | 205.703 | 1100 |
| HTTP login, 1 concurrent client thread(s) | 10 | 289.194 | 440.589 | 440.589 | 440.589 | 3 |
| HTTP login, 2 concurrent client thread(s) | 20 | 503.787 | 679.932 | 735.207 | 735.207 | 4 |
| HTTP login, 4 concurrent client thread(s) | 40 | 857.272 | 1023.449 | 1208.633 | 1208.633 | 4 |

Non-200 responses during the HTTP sections: 0.

<!-- results:end -->

## Reproduce

```
pip install -r requirements-dev.lock && pip install --no-deps -e .
uptime                                          # record the load first
python bench/bench_identity.py --out bench/results_mine.json     # about 75 to 100 seconds
python bench/render.py bench/results_mine.json
python bench/bench_identity.py --quick          # smoke test only (a few seconds of work, noisy numbers)
```

The script builds its own temporary database and removes it afterwards. It prints request log lines while the HTTP sections run; redirect stdout if you do not want them.

## Final acceptance rerun (2026-12-02)

Command: `python bench/bench_identity.py --out bench/results_run3.json` (full mode, commit `8d5d625`, same 2 vCPU shared machine). Load average (1 minute): 1.90 at start, 4.11 at end (another job was running tests at the same time). Result file: `bench/results_run3.json`. Not rendered into the tables above.

| What | Run 3 | Runs 1 and 2 (above) |
|---|---|---|
| Argon2id verify, p50 | 168 ms | 260 ms, 361 ms |
| Full login in process, p50 | 152 ms | 315 ms, 322 ms |
| Token verification, p50 | 0.166 ms (5,452 per second) | 0.119 ms (about 4,000 to 4,600 per second) |
| Authorization, RBAC via group, uncached, p50 | 0.212 ms | about 0.14 ms |
| Authorization, cache hit, p50 | 0.005 ms (171,608 per second) | 0.004 ms (over 110,000 per second) |
| 500-statement policy, uncached, p50 | 1.79 ms | about 1.5 ms |
| HTTP `GET /healthz`, 1 connection, p50 | 0.388 ms | 0.17 to 0.20 ms |
| HTTP `GET /v1/me`, 1 connection, p50 | 0.607 ms | 0.46 to 0.59 ms |

Zero non-200 responses in the HTTP sections. Agreement: same order of magnitude everywhere. The password and login figures are lower than in runs 1 and 2 and the HTTP and in-process authorization figures are somewhat higher. Given the different load in each run (3.4 to 7.7 before, 1.9 to 4.1 now) this single run does not support a claim of regression or improvement.
