"""Reproducible benchmarks for identity.core.

    python bench/bench_identity.py [--quick] [--out bench/results.json]

What is measured (each section states its own workload in the output):

  password   Argon2id hash and verify at the PRODUCTION parameters (the defaults of `Settings`:
             time_cost 3, memory 64 MiB, parallelism 4). Nothing in this script weakens them.
  login      Full password login through `AuthService.login` (lookup, verify, session, token set).
  token      Access token verification (`TokenService.verify_access`): signature, claims, revocation,
             session and principal state, organization chain.
  authz      Authorization decisions: RBAC through a group, a cached repeat, a deep ReBAC check,
             an ABAC policy condition, and a deny. "uncached" calls `check_uncached`.
  policy     Policy evaluation with N active statements (statement count sweep), uncached.
  simulate   `Authorizer.simulate` with one hypothetical change and one query.
  http       Round trips over a loopback socket to the real server (keep-alive): health, token
             verification (GET /v1/me) and an authorization check.
  concurrent The same HTTP calls from 1, 2, 4, 8 and 16 client threads against one server process.

The database is a file in a temporary directory with synchronous=FULL (the default). The clock is the
real clock. The numbers describe this machine and this load only; the script records both.
"""

from __future__ import annotations

import argparse
import http.client
import importlib.metadata
import json
import os
import platform
import shutil
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

from identity_core.authz.repo import ApprovalGrant
from identity_core.config import Settings
from identity_core.core import Core
from identity_core.server.http import IdentityServer
from identity_core.vault import KeyVault

PASSWORD = "correct-horse-battery-9X"
GRANT = ApprovalGrant("bench")
OP = "b" * 40

DOC_NS = {"name": "doc", "relations": {
    "owner": {}, "banned": {}, "parent": {},
    "editor": {"rewrite": {"union": [{"this": {}}, {"computed": "owner"}]}},
    "viewer": {"rewrite": {"union": [{"this": {}}, {"computed": "editor"}, {"tupleset": {"relation": "parent", "computed": "viewer"}}]}},
}, "actions": {"doc.read": {"allow": "viewer", "deny": "banned"}, "doc.write": {"allow": "editor"}}}
FOLDER_NS = {"name": "folder", "relations": {"parent": {}, "viewer": {"rewrite": {"union": [{"this": {}}, {"tupleset": {"relation": "parent", "computed": "viewer"}}]}}}}


def pct(sorted_ms: list[float], p: float) -> float:
    if not sorted_ms:
        return float("nan")
    k = min(len(sorted_ms) - 1, max(0, round(p / 100 * (len(sorted_ms) - 1))))
    return sorted_ms[k]


def summarize(samples_s: list[float], wall_s: float | None = None) -> dict:
    ms = sorted(x * 1000 for x in samples_s)
    out = {
        "n": len(ms), "mean_ms": round(statistics.fmean(ms), 4), "p50_ms": round(pct(ms, 50), 4),
        "p95_ms": round(pct(ms, 95), 4), "p99_ms": round(pct(ms, 99), 4), "max_ms": round(ms[-1], 4),
    }
    total = wall_s if wall_s is not None else sum(samples_s)
    out["ops_per_s"] = round(len(ms) / total, 1) if total > 0 else None
    return out


def timeit(fn, n: int, warmup: int = 0) -> dict:
    for _ in range(warmup):
        fn()
    samples = []
    t_all = time.perf_counter()
    for _ in range(n):
        t = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t)
    return summarize(samples, time.perf_counter() - t_all)


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def mem_total_mib() -> int | None:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                return int(line.split()[1]) // 1024
    except OSError:
        pass
    return None


def environment() -> dict:
    import cryptography
    return {
        "python": sys.version.split()[0], "platform": platform.platform(), "cpu": cpu_model(), "cpu_count": os.cpu_count(),
        "mem_total_mib": mem_total_mib(), "loadavg_start": os.getloadavg(), "argon2_cffi": importlib.metadata.version("argon2-cffi"),
        "cryptography": cryptography.__version__, "note": "shared machine: other jobs may have been running",
    }


# ----------------------------------------------------------------------------------------------------------
def build(tmp: str, policy_statements: int = 0) -> tuple[Core, dict]:
    s = Settings(db_path=os.path.join(tmp, "bench.db"), issuer="http://127.0.0.1", audience="bench", operator_token=OP,
                 rate_limit_per_minute=10**9, auth_rate_limit_per_minute=10**9, access_ttl=3600)
    # Production password parameters are the Settings defaults. Assert it so a change cannot go unnoticed.
    assert (s.password_time_cost, s.password_memory_kib, s.password_parallelism) == (3, 65536, 4) and not s.allow_weak_password_params
    core = Core.open(s, vault=KeyVault.generate())
    org = core.orgs.create("acme", "Acme")["id"]
    r = core.authz_repo
    alice = core.principals.create_user(org, "alice", password=PASSWORD, attrs={"level": 3})["id"]
    admin = core.principals.create_user(org, "root", password=PASSWORD)["id"]
    r.create_role(org, "everything", ["*"], actor="bench")
    r.assign_role(org, admin, "everything", actor="bench", approved=GRANT)
    # RBAC through a group, two levels of resource hierarchy
    r.create_role(org, "reader", ["doc.read"], actor="bench")
    g = core.groups.create(org, "readers")["id"]
    core.groups.add_member(org, g, alice, actor="bench")
    r.assign_role(org, g, "reader", actor="bench")
    for ref, parent in (("folder:f0", None), ("folder:f1", "folder:f0"), ("folder:f2", "folder:f1"), ("doc:d1", "folder:f2")):
        r.put_resource(org, ref, parent_ref=parent, attrs={"tier": "gold", "owner": alice}, actor="bench")
    # ReBAC: alice is viewer on the top folder, the document inherits through three parents
    r.put_namespace(org, DOC_NS, actor="bench")
    r.put_namespace(org, FOLDER_NS, actor="bench")
    tuples = [{"object": "folder:f0", "relation": "viewer", "subject": alice, "subject_relation": ""},
              {"object": "folder:f1", "relation": "parent", "subject": "folder:f0", "subject_relation": ""},
              {"object": "folder:f2", "relation": "parent", "subject": "folder:f1", "subject_relation": ""},
              {"object": "doc:d1", "relation": "parent", "subject": "folder:f2", "subject_relation": ""}]
    r.write_tuples(org, writes=tuples, actor="bench")
    return core, {"org": org, "alice": alice, "admin": admin, "group": g}


def put_policy(core: Core, org: str, n: int, name: str = "bench") -> None:
    # n statements that match on action and resource but whose condition is false, then one that grants:
    # every condition is evaluated, so the sweep measures the cost of conditions and not only of matching.
    stmts = [{"id": f"s{i}", "effect": "allow", "actions": ["report.read"], "resources": ["report:*"],
              "condition": "subject.level >= 99 and resource.tier == 'gold'"} for i in range(n)]
    stmts.append({"id": "match", "effect": "allow", "actions": ["report.read"], "resources": ["report:*"], "condition": "resource.tier == 'gold' and env.hour >= 8"})
    out = core.authz_repo.put_policy(org, name, {"schema_version": 2, "statements": stmts}, actor="bench")
    core.authz_repo.activate_policy(org, name, out["version"], actor="bench", approved=GRANT)


def bench_core(quick: bool) -> dict:
    n_pw, n_login, n_tok, n_az = (3, 5, 500, 300) if quick else (20, 20, 5000, 3000)
    out: dict = {}
    tmp = tempfile.mkdtemp(prefix="idcore-bench-")
    try:
        core, w = build(tmp)
        org, alice = w["org"], w["alice"]
        # -- passwords (production parameters)
        ps = core.passwords
        h = ps.hash(PASSWORD)
        out["password"] = {
            "params": {"time_cost": 3, "memory_kib": 65536, "parallelism": 4, "algorithm": "argon2id"},
            "hash": timeit(lambda: ps.hash(PASSWORD), n_pw), "verify": timeit(lambda: ps.verify(h, PASSWORD), n_pw),
        }
        # -- login (full)
        out["login"] = timeit(lambda: core.auth.login("acme", "alice", PASSWORD), n_login, warmup=1)
        res = core.auth.login("acme", "alice", PASSWORD)
        tok = res.tokens.access_token
        out["token_verify"] = timeit(lambda: core.tokens.verify_access(tok), n_tok, warmup=50)
        # -- authorization
        az = core.authorizer
        out["authz"] = {
            "rbac_group_uncached": timeit(lambda: az.check_uncached(org, alice, "doc.read", "doc:d1"), n_az, warmup=20),
            "rbac_cached": timeit(lambda: az.check(org, alice, "doc.read", "doc:d1"), n_az * 5, warmup=20),
            "default_deny_uncached": timeit(lambda: az.check_uncached(org, alice, "doc.write", "doc:d1"), n_az, warmup=20),
            "rebac_3_hops_uncached": timeit(lambda: az.check_uncached(org, alice, "doc.read", "doc:d1"), n_az, warmup=20),
        }
        # the group role also grants doc.read, so isolate ReBAC with a subject that has no role: a second user
        bob = core.principals.create_user(org, "bob", password=PASSWORD)["id"]
        core.authz_repo.write_tuples(org, writes=[{"object": "folder:f0", "relation": "viewer", "subject": bob, "subject_relation": ""}], actor="bench")
        out["authz"]["rebac_only_3_hops_uncached"] = timeit(lambda: az.check_uncached(org, bob, "doc.read", "doc:d1"), n_az, warmup=20)
        assert az.check_uncached(org, bob, "doc.read", "doc:d1").allowed
        # -- policy evaluation sweep
        out["policy"] = {}
        for n in ((0, 10, 100) if quick else (0, 10, 100, 499)):
            c2, w2 = build(tempfile.mkdtemp(prefix="idcore-bench-pol-", dir=tmp), 0)
            put_policy(c2, w2["org"], n)
            c2.authz_repo.put_resource(w2["org"], "report:r7", attrs={"tier": "gold"}, actor="bench")
            d = c2.authorizer.check_uncached(w2["org"], w2["alice"], "report.read", "report:r7", {"hour": 10})
            assert d.allowed, d.reason
            out["policy"][f"{n + 1}_statements_uncached"] = timeit(
                lambda c2=c2, w2=w2: c2.authorizer.check_uncached(w2["org"], w2["alice"], "report.read", "report:r7", {"hour": 10}), max(50, n_az // 3), warmup=10)
            c2.close()
        out["simulate"] = timeit(
            lambda: az.simulate(org, [{"op": "assign_role", "subject": bob, "role": "reader"}], [{"subject": bob, "action": "doc.read", "resource": "doc:d1"}]),
            max(20, n_az // 10), warmup=3)
        core.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


# ----------------------------------------------------------------------------------------------------------
class Conn:
    def __init__(self, host: str, port: int, token: str, org: str):
        self.c = http.client.HTTPConnection(host, port, timeout=30)
        self.h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        self.org = org

    def call(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> int:
        self.c.request(method, path, body=body, headers=headers or self.h)
        r = self.c.getresponse()
        r.read()
        return r.status


def run_threads(n_threads: int, per_thread: int, make_call) -> tuple[list[float], float, int]:
    samples: list[float] = []
    errors = [0]
    lock = threading.Lock()
    barrier = threading.Barrier(n_threads + 1)

    def worker() -> None:
        call = make_call()
        local = []
        bad = 0
        barrier.wait()
        for _ in range(per_thread):
            t = time.perf_counter()
            try:
                if call() != 200:
                    bad += 1
            except Exception:
                bad += 1
            local.append(time.perf_counter() - t)
        with lock:
            samples.extend(local)
            errors[0] += bad

    ts = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in ts:
        t.start()
    barrier.wait()
    t0 = time.perf_counter()
    for t in ts:
        t.join()
    return samples, time.perf_counter() - t0, errors[0]


def bench_http(quick: bool) -> dict:
    n = 300 if quick else 3000
    tmp = tempfile.mkdtemp(prefix="idcore-bench-http-")
    out: dict = {}
    try:
        core, w = build(tmp)
        srv = IdentityServer(core, host="127.0.0.1", port=0, max_connections=256).start()
        host, port = srv.address
        login = core.auth.login("acme", "root", PASSWORD)
        token, org, alice = login.tokens.access_token, w["org"], w["alice"]
        check_body = json.dumps({"subject": alice, "action": "doc.read", "resource": "doc:d1"}).encode()
        me_body = json.dumps({"action": "doc.read", "resource": "doc:d1"}).encode()

        def mk(kind: str):
            def factory():
                c = Conn(host, port, token, org)
                if kind == "healthz":
                    return lambda: c.call("GET", "/healthz", headers={})
                if kind == "me":
                    return lambda: c.call("GET", "/v1/me")
                if kind == "check":
                    return lambda: c.call("POST", f"/v1/orgs/{org}/authz/check", check_body)
                if kind == "self_check":
                    return lambda: c.call("POST", "/v1/me/authz/check", me_body)
                raise ValueError(kind)
            return factory

        out["roundtrip_1_connection"] = {}
        for kind in ("healthz", "me", "check", "self_check"):
            s, wall, bad = run_threads(1, n, mk(kind))
            out["roundtrip_1_connection"][kind] = {**summarize(s, wall), "non_200": bad}
        out["concurrent"] = {}
        for kind in ("me", "check"):
            out["concurrent"][kind] = {}
            for threads in (1, 2, 4, 8, 16):
                per = max(20, n // threads) if threads > 1 else n
                s, wall, bad = run_threads(threads, per, mk(kind))
                out["concurrent"][kind][str(threads)] = {**summarize(s, wall), "non_200": bad, "threads": threads}
        # logins over HTTP are CPU bound (Argon2id at production cost); measure with a small pool
        login_body = json.dumps({"org": "acme", "username": "alice", "password": PASSWORD}).encode()

        def mk_login():
            c = http.client.HTTPConnection(host, port, timeout=60)

            def go():
                c.request("POST", "/v1/auth/login", body=login_body, headers={"Content-Type": "application/json"})
                r = c.getresponse()
                r.read()
                return r.status
            return go
        out["concurrent"]["login"] = {}
        for threads in (1, 2, 4):
            s, wall, bad = run_threads(threads, 4 if quick else 10, mk_login)
            out["concurrent"]["login"][str(threads)] = {**summarize(s, wall), "non_200": bad, "threads": threads}
        srv.shutdown(grace=2)
        core.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="small iteration counts (smoke test only; numbers are noisy)")
    ap.add_argument("--out", default=str(Path(__file__).with_name("results.json")))
    a = ap.parse_args()
    started = time.time()
    res = {"environment": environment(), "quick": a.quick, "core": bench_core(a.quick), "http": bench_http(a.quick)}
    res["environment"]["loadavg_end"] = os.getloadavg()
    res["duration_s"] = round(time.time() - started, 1)
    Path(a.out).write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
