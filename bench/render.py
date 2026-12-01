"""Render bench results (JSON written by bench_identity.py) as Markdown tables.

    python bench/render.py bench/results.json [bench/results_run2.json ...]
    python bench/render.py --update docs/BENCHMARKS.md bench/results.json ...   # replace the block between the markers
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BEGIN, END = "<!-- results:begin (produced by bench/render.py) -->", "<!-- results:end -->"
LABELS = {
    "password/hash": "Argon2id hash (m=64 MiB, t=3, p=4)", "password/verify": "Argon2id verify (same parameters)",
    "login": "Full login: lookup, verify, session, token set (in process)", "token_verify": "Access token verification (in process)",
    "authz/rbac_group_uncached": "Authorization, RBAC via group, uncached", "authz/rbac_cached": "Authorization, same check, cache hit",
    "authz/default_deny_uncached": "Authorization, default deny, uncached", "authz/rebac_3_hops_uncached": "Authorization, RBAC + ReBAC 3 parents, uncached",
    "authz/rebac_only_3_hops_uncached": "Authorization, ReBAC only, 3 parent hops, uncached",
    "simulate": "Simulate one hypothetical change and one query",
}


def label(path: str) -> str:
    if path in LABELS:
        return LABELS[path]
    if path.startswith("policy/"):
        return f"Policy evaluation, {path.split('/')[1].replace('_statements_uncached', '')} statement(s), all but the last with a false condition, uncached"
    if path.startswith("roundtrip_1_connection/"):
        return f"HTTP round trip, 1 connection: {path.split('/')[1]}"
    if path.startswith("concurrent/"):
        _, kind, n = path.split("/")
        return f"HTTP {kind}, {n} concurrent client thread(s)"
    return path


def rows(section: dict, prefix: str = "") -> list[tuple[str, dict]]:
    out = []
    for k, v in section.items():
        path = f"{prefix}/{k}" if prefix else k
        if isinstance(v, dict) and "ops_per_s" in v:
            out.append((path, v))
        elif isinstance(v, dict):
            out.extend(rows(v, path))
    return out


def render_one(name: str, d: dict) -> str:
    e = d["environment"]
    lines = [f"#### {name}", "",
             f"{e['cpu']}, {e['cpu_count']} vCPU, {e['mem_total_mib']} MiB, Python {e['python']}, argon2-cffi {e['argon2_cffi']}, cryptography {e['cryptography']}. "
             f"Load average (1, 5, 15 min) at start {', '.join(f'{x:.2f}' for x in e['loadavg_start'])}; at end {', '.join(f'{x:.2f}' for x in e['loadavg_end'])}. Duration {d['duration_s']} s.", "",
             "| Measurement | n | p50 ms | p95 ms | p99 ms | max ms | ops/s |", "|---|---:|---:|---:|---:|---:|---:|"]
    for sec in ("core", "http"):
        for path, v in rows(d[sec]):
            if path.startswith("password/") is False and path.startswith("policy/") is False:
                pass
            lines.append(f"| {label(path)} | {v['n']} | {v['p50_ms']:.3f} | {v['p95_ms']:.3f} | {v['p99_ms']:.3f} | {v['max_ms']:.3f} | {v['ops_per_s']:.0f} |")
    bad = sum(v.get("non_200", 0) for _, v in rows(d["http"]))
    lines += ["", f"Non-200 responses during the HTTP sections: {bad}.", ""]
    return "\n".join(lines)


def main() -> int:
    args = sys.argv[1:]
    target = None
    if args and args[0] == "--update":
        target, args = Path(args[1]), args[2:]
    names = {"results": "Run 1 (bench/results.json)", "results_run2": "Run 2 (bench/results_run2.json)"}
    blocks = [render_one(names.get(Path(a).stem, Path(a).stem), json.loads(Path(a).read_text())) for a in args]
    text = "\n".join(blocks)
    if target:
        t = target.read_text()
        a, b = t.index(BEGIN), t.index(END)
        target.write_text(t[: a + len(BEGIN)] + "\n\n" + text + "\n" + t[b:])
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
