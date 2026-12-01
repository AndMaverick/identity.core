"""Measure the repository: source and test sizes, module/class/function counts, suppressions, and (optionally) coverage.

    python tools/measure.py                       # sizes and counts as JSON
    python tools/measure.py --tests               # also collect the test count with pytest (slower)
    python tools/measure.py --coverage cov.json   # include totals from `coverage json -o cov.json`

Definitions (so the numbers can be reproduced and challenged):
  lines        every line in the file, as `wc -l` counts it (blank lines and comments included)
  code lines   non-blank lines that are not comment-only lines (docstring text still counts as code here)
  functions    every `def` and `async def`, including methods and nested functions
  suppressions `# noqa`, `# nosec` and `# type: ignore` comments in src/, each of which is justified inline
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def measure_tree(base: Path) -> dict:
    files = sorted(p for p in base.rglob("*.py") if "__pycache__" not in p.parts)
    lines = code = classes = funcs = 0
    for p in files:
        text = p.read_text()
        lines += text.count("\n") + (0 if text.endswith("\n") or not text else 1)
        code += sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#"))
        tree = ast.parse(text)
        classes += sum(isinstance(n, ast.ClassDef) for n in ast.walk(tree))
        funcs += sum(isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) for n in ast.walk(tree))
    return {"files": len(files), "lines": lines, "code_lines": code, "classes": classes, "functions": funcs}


def count_tests() -> int | None:
    r = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-o", "addopts=", "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True)
    m = re.search(r"(\d+) tests? collected", r.stdout)
    return int(m.group(1)) if m else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tests", action="store_true")
    ap.add_argument("--coverage")
    a = ap.parse_args()
    src = measure_tree(ROOT / "src" / "identity_core")
    tests = measure_tree(ROOT / "tests")
    other = {"bench": measure_tree(ROOT / "bench"), "tools": measure_tree(ROOT / "tools")}
    sql = sum((p.read_text().count("\n")) for p in (ROOT / "src" / "identity_core" / "migrations").glob("*.sql"))
    sup = {"noqa": 0, "nosec": 0, "type_ignore": 0}
    for p in (ROOT / "src").rglob("*.py"):
        t = p.read_text()
        sup["noqa"] += len(re.findall(r"#\s*noqa", t))
        sup["nosec"] += len(re.findall(r"#\s*nosec", t))
        sup["type_ignore"] += len(re.findall(r"#\s*type:\s*ignore", t))
    out: dict = {"source": src, "tests": tests, "bench_and_tools": other, "migrations_sql_lines": sql, "suppressions_in_src": sup}
    if a.tests:
        out["tests_collected"] = count_tests()
    if a.coverage:
        t = json.loads(Path(a.coverage).read_text())["totals"]
        out["coverage"] = {
            "line_percent": round(100 * t["covered_lines"] / t["num_statements"], 2),
            "branch_percent": round(100 * t["covered_branches"] / t["num_branches"], 2),
            "combined_percent": round(t["percent_covered"], 2),
            "statements": t["num_statements"], "missing_statements": t["missing_lines"],
            "branches": t["num_branches"], "missing_branches": t["missing_branches"],
        }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
