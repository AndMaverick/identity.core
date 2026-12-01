"""Generate the route table of docs/API.md from the router, so the reference cannot drift from the code.

    python tools/gen_api_doc.py          # rewrite docs/API.md between the markers
    python tools/gen_api_doc.py --check  # exit 1 if docs/API.md is out of date
"""

from __future__ import annotations

import inspect
import re
import sys
from pathlib import Path

from identity_core.server import app as _app  # noqa: F401  (registers routes)
from identity_core.server import routes_admin, routes_public, routes_scim  # noqa: F401
from identity_core.server.routes import REGISTRY

BEGIN, END = "<!-- routes:begin (produced by tools/gen_api_doc.py) -->", "<!-- routes:end -->"
PERM = re.compile(r'"(org\.[a-z]+\.[a-z]+)"')
GROUPS = [
    ("Operations and discovery", lambda r: r.pattern in ("/healthz", "/readyz", "/metrics") or r.pattern.startswith("/.well-known")),
    ("Authentication", lambda r: r.pattern.startswith("/v1/auth")),
    ("OAuth 2.0 and OpenID Connect", lambda r: r.pattern.startswith("/v1/oauth")),
    ("Federation (relying party)", lambda r: r.pattern.startswith("/v1/federation")),
    ("Self service", lambda r: r.pattern.startswith("/v1/me")),
    ("Operator", lambda r: r.pattern.startswith("/v1/operator")),
    ("SCIM 2.0", lambda r: r.pattern.startswith("/scim")),
    ("Tenant administration", lambda r: r.pattern.startswith("/v1/orgs")),
]


def summary(handler) -> str:
    doc = inspect.getdoc(handler)
    return doc.splitlines()[0].rstrip(".") if doc else handler.__name__.replace("_", " ")


def permissions(handler) -> str:
    found = sorted(set(PERM.findall(inspect.getsource(handler))))
    return ", ".join(f"`{p}`" for p in found) if found else ""


def render() -> str:
    out = [BEGIN, "", f"{len(REGISTRY.routes)} routes. Columns: authentication class, rate-limit class, request body type, tenant permission checked through the authorization engine.", ""]
    used: set[int] = set()
    for title, pred in GROUPS:
        rs = [r for r in REGISTRY.routes if pred(r) and id(r) not in used]
        used.update(id(r) for r in rs)
        if not rs:
            continue
        out += [f"### {title}", "", "| Method | Path | Auth | Limit | Body | Permission | Handler |", "|---|---|---|---|---|---|---|"]
        for r in rs:
            out.append(f"| {r.method} | `{r.pattern}` | {r.auth} | {r.limit} | {r.body} | {permissions(r.handler)} | {summary(r.handler)} |")
        out.append("")
    assert len(used) == len(REGISTRY.routes), "a route is not covered by any group"
    out.append(END)
    return "\n".join(out)


def main() -> int:
    path = Path(__file__).resolve().parent.parent / "docs" / "API.md"
    text = path.read_text()
    a, b = text.index(BEGIN), text.index(END) + len(END)
    new = text[:a] + render() + text[b:]
    if "--check" in sys.argv:
        if new != text:
            print("docs/API.md is out of date: run python tools/gen_api_doc.py")
            return 1
        return 0
    path.write_text(new)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
