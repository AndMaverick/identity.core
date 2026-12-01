"""Generate the software bill of materials (CycloneDX 1.5 JSON), docs/DEPENDENCIES.md and the version lock files from the installed environment.

    python tools/gen_sbom.py          # writes sbom.cdx.json, docs/DEPENDENCIES.md, requirements.lock, requirements-dev.lock
    python tools/gen_sbom.py --check  # exit 1 if either file would change

Runtime components are the transitive closure of the `identity-core` requirements (without extras). Development
tools (the `dev` extra) are listed separately in DEPENDENCIES.md and as `scope: excluded` components in the SBOM.
The output is deterministic for a given environment: no timestamp and a serial number derived from the content.
Licence data is read from package metadata (`License-Expression`, `License`, then trove classifiers); a package
that declares none is reported as "not declared", never guessed.
"""

from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = "identity-core"


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def req_name(req: str) -> str:
    return norm(re.split(r"[ ;<>=!~(\[]", req.strip(), maxsplit=1)[0])


def licence(d: md.Distribution) -> str:
    m = d.metadata
    expr = m.get("License-Expression")
    if expr:
        return expr
    lic = (m.get("License") or "").strip()
    if lic and len(lic) < 80 and "\n" not in lic:
        return lic
    cls = [c.split("::")[-1].strip() for c in (m.get_all("Classifier") or []) if c.startswith("License ::")]
    return " / ".join(cls) if cls else "not declared"


def closure(roots: list[str], *, extras: tuple[str, ...] = ()) -> dict[str, md.Distribution]:
    seen: dict[str, md.Distribution] = {}
    stack = list(roots)
    while stack:
        name = norm(stack.pop())
        if name in seen:
            continue
        try:
            d = md.distribution(name)
        except md.PackageNotFoundError:
            continue
        seen[name] = d
        for r in d.requires or []:
            if "extra ==" in r:
                if name == PROJECT and any(f'extra == "{e}"' in r or f"extra == '{e}'" in r for e in extras):
                    stack.append(req_name(r))
                continue
            stack.append(req_name(r))
    return seen


def purl(d: md.Distribution) -> str:
    return f"pkg:pypi/{norm(d.metadata['Name'])}@{d.version}"


def component(d: md.Distribution, scope: str) -> dict:
    lic = licence(d)
    c: dict = {"type": "library", "bom-ref": purl(d), "name": norm(d.metadata["Name"]), "version": d.version, "purl": purl(d), "scope": scope}
    if lic != "not declared":
        c["licenses"] = [{"expression": lic}] if re.search(r"\b(OR|AND|WITH)\b", lic) else [{"license": {"name": lic}}]
    return c


def build() -> tuple[dict, str]:
    me = md.distribution(PROJECT)
    runtime = closure([PROJECT])
    dev = closure([PROJECT], extras=("dev",))
    runtime_deps = {k: v for k, v in runtime.items() if k != PROJECT}
    dev_only = {k: v for k, v in dev.items() if k != PROJECT and k not in runtime}
    comps = [component(d, "required") for _, d in sorted(runtime_deps.items())]
    comps += [component(d, "excluded") for _, d in sorted(dev_only.items())]
    graph = [{"ref": f"pkg:pypi/{PROJECT}@{me.version}", "dependsOn": sorted(purl(runtime[req_name(r)]) for r in (me.requires or []) if "extra ==" not in r and req_name(r) in runtime)}]
    for _k, d in sorted(runtime_deps.items()):
        graph.append({"ref": purl(d), "dependsOn": sorted(purl(runtime[req_name(r)]) for r in (d.requires or []) if "extra ==" not in r and req_name(r) in runtime)})
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": f"pkg:pypi/{PROJECT}@{me.version}", "name": PROJECT, "version": me.version,
                          "licenses": [{"license": {"name": "Proprietary. Copyright (c) 2026 AndMaverick LLC. All rights reserved."}}]},
            "tools": {"components": [{"type": "application", "name": "tools/gen_sbom.py"}]},
        },
        "components": comps, "dependencies": graph,
    }
    body = json.dumps(doc, indent=2, sort_keys=True)
    doc["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, hashlib.sha256(body.encode()).hexdigest()))
    md_lines = [
        "# Dependencies and licences", "",
        "Produced by `tools/gen_sbom.py` from the installed environment (see also `sbom.cdx.json`, CycloneDX 1.5). Licences are as declared in each package's own metadata; \"not declared\" means the package metadata carries none. This is an inventory, not legal advice.", "",
        "## Runtime (shipped in the container image)", "", "| Package | Version | Licence |", "|---|---|---|",
    ]
    md_lines += [f"| {norm(d.metadata['Name'])} | {d.version} | {licence(d)} |" for _, d in sorted(runtime_deps.items())]
    md_lines += ["", "## Development and verification tools (not shipped)", "", "| Package | Version | Licence |", "|---|---|---|"]
    md_lines += [f"| {norm(d.metadata['Name'])} | {d.version} | {licence(d)} |" for _, d in sorted(dev_only.items())]
    md_lines += ["", "No third-party source code is vendored in this repository. The Python standard library is used under the PSF licence.", ""]
    return doc, "\n".join(md_lines)


def lock_files() -> dict[Path, str]:
    runtime = {k: v for k, v in closure([PROJECT]).items() if k != PROJECT}
    full = {k: v for k, v in closure([PROJECT], extras=("dev",)).items() if k != PROJECT}
    head = "# Exact versions resolved in the development environment by tools/gen_sbom.py. Versions only: no hashes are recorded.\n"
    pins = lambda ds: "".join(f"{k}=={d.version}\n" for k, d in sorted(ds.items()))  # noqa: E731
    return {ROOT / "requirements.lock": head + pins(runtime), ROOT / "requirements-dev.lock": head + pins(full)}


def main() -> int:
    doc, md_text = build()
    sbom = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    targets = {ROOT / "sbom.cdx.json": sbom, ROOT / "docs" / "DEPENDENCIES.md": md_text, **lock_files()}
    if "--check" in sys.argv:
        bad = [p.name for p, t in targets.items() if not p.exists() or p.read_text() != t]
        if bad:
            print("out of date:", ", ".join(bad))
            return 1
        return 0
    for p, t in targets.items():
        p.write_text(t)
    print(f"{len(doc['components'])} components")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
