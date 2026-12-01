"""The documentation set stays honest: generated reference matches the router, internal links resolve, and the
repository rules (no em dashes, no tool attribution in files) hold for every text file."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EM_DASH = chr(0x2014)
TEXT = (".md", ".py", ".toml", ".yml", ".yaml", ".txt", ".sql", ".sh", ".lock", ".json", ".cfg", ".service")


def tracked_text_files() -> list[Path]:
    skip = {".venv", ".git", ".hypothesis", ".ruff_cache", ".mypy_cache", "__pycache__", ".pytest_cache", "identity_core.egg-info"}
    out = []
    for p in ROOT.rglob("*"):
        if p.is_file() and not (set(p.relative_to(ROOT).parts) & skip) and (p.suffix in TEXT or p.name in ("Dockerfile", "LICENSE", ".gitignore", ".dockerignore")):
            if not p.name.endswith((".db", ".coverage")) and p.name not in (".coverage",):
                out.append(p)
    return out


def test_api_reference_matches_the_router():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "gen_api_doc.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_no_em_dashes_anywhere():
    bad = [str(p.relative_to(ROOT)) for p in tracked_text_files() if p.name != "check_hygiene.sh" and EM_DASH in p.read_text(errors="ignore")]
    assert bad == []


def test_markdown_relative_links_resolve():
    link = re.compile(r"\[[^\]]*\]\(([^)#\s]+)(?:#[^)]*)?\)")
    broken = []
    for md in ROOT.rglob("*.md"):
        if ".venv" in md.parts or ".git" in md.parts:
            continue
        for target in link.findall(md.read_text()):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if not (md.parent / target).resolve().exists():
                broken.append(f"{md.relative_to(ROOT)} -> {target}")
    assert broken == []


def test_documents_named_in_the_readme_exist():
    text = (ROOT / "README.md").read_text()
    for name in re.findall(r"\]\(([A-Za-z0-9_./-]+\.md)\)", text):
        assert (ROOT / name).is_file(), name


def test_every_migration_is_described_in_the_data_model():
    text = (ROOT / "docs" / "DATA_MODEL.md").read_text()
    from identity_core.db import latest_version

    assert f"schema versions 1 to {latest_version()}" in text
