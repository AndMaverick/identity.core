"""The repository hygiene gate (tools/check_hygiene.sh) must keep working, and neither it nor anything else in the
repository may store the forbidden attribution terms in plain text.

The terms are held here ROT13-encoded for the same reason they are in the script: this file is scanned too."""

from __future__ import annotations

import codecs
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "check_hygiene.sh"
ENCODED_TERMS = ("pynhqr", "naguebcvp", "pb-nhguberq-ol", "trarengrq ol", "pungtcg", "bcranv")
TERMS = tuple(codecs.decode(t, "rot13") for t in ENCODED_TERMS)
EM_DASH = chr(0x2014)

pytestmark = pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="needs git and bash")


def run_in(tmp: Path, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Copy the script into a throwaway git work tree holding `files` and run it there."""
    (tmp / "tools").mkdir()
    shutil.copy(SCRIPT, tmp / "tools" / "check_hygiene.sh")
    for name, text in files.items():
        (tmp / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp / name).write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
    return subprocess.run(["bash", "tools/check_hygiene.sh"], cwd=tmp, capture_output=True, text=True, timeout=60)


def test_the_repository_passes_its_own_gate():
    r = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and r.stdout.strip() == "hygiene ok", r.stdout + r.stderr


def test_the_terms_decode_to_what_the_gate_is_meant_to_catch():
    assert len(TERMS) == 6 and all(t == t.lower() and t.isascii() for t in TERMS) and len(set(TERMS)) == 6


def test_no_tracked_or_untracked_file_stores_a_forbidden_term_in_plain_text():
    files = subprocess.run(["git", "ls-files", "-z", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\0")
    offenders = []
    for name in filter(None, files):
        p = ROOT / name
        if not p.is_file() or name.startswith(".venv/"):
            continue
        try:
            text = p.read_text(encoding="utf-8").lower()
        except UnicodeDecodeError:
            continue
        offenders += [(name, t) for t in TERMS if t in text]
    assert not offenders, offenders


def test_the_gate_script_itself_holds_only_encoded_terms():
    text = SCRIPT.read_text().lower()
    assert not any(t in text for t in TERMS)
    assert all(e in text for e in ENCODED_TERMS[:1])  # the encoded form is what the script actually uses


@pytest.mark.parametrize("term", TERMS)
@pytest.mark.parametrize("variant", [str.lower, str.upper, str.title])
def test_every_denied_term_is_detected_in_any_letter_case(tmp_path, term, variant):
    r = run_in(tmp_path, {"notes/readme.txt": f"written with help from {variant(term)} today\n"})
    assert r.returncode == 1 and "attribution term found" in r.stdout, (term, r.stdout, r.stderr)


def test_a_detected_term_in_a_file_name_with_spaces_is_still_found(tmp_path):
    r = run_in(tmp_path, {"my notes/a file.txt": f"{TERMS[0]}\n"})
    assert r.returncode == 1 and "attribution term found" in r.stdout


def test_clean_tree_passes(tmp_path):
    r = run_in(tmp_path, {"a.txt": "nothing to see here\n", "dir/b.py": "print('ok')\n"})
    assert r.returncode == 0 and r.stdout.strip() == "hygiene ok", r.stdout + r.stderr


def test_other_rules_still_fire(tmp_path):
    cases = {
        "em dash found": f"a {EM_DASH} b\n",
        "private key material found": "-----BEGIN " + "RSA PRIVATE KEY-----\n",
        "dollar figure found": "costs $" + "100 total\n",
    }
    for i, (message, text) in enumerate(cases.items()):
        sub = tmp_path / f"case{i}"
        sub.mkdir()
        r = run_in(sub, {"doc.txt": text})
        assert r.returncode == 1 and message in r.stdout, (message, r.stdout)


def test_a_gate_that_scans_nothing_does_not_pass(tmp_path):
    (tmp_path / "tools").mkdir()
    shutil.copy(SCRIPT, tmp_path / "tools" / "check_hygiene.sh")  # no git work tree here: nothing can be listed
    r = subprocess.run(["bash", "tools/check_hygiene.sh"], cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "hygiene ok" not in r.stdout
