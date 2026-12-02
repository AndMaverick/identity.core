"""A database written by an earlier commit's code is opened by the current code.

The old source tree is extracted from git history (`git archive`), so the old code is the code that was committed then, not a
reconstruction. Commit 2a813c1 is the last one before migration 0004 existed: its database is at schema version 3. The check
creates data with that code (two users, an administrator role, an OAuth client and client refresh tokens), then opens the same
file with the current code. It also records the Round IV defect R4-01 on the old code: the client's refresh token was accepted
at the first-party refresh endpoint (docs/REVIEW.md). The test is skipped when git history or the commit is not available.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PHASE = ROOT / "tests" / "support" / "upgrade_phase.py"
OLD_COMMIT = "2a813c1"  # the commit before f997fc8 added migration 0004_provisioning_binding.sql


def _run(src: Path, phase: str, state: Path, db: Path) -> dict:
    code = ("import sys, runpy; sys.path.insert(0, sys.argv[1]); sys.argv = ['upgrade_phase', *sys.argv[2:]]; "
            f"runpy.run_path({str(PHASE)!r}, run_name='__main__')")
    done = subprocess.run([sys.executable, "-I", "-c", code, str(src), phase, str(state), str(db)],  # noqa: S603
                          capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


@pytest.fixture
def old_tree(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git is not available")
    probe = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{OLD_COMMIT}^{{commit}}"], capture_output=True, check=False)  # noqa: S603, S607
    if probe.returncode != 0:
        pytest.skip(f"commit {OLD_COMMIT} is not in this checkout's history")
    tar = subprocess.run(["git", "-C", str(ROOT), "archive", OLD_COMMIT, "src"], capture_output=True, check=True)  # noqa: S603, S607
    dest = tmp_path / "old"
    dest.mkdir()
    archive = tmp_path / "old.tar"
    archive.write_bytes(tar.stdout)
    with tarfile.open(archive) as tf:
        tf.extractall(dest, filter="data")
    return dest / "src"


def test_database_from_an_earlier_commit_opens_migrates_and_keeps_working(old_tree, tmp_path):
    state, db = tmp_path / "state.json", tmp_path / "id.db"
    before = _run(old_tree, "create", state, db)
    assert str(old_tree) in before["source"] and before["schema_version"] == 3 and before["audit_ok"] is True
    assert before["replay_at_first_party_endpoint"] == "accepted"  # R4-01 as it was in the old code

    after = _run(ROOT / "src", "open", state, db)
    assert after["source"].startswith(str(ROOT / "src"))
    assert after["schema_version"] == 4  # migration 0004 applied on first open
    assert after["logins"] == {"root": True, "uma": True}  # password hashes written by the old code verify
    assert after["first_party_refresh"] == "accepted"
    assert after["audit_ok"] is True  # the hash chain written by the old code still verifies
    assert after["admin_holds_org_users_create"] is True and after["uma_holds_org_users_create"] is False
    assert after["new_write_after_upgrade"] is True
    # R4-01 on data that predates the fix: the old client token is refused at the first-party endpoint, still valid at its own.
    assert after["old_client_token_at_first_party_endpoint"].startswith("refused")
    assert after["old_client_token_at_client_endpoint"] == "accepted"
