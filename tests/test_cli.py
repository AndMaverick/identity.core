"""Command line interface: every command, exit statuses, secret handling, backup and restore."""

from __future__ import annotations

import io
import json
import sqlite3

import pytest

from identity_core import cli
from identity_core.db import latest_version
from identity_core.vault import KeyVault
from tests.conftest import STRONG

ARGON = {"IDENTITY_CORE_PASSWORD_TIME_COST": "1", "IDENTITY_CORE_PASSWORD_MEMORY_KIB": "8", "IDENTITY_CORE_PASSWORD_PARALLELISM": "1",
         "IDENTITY_CORE_ALLOW_WEAK_PASSWORD_PARAMS": "1"}


@pytest.fixture
def env(tmp_path):
    return {"IDENTITY_CORE_DB_PATH": str(tmp_path / "id.db"), "IDENTITY_CORE_MASTER_KEY": KeyVault.generate().export_b64(),
            "IDENTITY_CORE_OPERATOR_TOKEN": "t" * 40, "IDENTITY_CORE_ISSUER": "http://idp.test", **ARGON}


def run(*argv, env, stdin: str = "", config: str | None = None):
    out, err = io.StringIO(), io.StringIO()
    args = (["--config", config] if config else []) + list(argv)
    code = cli.main(args, out=out, err=err, stdin=io.StringIO(stdin), env=env)
    return code, (json.loads(out.getvalue()) if out.getvalue().strip() else None), err.getvalue()


def test_version_and_keygen_never_repeat_themselves(env):
    code, v, _ = run("version", env=env)
    assert code == 0 and v["version"] and v["schema_version"] == latest_version()
    _, a, _ = run("keygen", env=env)
    _, b, _ = run("keygen", env=env)
    assert a["IDENTITY_CORE_MASTER_KEY"] != b["IDENTITY_CORE_MASTER_KEY"] and len(a["IDENTITY_CORE_OPERATOR_TOKEN"]) >= 48
    KeyVault.from_b64(a["IDENTITY_CORE_MASTER_KEY"])  # a key the vault accepts


def test_check_config_reports_problems_and_hides_secrets(env):
    code, out, _ = run("check-config", env=env)
    assert code == 0 and out["ok"] and out["settings"]["master_key"] == "[set]" and env["IDENTITY_CORE_MASTER_KEY"] not in json.dumps(out)
    code, _, err = run("check-config", env={**env, "IDENTITY_CORE_OPERATOR_TOKEN": "short"})
    assert code == 1 and "OPERATOR_TOKEN" in err
    code, out, _ = run("check-config", env={**env, "IDENTITY_CORE_HOST": "0.0.0.0", "IDENTITY_CORE_TRUST_FORWARDED_FOR": "true"})
    assert code == 0 and len(out["warnings"]) == 2
    assert run("check-config", env={**env, "IDENTITY_CORE_NOPE": "1"})[0] == 0  # unrelated variables are ignored
    code, _, err = run("check-config", env={**env, "IDENTITY_CORE_PORT": "notanumber"})
    assert code == 1 and "error" in err


def test_config_file_is_read_and_environment_overrides_it(env, tmp_path):
    f = tmp_path / "c.toml"
    f.write_text('port = 9001\nissuer = "http://from-file.test"\n')
    code, out, _ = run("check-config", env=env, config=str(f))
    assert code == 0 and out["settings"]["port"] == 9001 and out["settings"]["issuer"] == "http://idp.test"
    f.write_text("bogus_setting = 1\n")
    assert run("check-config", env=env, config=str(f))[0] == 1
    assert run("check-config", env=env, config=str(tmp_path / "missing.toml"))[0] == 1


def test_migrate_is_idempotent_and_reports_integrity(env):
    for _ in range(2):
        code, out, _ = run("migrate", env=env)
        assert code == 0 and out["schema_version"] == latest_version() and out["integrity"] == ["ok"]


def test_org_create_reads_the_password_from_stdin_or_file_never_argv(env, tmp_path):
    code, out, _ = run("org", "create", "--slug", "acme", "--name", "Acme", "--admin-username", "root", "--admin-email", "r@acme.test", "--password-stdin",
                       env=env, stdin=STRONG + "\n")
    assert code == 0 and out["organization"]["slug"] == "acme" and out["admin"]["username"] == "root" and STRONG not in json.dumps(out)
    pf = tmp_path / "pw"
    pf.write_text(STRONG + "\n")
    code, out, _ = run("org", "create", "--slug", "beta", "--name", "Beta", "--admin-username", "boss", "--password-file", str(pf), env=env)
    assert code == 0
    code, _, err = run("org", "create", "--slug", "gamma", "--name", "G", "--admin-username", "x", env=env)
    assert code == 1 and "password" in err  # no terminal and no source: refuse instead of inventing one
    code, _, err = run("org", "create", "--slug", "acme", "--name", "Again", env=env)
    assert code == 1 and err.startswith("error:")
    code, _, err = run("org", "create", "--slug", "d", "--name", "D", "--admin-username", "u", "--password-stdin", env=env, stdin="short\n")
    assert code == 1
    _, listing, _ = run("org", "list", env=env)
    assert [o["slug"] for o in listing["items"]] == ["acme", "beta"]


def test_the_cli_requires_a_master_key(env):
    env = {k: v for k, v in env.items() if k != "IDENTITY_CORE_MASTER_KEY"}
    code, _, err = run("org", "list", env=env)
    assert code == 1 and "MASTER_KEY" in err


def test_key_lifecycle(env):
    _, keys, _ = run("keys", "list", env=env)
    assert [k["state"] for k in keys["items"]] == ["active"]
    first = keys["items"][0]["kid"]
    _, staged, _ = run("keys", "stage", env=env)
    code, _, err = run("keys", "rotate", "--overlap-seconds", "120", env=env)
    assert code == 1 and "overlap must be at least" in err  # shorter than a token can live: refused
    _, rot, _ = run("keys", "rotate", env=env)
    assert rot["active"] == staged["staged"] and rot["retired"] == first
    states = {k["kid"]: k["state"] for k in run("keys", "list", env=env)[1]["items"]}
    assert states[first] == "retired" and states[rot["active"]] == "active"
    code, out, _ = run("keys", "revoke", "--kid", rot["active"], env=env)
    assert code == 0 and out["replacement"]
    assert run("keys", "revoke", env=env)[0] == 1
    assert run("keys", "revoke", "--kid", "nope", env=env)[0] == 1
    assert run("keys", "rotate", "--alg", "HS256", env=env)[0] == 1  # symmetric algorithms are not offered


def test_audit_verify_detects_tampering_and_truncation(env):
    run("org", "create", "--slug", "acme", "--name", "Acme", "--admin-username", "root", "--password-stdin", env=env, stdin=STRONG)
    code, out, _ = run("audit-verify", env=env)
    assert code == 0 and out["ok"] and out["results"][0]["count"] >= 2
    head, count = out["results"][0]["head"], out["results"][0]["count"]
    assert run("audit-verify", "--org", "acme", "--expect-head", head, "--expect-count", str(count), env=env)[0] == 0
    assert run("audit-verify", "--expect-count", str(count + 1), env=env)[0] == 1
    assert run("audit-verify", "--expect-head", "0" * 64, env=env)[0] == 1
    db = sqlite3.connect(env["IDENTITY_CORE_DB_PATH"])
    db.execute("UPDATE audit_log SET detail='{\"x\":1}' WHERE seq=2")
    db.commit()
    db.close()
    code, out, _ = run("audit-verify", env=env)
    assert code == 1 and out["ok"] is False and out["results"][0]["bad_seq"] == 2 and "MAC" in out["results"][0]["reason"]
    assert run("audit-verify", "--org", "ghost", env=env)[0] == 1


def test_prune(env):
    code, out, _ = run("prune", env=env)
    assert code == 0 and out["sessions_expired"] == 0


def test_backup_restore_round_trip_keeps_data_and_chain(env, tmp_path):
    run("org", "create", "--slug", "acme", "--name", "Acme", "--admin-username", "root", "--password-stdin", env=env, stdin=STRONG)
    bak = tmp_path / "backups" / "b1.db"
    code, out, _ = run("backup", str(bak), env=env)
    assert code == 0 and out["ok"] and out["integrity"] == ["ok"] and (bak.stat().st_mode & 0o777) == 0o600
    code, _, err = run("backup", str(bak), env=env)
    assert code == 1 and "already exists" in err  # never silently overwrite a backup
    run("org", "create", "--slug", "later", "--name", "Later", env=env)
    assert len(run("org", "list", env=env)[1]["items"]) == 2
    code, _, err = run("restore", str(bak), env=env)
    assert code == 1 and "--force" in err
    code, out, _ = run("restore", str(bak), "--force", env=env)
    assert code == 0 and out["ok"] and out["previous"].endswith(".before-restore")
    assert [o["slug"] for o in run("org", "list", env=env)[1]["items"]] == ["acme"]
    assert run("audit-verify", env=env)[0] == 0
    code, out, _ = run("restore", str(bak), "--force", "--discard-previous", env=env)
    assert code == 0 and out["previous"] is None


def test_restore_refuses_bad_inputs(env, tmp_path):
    assert run("restore", str(tmp_path / "missing.db"), env=env)[0] == 1
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"this is not a database" * 100)
    assert run("restore", str(junk), "--force", env=env)[0] == 1
    other = tmp_path / "other.db"
    c = sqlite3.connect(other)
    c.execute("CREATE TABLE t(x)")
    c.commit()
    c.close()
    code, _, err = run("restore", str(other), "--force", env=env)
    assert code == 1 and "schema_migrations" in err
    newer = tmp_path / "newer.db"
    c = sqlite3.connect(newer)
    c.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, name TEXT, checksum TEXT, applied_at REAL)")
    c.execute("INSERT INTO schema_migrations VALUES(?, 'future', 'x', 0)", (latest_version() + 5,))
    c.commit()
    c.close()
    code, _, err = run("restore", str(newer), "--force", env=env)
    assert code == 1 and "newer" in err
    assert not (tmp_path / "id.db").exists()  # a refused restore leaves nothing behind


def test_restore_refuses_while_a_server_holds_the_database(env, tmp_path):
    from identity_core.config import Settings
    from identity_core.core import Core

    run("migrate", env=env)
    bak = tmp_path / "b.db"
    run("backup", str(bak), env=env)
    core = Core.open(Settings.load(None, env))
    try:
        code, _, err = run("restore", str(bak), "--force", env=env)
        assert code == 1 and "another process" in err
        code, out, _ = run("backup", str(tmp_path / "live.db"), env=env)  # a live backup is allowed
        assert code == 0 and out["ok"]
    finally:
        core.close()


def test_usage_errors_exit_with_status_two(env):
    for argv in ([], ["nonsense"], ["keys", "explode"], ["org"], ["org", "create"]):
        assert cli.main(argv, out=io.StringIO(), err=io.StringIO(), env=env) == 2
    assert cli.main(["--help"], out=io.StringIO(), err=io.StringIO(), env=env) == 0
