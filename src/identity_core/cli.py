"""Command line interface: `identity-core <command>`.

Secrets are never accepted as command line arguments (they would appear in process listings and shell history): the master key
and operator token come from the environment or the config file, and a password is read from a file descriptor, a file or the
terminal. Every command returns a process exit status and prints JSON on standard output, so it is scriptable.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import secrets
import sqlite3
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import IO, Any

from . import __version__
from .config import Settings
from .core import Core
from .db import create_private_file, latest_version, open_database, schema_version
from .errors import DatabaseLockedError, IdentityError

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2


class CliError(Exception):
    pass


def _emit(out: IO[str], obj: Any) -> None:
    out.write(json.dumps(obj, indent=2, sort_keys=True, default=str) + "\n")


def _read_password(args: argparse.Namespace, stdin: IO[str]) -> str:
    if args.password_file:
        text = Path(args.password_file).read_text()
        return text.rstrip("\r\n")
    if args.password_stdin:
        return stdin.readline().rstrip("\r\n")
    if stdin.isatty():
        first, second = getpass.getpass("Password: "), getpass.getpass("Repeat: ")
        if first != second:
            raise CliError("passwords do not match")
        return first
    raise CliError("provide the password with --password-file or --password-stdin")


def _settings(args: argparse.Namespace, env: dict[str, str]) -> Settings:
    return Settings.load(args.config, env)


def _open(args: argparse.Namespace, env: dict[str, str]) -> Core:
    s = _settings(args, env)
    if not s.master_key:
        raise CliError("IDENTITY_CORE_MASTER_KEY is required")
    return Core.open(s)


# ------------------------------------------------------------------ commands
def cmd_version(args, out, stdin, env) -> int:
    _emit(out, {"version": __version__, "schema_version": latest_version()})
    return EXIT_OK


def cmd_keygen(args, out, stdin, env) -> int:
    """Generate a master key and an operator token. They are printed once and stored nowhere."""
    _emit(out, {
        "IDENTITY_CORE_MASTER_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="),
        "IDENTITY_CORE_OPERATOR_TOKEN": secrets.token_urlsafe(48),
    })
    return EXIT_OK


def cmd_check_config(args, out, stdin, env) -> int:
    s = _settings(args, env)
    s.validate_for_serving()
    shown = {k: ("[set]" if k in ("master_key", "operator_token") and v else v) for k, v in vars(s).items()}
    warnings = []
    if s.issuer.startswith("http://") and s.host not in ("127.0.0.1", "::1", "localhost"):
        warnings.append("issuer is plain http while listening on a non-loopback address; terminate TLS in front and use an https issuer")
    if s.trust_forwarded_for:
        warnings.append("trust_forwarded_for is on: only enable it behind a proxy that overwrites X-Forwarded-For")
    _emit(out, {"ok": True, "settings": shown, "warnings": warnings})
    return EXIT_OK


def cmd_migrate(args, out, stdin, env) -> int:
    s = _settings(args, env)
    db = open_database(s.db_path, synchronous=s.synchronous)
    try:
        _emit(out, {"schema_version": schema_version(db), "integrity": db.integrity_check()})
    finally:
        db.close()
    return EXIT_OK


def cmd_serve(args, out, stdin, env) -> int:
    from .server.http import IdentityServer

    s = _settings(args, env)
    s.validate_for_serving()
    core = Core.open(s)
    try:
        IdentityServer(core).serve_forever()
    finally:
        core.close()
    return EXIT_OK


def cmd_org_create(args, out, stdin, env) -> int:
    from .authz.repo import ApprovalGrant

    core = _open(args, env)
    try:
        password = _read_password(args, stdin) if args.admin_username else None
        with core.db.tx():  # one transaction: a bad password must not leave an organization without its administrator
            org = core.orgs.create(args.slug, args.name, actor="operator")
            result: dict[str, Any] = {"organization": org}
            if args.admin_username:
                user = core.principals.create_user(org["id"], args.admin_username, password=password, email=args.admin_email, actor="operator")
                core.authz_repo.assign_role(org["id"], user["id"], "org_admin", actor="operator", approved=ApprovalGrant("operator-bootstrap"))
                result["admin"] = user
        _emit(out, result)
    finally:
        core.close()
    return EXIT_OK


def cmd_org_list(args, out, stdin, env) -> int:
    core = _open(args, env)
    try:
        _emit(out, {"items": core.orgs.list(limit=1000)})
    finally:
        core.close()
    return EXIT_OK


def cmd_keys(args, out, stdin, env) -> int:
    core = _open(args, env)
    try:
        if args.action == "rotate":
            new, old = core.keyring.rotate(overlap_seconds=args.overlap_seconds, alg=args.alg)
            _emit(out, {"active": new, "retired": old})
        elif args.action == "stage":
            _emit(out, {"staged": core.keyring.stage_next(args.alg)})
        elif args.action == "revoke":
            if not args.kid:
                raise CliError("--kid is required to revoke")
            _emit(out, {"replacement": core.keyring.revoke(args.kid)})
        else:
            _emit(out, {"items": [{"kid": r.kid, "alg": r.alg, "state": r.state, "created_at": r.created_at, "verify_until": r.verify_until}
                                  for r in core.keyring.records()]})
    finally:
        core.close()
    return EXIT_OK


def cmd_audit_verify(args, out, stdin, env) -> int:
    core = _open(args, env)
    try:
        orgs = [core.orgs.get(args.org)] if args.org else core.orgs.list(limit=1000)
        results = []
        for o in orgs:
            r = core.audit.verify(o["id"], expected_head=args.expect_head, expected_count=args.expect_count)
            results.append({"org": o["slug"], "ok": r.ok, "count": r.count, "head": r.head, "bad_seq": r.bad_seq, "reason": r.reason})
        _emit(out, {"ok": all(r["ok"] for r in results), "results": results})
        return EXIT_OK if all(r["ok"] for r in results) else EXIT_FAIL
    finally:
        core.close()


def cmd_prune(args, out, stdin, env) -> int:
    core = _open(args, env)
    try:
        _emit(out, {"sessions_expired": core.sessions.prune()})
    finally:
        core.close()
    return EXIT_OK


def cmd_backup(args, out, stdin, env) -> int:
    """Consistent online backup (SQLite backup API) with an integrity check of the result. The backup holds secrets in
    sealed form only, but it is still sensitive: it needs the same master key to be usable, and it must be stored with care."""
    s = _settings(args, env)
    dest = Path(args.dest)
    if dest.exists():
        raise CliError(f"{dest} already exists; refusing to overwrite")
    dest.parent.mkdir(parents=True, exist_ok=True)
    create_private_file(dest, exclusive=True)  # 0600 from the first byte; the SQLite backup then writes into this file
    try:
        db = open_database(s.db_path, synchronous=s.synchronous)
    except DatabaseLockedError:
        # a running server holds the single-writer lock: read through SQLite's own backup API without taking it
        src = sqlite3.connect(f"file:{s.db_path}?mode=ro", uri=True)
        tmp = sqlite3.connect(str(dest))
        try:
            src.backup(tmp)
        finally:
            tmp.close()
            src.close()
    else:
        try:
            db.backup(dest)
        finally:
            db.close()
    os.chmod(dest, 0o600)
    check = sqlite3.connect(f"file:{dest}?mode=ro", uri=True)
    try:
        integrity = [r[0] for r in check.execute("PRAGMA integrity_check").fetchall()]
    finally:
        check.close()
    ok = integrity == ["ok"]
    _emit(out, {"ok": ok, "path": str(dest), "bytes": dest.stat().st_size, "integrity": integrity})
    return EXIT_OK if ok else EXIT_FAIL


def cmd_restore(args, out, stdin, env) -> int:
    """Replace the database with a backup. Refuses if the target is open in another process, if the backup fails its integrity
    check, or if it was written by a newer release. The previous database is kept beside it unless --discard-previous."""
    s = _settings(args, env)
    src, dest = Path(args.source), Path(s.db_path)
    if not src.is_file():
        raise CliError(f"{src} not found")
    probe = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    try:
        integrity = [r[0] for r in probe.execute("PRAGMA integrity_check").fetchall()]
        try:
            version = int(probe.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] or 0)
        except sqlite3.OperationalError as exc:
            raise CliError("not an identity.core database (no schema_migrations table)") from exc
    finally:
        probe.close()
    if integrity != ["ok"]:
        raise CliError(f"backup failed its integrity check: {integrity[:3]}")
    newest = latest_version()
    if version > newest:
        raise CliError(f"backup has schema version {version}, newer than this release ({newest})")
    if dest.exists() and not args.force:
        raise CliError(f"{dest} exists; pass --force to replace it")
    if dest.exists():
        try:
            held = open_database(str(dest))  # takes the single-writer lock: fails if a server is running
        except DatabaseLockedError as exc:
            raise CliError("the target database is open in another process; stop the server first") from exc
        held.close()
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=".restore-")
    os.close(fd)
    try:
        tmp = sqlite3.connect(tmp_name)
        srcdb = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
        try:
            srcdb.backup(tmp)
        finally:
            srcdb.close()
            tmp.close()
        os.chmod(tmp_name, 0o600)
        previous = None
        if dest.exists():
            previous = dest.with_name(dest.name + ".before-restore")
            os.replace(dest, previous)
        for suffix in ("-wal", "-shm"):
            Path(str(dest) + suffix).unlink(missing_ok=True)
        os.replace(tmp_name, dest)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    if previous is not None and args.discard_previous:
        previous.unlink()
        previous = None
    db = open_database(str(dest), synchronous=s.synchronous)  # migrates forward when the backup is older
    try:
        result = {"ok": True, "restored_from": str(src), "schema_version": schema_version(db), "previous": str(previous) if previous else None}
    finally:
        db.close()
    _emit(out, result)
    return EXIT_OK


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="identity-core", description="identity.core administration")
    p.add_argument("--config", help="path to a .toml or .json settings file (environment variables IDENTITY_CORE_* override it)")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("version").set_defaults(fn=cmd_version)
    sub.add_parser("keygen", help="print a new master key and operator token").set_defaults(fn=cmd_keygen)
    sub.add_parser("check-config", help="validate settings for serving").set_defaults(fn=cmd_check_config)
    sub.add_parser("migrate", help="apply database migrations and run an integrity check").set_defaults(fn=cmd_migrate)
    sub.add_parser("serve", help="run the HTTP server").set_defaults(fn=cmd_serve)
    sub.add_parser("prune", help="expire stale sessions").set_defaults(fn=cmd_prune)

    org = sub.add_parser("org", help="organizations").add_subparsers(dest="org_command", required=True)
    oc = org.add_parser("create")
    oc.add_argument("--slug", required=True)
    oc.add_argument("--name", required=True)
    oc.add_argument("--admin-username")
    oc.add_argument("--admin-email")
    pw = oc.add_mutually_exclusive_group()
    pw.add_argument("--password-file", help="file holding the administrator password")
    pw.add_argument("--password-stdin", action="store_true", help="read the administrator password from the first line of standard input")
    oc.set_defaults(fn=cmd_org_create)
    org.add_parser("list").set_defaults(fn=cmd_org_list)

    keys = sub.add_parser("keys", help="signing keys")
    keys.add_argument("action", choices=["list", "stage", "rotate", "revoke"])
    keys.add_argument("--kid")
    keys.add_argument("--alg")
    keys.add_argument("--overlap-seconds", type=float)
    keys.set_defaults(fn=cmd_keys)

    av = sub.add_parser("audit-verify", help="verify the tamper-evident audit chain")
    av.add_argument("--org", help="organization id or slug (default: all)")
    av.add_argument("--expect-head", help="head recorded earlier, to detect truncation")
    av.add_argument("--expect-count", type=int)
    av.set_defaults(fn=cmd_audit_verify)

    b = sub.add_parser("backup", help="online consistent backup")
    b.add_argument("dest")
    b.set_defaults(fn=cmd_backup)
    r = sub.add_parser("restore", help="restore a backup (the server must be stopped)")
    r.add_argument("source")
    r.add_argument("--force", action="store_true")
    r.add_argument("--discard-previous", action="store_true")
    r.set_defaults(fn=cmd_restore)
    return p


def main(argv: Sequence[str] | None = None, *, out: IO[str] | None = None, err: IO[str] | None = None, stdin: IO[str] | None = None,
         env: dict[str, str] | None = None) -> int:
    out, err, stdin = out or sys.stdout, err or sys.stderr, stdin or sys.stdin
    env = dict(os.environ if env is None else env)
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0) if isinstance(exc.code, int) else EXIT_USAGE
    try:
        return int(args.fn(args, out, stdin, env))
    except (CliError, IdentityError, ValueError, OSError, sqlite3.Error) as exc:
        err.write(f"error: {exc}\n")
        return EXIT_FAIL


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
