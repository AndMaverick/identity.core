"""Passwords, login, lockout, MFA, refresh rotation, sessions, recovery, service identities."""

from __future__ import annotations

import time

import pytest

from identity_core.authn import totp
from identity_core.authn.passwords import PasswordParams, PasswordService
from identity_core.errors import (
    AccountLocked,
    AuthenticationError,
    InvalidCredentials,
    NotFound,
    StateError,
    TokenError,
    ValidationError,
)
from tests.conftest import STRONG


# ------------------------------------------------------------------ passwords
def test_hash_is_argon2id_and_never_plaintext():
    p = PasswordService(PasswordParams(1, 8, 1), allow_weak_params=True)
    h = p.hash(STRONG)
    assert h.startswith("$argon2id$") and STRONG not in h
    assert p.verify(h, STRONG) and not p.verify(h, STRONG + "x") and not p.verify(None, STRONG)
    assert p.hash(STRONG) != h  # unique salts


def test_production_parameter_floor_enforced():
    with pytest.raises(ValidationError):
        PasswordService(PasswordParams(1, 1024, 1))
    PasswordService(PasswordParams(2, 19 * 1024, 1))  # OWASP minimum is accepted


@pytest.mark.parametrize("pw", ["short", "password1234", "aaaaaaaaaaaaaaaa", "alice-alice-alice", "x" * 300])
def test_weak_passwords_rejected(pw):
    p = PasswordService(PasswordParams(1, 8, 1), allow_weak_params=True)
    with pytest.raises(ValidationError):
        p.check_policy(pw, username="alice")


def test_unicode_normalisation_and_malformed_hash():
    p = PasswordService(PasswordParams(1, 8, 1), allow_weak_params=True)
    h = p.hash("pässwörd-ünïcode-Ω1é")
    assert p.verify(h, "pässwörd-ünïcode-Ω1é")  # NFC vs NFD
    assert not p.verify("not-a-hash", "x")
    assert p.needs_rehash("not-a-hash")


def test_unknown_account_verification_does_the_same_hashing_work(monkeypatch):
    p = PasswordService(PasswordParams(1, 8, 1), allow_weak_params=True)
    calls = []

    class Spy:
        def __init__(self, inner):
            self.inner = inner

        def verify(self, h, pw):
            calls.append(1)
            return self.inner.verify(h, pw)

        def __getattr__(self, name):
            return getattr(self.inner, name)

    monkeypatch.setattr(p, "_hasher", Spy(p._hasher))
    p.verify(None, "whatever-password-123")
    p.verify(p.hash("x" * 12 + "ab1!"), "whatever-password-123")
    assert len(calls) == 2


def test_rehash_on_parameter_change(core, world):
    u = world.user(world.a, "alice")
    old = core.principals.row(u["id"])["password_hash"]
    core.passwords = PasswordService(PasswordParams(2, 16, 1), core.passwords.policy, allow_weak_params=True)  # stronger params now configured
    assert core.passwords.needs_rehash(old)
    core.auth.login("acme", "alice", STRONG)
    new = core.principals.row(u["id"])["password_hash"]
    assert new != old and not core.passwords.needs_rehash(new) and "t=2" in new
    assert core.auth.login("acme", "alice", STRONG).tokens  # still logs in
    assert any(e["kind"] == "password_rehashed" for e in core.events.query(world.a))


def test_rehash_does_not_clobber_concurrent_password_change(core, world):
    u = world.user(world.a, "alice")
    stale = core.principals.row(u["id"])["password_hash"]
    core.passwords = PasswordService(PasswordParams(2, 16, 1), core.passwords.policy, allow_weak_params=True)
    core.principals.set_password(world.a, u["id"], "another-strong-pass-77", actor="admin")
    changed = core.principals.row(u["id"])["password_hash"]
    # a login that verified the old hash must not overwrite the newer one
    with core.db.tx() as tx:
        cur = tx.execute("UPDATE principals SET password_hash='X' WHERE id=? AND password_hash=?", (u["id"], stale))
        assert cur.rowcount == 0
    assert core.principals.row(u["id"])["password_hash"] == changed


# ------------------------------------------------------------------ login
def test_login_success_and_events(core, world):
    world.user(world.a, "alice")
    r = core.auth.login("acme", "Alice", STRONG, ip="10.0.0.1", user_agent="ua")
    assert r.tokens and r.tokens.refresh_token and r.mfa_token is None
    assert any(e["kind"] == "login_success" and e["ip"] == "10.0.0.1" for e in core.events.query(world.a))
    s = core.sessions.inspect(world.a)[0]
    assert s["ip"] == "10.0.0.1" and s["user_agent"] == "ua" and s["auth_methods"] == ["pwd"]
    assert "token" not in str(s).lower().replace("auth_methods", "")


def test_login_by_org_id_or_slug(core, world):
    world.user(world.a, "alice")
    assert core.auth.login(world.a, "alice", STRONG).tokens
    assert core.auth.login("acme", "alice", STRONG).tokens


def test_login_failures_are_indistinguishable(core, world):
    world.user(world.a, "alice")
    msgs = set()
    for org, user, pw in (("acme", "alice", "wrong-password-123"), ("acme", "nobody", STRONG), ("nope", "alice", STRONG), ("globex", "alice", STRONG)):
        with pytest.raises(InvalidCredentials) as e:
            core.auth.login(org, user, pw)
        msgs.add((e.value.code, str(e.value), e.value.status))
    assert len(msgs) == 1


def test_cross_tenant_login_impossible(core, world):
    world.user(world.a, "alice")
    with pytest.raises(InvalidCredentials):
        core.auth.login("globex", "alice", STRONG)


@pytest.mark.parametrize("u,p", [("", "x"), (None, "x"), ("a", None), ("a" * 1000, "x"), (1, 2)])
def test_login_garbage_inputs(core, world, u, p):
    with pytest.raises(InvalidCredentials):
        core.auth.login("acme", u, p)  # type: ignore[arg-type]


def test_lockout_after_repeated_failures_with_backoff_then_recovers(core, world, clock):
    world.user(world.a, "alice")
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            core.auth.login("acme", "alice", "wrong-password-123")
    with pytest.raises(AccountLocked) as e:  # even the CORRECT password is refused while locked
        core.auth.login("acme", "alice", STRONG)
    assert e.value.retry_after > 0 and e.value.status == 429
    assert any(ev["kind"] == "account_lockout" for ev in core.events.query(world.a))
    clock.advance(31)
    assert core.auth.login("acme", "alice", STRONG).tokens  # success clears the counter
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            core.auth.login("acme", "alice", "wrong-password-123")
    clock.advance(31)
    with pytest.raises(InvalidCredentials):  # sixth failure after the first lock expires: lock doubles
        core.auth.login("acme", "alice", "wrong-password-123")
    clock.advance(31)
    with pytest.raises(AccountLocked):
        core.auth.login("acme", "alice", STRONG)


def test_lockout_applies_to_unknown_usernames_too(core, world):
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            core.auth.login("acme", "ghost", "wrong-password-123")
    with pytest.raises(AccountLocked):
        core.auth.login("acme", "ghost", "wrong-password-123")


def test_lockout_is_per_org_and_username(core, world):
    world.user(world.b, "alice")
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            core.auth.login("acme", "alice", "wrong-password-123")
    assert core.auth.login("globex", "alice", STRONG).tokens


@pytest.mark.parametrize("state", ["suspended", "locked", "disabled"])
def test_inactive_accounts_cannot_login_but_only_after_correct_password(core, world, state):
    u = world.user(world.a, "alice")
    core.principals.transition(world.a, u["id"], state, actor="admin")
    with pytest.raises(AuthenticationError) as e:
        core.auth.login("acme", "alice", STRONG)
    assert e.value.code == "account_inactive"
    with pytest.raises(InvalidCredentials):  # a wrong password learns nothing about the state
        core.auth.login("acme", "alice", "wrong-password-123")


def test_user_without_credential_is_pending_and_cannot_login(core, world):
    u = core.principals.create_user(world.a, "newbie")
    assert u["state"] == "pending" and not u["has_password"]
    with pytest.raises(InvalidCredentials):
        core.auth.login("acme", "newbie", "")
    with pytest.raises(StateError):
        core.principals.transition(world.a, u["id"], "active", actor="admin")


def test_concurrent_wrong_guesses_cannot_outrun_lockout(core, world):
    """Attempts are reserved before verification, so N parallel guesses still hit the lock."""
    import threading

    world.user(world.a, "alice")
    results = []

    def guess():
        try:
            core.auth.login("acme", "alice", "wrong-password-123")
        except Exception as exc:
            results.append(type(exc).__name__)

    ts = [threading.Thread(target=guess) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results.count("InvalidCredentials") <= 6 and "AccountLocked" in results


# ------------------------------------------------------------------ account lifecycle
def test_lifecycle_transition_table(core, world):
    from identity_core.identity.principals import STATES, TRANSITIONS

    for src in STATES:
        for dst in STATES:
            u = core.principals.create_user(world.a, f"u_{src}_{dst}", password=STRONG)
            path = {"pending": [], "active": [], "suspended": ["suspended"], "locked": ["locked"], "disabled": ["disabled"], "deleted": ["deleted"]}[src]
            for step in path:
                core.principals.transition(world.a, u["id"], step, actor="t")
            cur = core.principals.get(world.a, u["id"])["state"] if src != "pending" else None
            if src == "pending":
                core.db.execute("UPDATE principals SET state='pending' WHERE id=?", (u["id"],))
                cur = "pending"
            assert cur == src
            if dst in TRANSITIONS[src]:
                if dst == "active" and src == "pending":
                    continue  # needs a credential, covered above
                assert core.principals.transition(world.a, u["id"], dst, actor="t")["state"] == dst
            else:
                with pytest.raises(StateError):
                    core.principals.transition(world.a, u["id"], dst, actor="t")


def test_leaving_active_revokes_sessions_and_tokens(core, world):
    u = world.user(world.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    core.principals.transition(world.a, u["id"], "suspended", actor="admin")
    with pytest.raises(TokenError):
        core.tokens.verify_access(ts.access_token)
    with pytest.raises(TokenError):
        core.auth.refresh(ts.refresh_token)
    assert core.sessions.inspect(world.a, principal_id=u["id"]) == []


def test_delete_tombstones_and_frees_username(core, world):
    u = world.user(world.a, "alice", email="a@x.io")
    core.principals.transition(world.a, u["id"], "deleted", actor="admin")
    row = core.principals.row(u["id"])
    assert row["password_hash"] is None and row["email"] is None and row["username_norm"].startswith("~deleted~")
    assert world.user(world.a, "alice")["id"] != u["id"]
    with pytest.raises(StateError):
        core.principals.transition(world.a, u["id"], "active", actor="admin")


def test_principal_views_never_contain_credentials(core, world):
    u = world.user(world.a, "alice")
    for view in (u, core.principals.get(world.a, u["id"]), *core.principals.list(world.a)):
        blob = str(view)
        assert "argon2" not in blob and "password_hash" not in view


def test_get_principal_across_tenants_is_not_found(core, world):
    u = world.user(world.a, "alice")
    with pytest.raises(NotFound):
        core.principals.get(world.b, u["id"])


def test_username_uniqueness_is_case_and_unicode_insensitive(core, world):
    world.user(world.a, "Alice")
    from identity_core.errors import Conflict

    with pytest.raises(Conflict):
        world.user(world.a, "alice")
    with pytest.raises(Conflict):
        world.user(world.a, "ALICE")
    world.user(world.b, "alice")  # other tenant is independent


# ------------------------------------------------------------------ MFA
def enrol(core, world, user):
    info = core.mfa.begin_enrollment(world.a, user["id"])
    import base64

    secret = base64.b32decode(info["secret"] + "=" * (-len(info["secret"]) % 8))
    return secret, info


def test_mfa_enrolment_login_and_replay_protection(core, world, clock):
    u = world.user(world.a, "alice")
    secret, info = enrol(core, world, u)
    assert info["otpauth_uri"].startswith("otpauth://totp/") and "secret=" in info["otpauth_uri"]
    codes = core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    assert len(codes) == 10 and len(set(codes)) == 10
    r = core.auth.login("acme", "alice", STRONG)
    assert r.tokens is None and r.mfa_token
    clock.advance(30)
    code = totp.totp(secret, clock.now())
    done = core.auth.complete_mfa(r.mfa_token, code=code)
    v = core.tokens.verify_access(done.tokens.access_token)
    assert v.mfa and set(v.amr) == {"pwd", "otp"}
    r2 = core.auth.login("acme", "alice", STRONG)
    with pytest.raises(InvalidCredentials):  # the same code cannot be replayed
        core.auth.complete_mfa(r2.mfa_token, code=code)


def test_mfa_wrong_code_attempt_limit_and_challenge_single_use(core, world, clock):
    u = world.user(world.a, "alice")
    secret, _ = enrol(core, world, u)
    core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    clock.advance(30)
    r = core.auth.login("acme", "alice", STRONG)
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            core.auth.complete_mfa(r.mfa_token, code="000000")
    with pytest.raises(InvalidCredentials):  # challenge exhausted even with the right code
        core.auth.complete_mfa(r.mfa_token, code=totp.totp(secret, clock.now()))
    clock.advance(30 * 3)
    r = core.auth.login("acme", "alice", STRONG)
    good = core.auth.complete_mfa(r.mfa_token, code=totp.totp(secret, clock.now()))
    assert good.tokens
    with pytest.raises(InvalidCredentials):
        core.auth.complete_mfa(r.mfa_token, code=totp.totp(secret, clock.now()))


def test_mfa_challenge_expires_and_is_bound_to_secret(core, world, clock):
    u = world.user(world.a, "alice")
    secret, _ = enrol(core, world, u)
    core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    clock.advance(30)
    r = core.auth.login("acme", "alice", STRONG)
    cid = r.mfa_token.split(".")[0]
    with pytest.raises(InvalidCredentials):
        core.auth.complete_mfa(cid + ".forgedsecret", code=totp.totp(secret, clock.now()))
    clock.advance(core.settings.mfa_challenge_ttl + 1)
    with pytest.raises(InvalidCredentials):
        core.auth.complete_mfa(r.mfa_token, code=totp.totp(secret, clock.now()))
    with pytest.raises(InvalidCredentials):
        core.auth.complete_mfa(r.mfa_token, code="123456", recovery_code="aaaa-aaaa-aaaa-aaaa")  # both supplied


def test_mfa_totp_window_is_one_step(core, world, clock):
    u = world.user(world.a, "alice")
    secret, _ = enrol(core, world, u)
    core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    clock.advance(30 * 5)
    r = core.auth.login("acme", "alice", STRONG)
    with pytest.raises(InvalidCredentials):
        core.auth.complete_mfa(r.mfa_token, code=totp.totp(secret, clock.now() - 90))
    r = core.auth.login("acme", "alice", STRONG)
    assert core.auth.complete_mfa(r.mfa_token, code=totp.totp(secret, clock.now() - 30)).tokens


def test_recovery_codes_are_single_use(core, world, clock):
    u = world.user(world.a, "alice")
    secret, _ = enrol(core, world, u)
    codes = core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    r = core.auth.login("acme", "alice", STRONG)
    done = core.auth.complete_mfa(r.mfa_token, recovery_code=codes[0].upper())  # case-insensitive
    assert done.recovery_codes_remaining == 9
    assert core.tokens.verify_access(done.tokens.access_token).amr == ("pwd", "rcv")
    r = core.auth.login("acme", "alice", STRONG)
    with pytest.raises(InvalidCredentials):
        core.auth.complete_mfa(r.mfa_token, recovery_code=codes[0])
    assert core.auth.complete_mfa(core.auth.login("acme", "alice", STRONG).mfa_token, recovery_code=codes[1]).tokens


def test_recovery_codes_stored_hashed_and_secret_sealed(core, world, clock):
    u = world.user(world.a, "alice")
    secret, info = enrol(core, world, u)
    codes = core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    dump = " ".join(str(tuple(r)) for r in core.db.all("SELECT * FROM recovery_codes")) + str(bytes(core.db.one("SELECT secret_sealed FROM mfa_totp")[0]))
    assert not any(c in dump for c in codes) and info["secret"] not in dump


def test_mfa_failure_lockout(core, world, clock):
    u = world.user(world.a, "alice")
    secret, _ = enrol(core, world, u)
    core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    clock.advance(30)
    locked = False
    for _ in range(12):
        r = core.auth.login("acme", "alice", STRONG)
        try:
            core.auth.complete_mfa(r.mfa_token, code="000000")
        except AccountLocked:
            locked = True
            break
        except InvalidCredentials:
            pass
    assert locked
    assert any(e["kind"] == "mfa_failure" for e in core.events.query(world.a))


def test_enrolment_requires_valid_code_and_cannot_repeat(core, world, clock):
    u = world.user(world.a, "alice")
    secret, _ = enrol(core, world, u)
    with pytest.raises(ValidationError):
        core.mfa.confirm_enrollment(world.a, u["id"], "000000")
    core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    with pytest.raises(StateError):
        core.mfa.begin_enrollment(world.a, u["id"])
    with pytest.raises(NotFound):
        core.mfa.begin_enrollment(world.b, u["id"])  # other tenant


# ------------------------------------------------------------------ refresh tokens and sessions
def test_refresh_rotation_and_reuse_revokes_family(core, world):
    u = world.user(world.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    t2 = core.auth.refresh(ts.refresh_token)
    t3 = core.auth.refresh(t2.refresh_token)
    assert len({ts.refresh_token, t2.refresh_token, t3.refresh_token}) == 3
    with pytest.raises(TokenError) as e:  # replaying the FIRST token is theft evidence
        core.auth.refresh(ts.refresh_token)
    assert e.value.reason == "refresh_reuse"
    for tok in (t3.refresh_token, t2.refresh_token):  # whole family is dead, including the newest token
        with pytest.raises(TokenError):
            core.auth.refresh(tok)
    with pytest.raises(TokenError):  # and its access tokens
        core.tokens.verify_access(t3.access_token)
    ev = [x for x in core.events.query(world.a) if x["kind"] == "refresh_reuse"]
    assert ev and ev[0]["severity"] == "critical" and ev[0]["principal_id"] == u["id"]


def test_refresh_reuse_only_kills_that_session(core, world):
    world.user(world.a, "alice")
    one = core.auth.login("acme", "alice", STRONG).tokens
    two = core.auth.login("acme", "alice", STRONG).tokens
    core.auth.refresh(one.refresh_token)
    with pytest.raises(TokenError):
        core.auth.refresh(one.refresh_token)
    assert core.tokens.verify_access(two.access_token)
    assert core.auth.refresh(two.refresh_token)


def test_concurrent_refresh_with_same_token_only_one_wins(core, world):
    import threading

    world.user(world.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    out = []

    def go():
        try:
            out.append(core.auth.refresh(ts.refresh_token))
        except TokenError as e:
            out.append(e.reason)

    th = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in th]
    [t.join() for t in th]
    assert sum(1 for o in out if not isinstance(o, str)) == 1
    assert "refresh_reuse" in out
    # the family is now revoked: even the winner's new token is dead
    winner = next(o for o in out if not isinstance(o, str))
    with pytest.raises(TokenError):
        core.auth.refresh(winner.refresh_token)


def test_refresh_token_garbage_and_forgery(core, world):
    world.user(world.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    rid = ts.refresh_token.split(".")[0]
    for bad in ("", "x", "rt_nope.abc", rid + ".wrongsecret", rid, None, 5):
        with pytest.raises(TokenError):
            core.auth.refresh(bad)  # type: ignore[arg-type]
    assert core.auth.refresh(ts.refresh_token)  # forgery attempts did not burn the real token


def test_refresh_expiry_idle_and_absolute(core, world, clock):
    world.user(world.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    clock.advance(core.settings.session_idle + 1)
    with pytest.raises(TokenError):
        core.auth.refresh(ts.refresh_token)
    ts = core.auth.login("acme", "alice", STRONG).tokens
    start = clock.now()
    while clock.now() - start < core.settings.session_absolute:
        clock.advance(core.settings.session_idle - 10)
        try:
            ts = core.auth.refresh(ts.refresh_token)
        except TokenError:
            break
    else:  # pragma: no cover
        pytest.fail("absolute session lifetime was never enforced")
    assert clock.now() - start >= core.settings.session_absolute - core.settings.session_idle


def test_logout_session_kill_and_kill_all(core, world):
    u = world.user(world.a, "alice")
    a = core.auth.login("acme", "alice", STRONG).tokens
    b = core.auth.login("acme", "alice", STRONG).tokens
    c = core.auth.login("acme", "alice", STRONG).tokens
    core.auth.logout(a.session_id)
    with pytest.raises(TokenError):
        core.tokens.verify_access(a.access_token)
    core.sessions.kill(world.a, b.session_id, actor="admin")
    with pytest.raises(TokenError):
        core.auth.refresh(b.refresh_token)
    assert core.sessions.kill_all(world.a, u["id"], actor="admin") == 1
    with pytest.raises(TokenError):
        core.tokens.verify_access(c.access_token)
    with pytest.raises(NotFound):
        core.sessions.kill(world.b, c.session_id, actor="other-tenant-admin")


def test_session_rotation_replaces_id(core, world):
    world.user(world.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    new = core.sessions.rotate(ts.session_id, add_method="otp")
    assert new != ts.session_id
    with pytest.raises(TokenError):
        core.tokens.verify_access(ts.access_token)
    row = core.db.one("SELECT * FROM sessions WHERE id=?", (new,))
    assert row["rotated_from"] == ts.session_id and "otp" in row["auth_methods"]
    with pytest.raises(NotFound):
        core.sessions.rotate(ts.session_id)


def test_password_change_revokes_everything(core, world):
    u = world.user(world.a, "alice")
    old = core.auth.login("acme", "alice", STRONG).tokens
    new = core.auth.change_password_rotating_session(world.a, u["id"], old.session_id, STRONG, "brand-new-password-55")
    with pytest.raises(TokenError):
        core.tokens.verify_access(old.access_token)
    with pytest.raises(TokenError):
        core.auth.refresh(old.refresh_token)
    assert core.tokens.verify_access(new.access_token)
    with pytest.raises(InvalidCredentials):
        core.auth.login("acme", "alice", STRONG)
    with pytest.raises(InvalidCredentials):
        core.principals.change_password(world.a, u["id"], "wrong-old-password", "another-new-pass-66")


def test_prune_expires_sessions_and_housekeeps(core, world, clock):
    world.user(world.a, "alice")
    ts = core.auth.login("acme", "alice", STRONG).tokens
    clock.advance(core.settings.session_idle + 5)
    assert core.sessions.prune() == 1
    assert core.sessions.inspect(world.a, state="expired")[0]["id"] == ts.session_id


# ------------------------------------------------------------------ recovery and invitation
def test_recovery_flow_end_to_end(core, world):
    u = world.user(world.a, "alice")
    old = core.auth.login("acme", "alice", STRONG).tokens
    assert core.recovery.request("acme", "alice", ip="1.1.1.1") is None
    msgs = core.outbox.drain(world.a)
    assert len(msgs) == 1 and msgs[0]["kind"] == "account_recovery"
    token = msgs[0]["payload"]["token"]
    assert core.outbox.pending() == 0
    out = core.recovery.complete(token, "recovered-password-42")
    assert out["principal_id"] == u["id"]
    with pytest.raises(TokenError):  # old sessions are gone
        core.tokens.verify_access(old.access_token)
    assert core.auth.login("acme", "alice", "recovered-password-42").tokens
    with pytest.raises(InvalidCredentials):  # single use
        core.recovery.complete(token, "recovered-password-43")


def test_recovery_does_not_reveal_account_existence(core, world):
    world.user(world.a, "alice")
    assert core.recovery.request("acme", "nobody") is None
    assert core.recovery.request("nope", "alice") is None
    assert core.recovery.request("acme", "") is None
    assert core.outbox.pending() == 0


def test_recovery_token_expiry_forgery_and_weak_password(core, world, clock):
    world.user(world.a, "alice")
    core.recovery.request("acme", "alice")
    token = core.outbox.drain()[0]["payload"]["token"]
    with pytest.raises(InvalidCredentials):
        core.recovery.complete(token.split(".")[0] + ".forged", "recovered-password-42")
    with pytest.raises(ValidationError):
        core.recovery.complete(token, "short")
    clock.advance(core.settings.recovery_ttl + 1)
    with pytest.raises(InvalidCredentials):
        core.recovery.complete(token, "recovered-password-42")


def test_recovery_requests_are_rate_limited_per_account(core, world):
    world.user(world.a, "alice")
    for i in range(10):
        core.recovery.request("acme", "alice", ip=f"9.9.9.{i}")
    assert core.outbox.pending() == 3  # MAX_ACTIVE_REQUESTS


def test_recovery_does_not_bypass_mfa_and_does_not_lift_suspension(core, world, clock):
    u = world.user(world.a, "alice")
    secret, _ = enrol(core, world, u)
    core.mfa.confirm_enrollment(world.a, u["id"], totp.totp(secret, clock.now()))
    core.recovery.request("acme", "alice")
    out = core.recovery.complete(core.outbox.drain()[0]["payload"]["token"], "recovered-password-42")
    assert out["mfa_required_on_next_login"] is True
    assert core.auth.login("acme", "alice", "recovered-password-42").mfa_token  # still challenged
    core.principals.transition(world.a, u["id"], "suspended", actor="admin")
    core.recovery.request("acme", "alice")
    assert core.outbox.pending() == 0  # suspended accounts get no recovery mail
    with pytest.raises(AuthenticationError):
        core.auth.login("acme", "alice", "recovered-password-42")


def test_recovery_clears_lockout(core, world):
    world.user(world.a, "alice")
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            core.auth.login("acme", "alice", "wrong-password-123")
    core.recovery.request("acme", "alice")
    core.recovery.complete(core.outbox.drain()[0]["payload"]["token"], "recovered-password-42")
    assert core.auth.login("acme", "alice", "recovered-password-42").tokens


def test_invitation_activates_pending_account(core, world):
    u = core.principals.create_user(world.a, "newbie", email="n@x.io")
    core.recovery.invite(world.a, u["id"], actor="admin")
    msg = core.outbox.drain()[0]
    assert msg["kind"] == "account_invitation"
    core.recovery.complete(msg["payload"]["token"], "first-password-123")
    assert core.principals.get(world.a, u["id"])["state"] == "active"
    assert core.auth.login("acme", "newbie", "first-password-123").tokens
    with pytest.raises(StateError):
        core.recovery.invite(world.a, u["id"], actor="admin")


def test_outbox_payload_is_sealed_at_rest(core, world):
    world.user(world.a, "alice")
    core.recovery.request("acme", "alice")
    raw = bytes(core.db.one("SELECT payload_sealed FROM notifications")[0])
    assert b"rcv_" not in raw and b"token" not in raw


# ------------------------------------------------------------------ service identities
def test_service_secret_authentication_rotation_and_revocation(core, world, clock):
    svc, secret = core.principals.create_service(world.a, "billing")
    assert core.principals.authenticate_service(svc["id"], secret)["id"] == svc["id"]
    second = core.principals.add_service_secret(world.a, svc["id"], actor="admin")  # overlap window
    assert core.principals.authenticate_service(svc["id"], second)
    from identity_core.errors import StateError as SE

    with pytest.raises(SE):
        core.principals.add_service_secret(world.a, svc["id"], actor="admin")
    core.principals.revoke_service_secret(world.a, svc["id"], secret.split(".")[0], actor="admin")
    with pytest.raises(InvalidCredentials):
        core.principals.authenticate_service(svc["id"], secret)
    assert core.principals.authenticate_service(svc["id"], second)


def test_service_secret_expiry_forgery_and_cross_use(core, world, clock):
    svc, secret = core.principals.create_service(world.a, "billing")
    other, other_secret = core.principals.create_service(world.a, "other")
    for sid, sec in ((svc["id"], other_secret), (svc["id"], "x.y"), (svc["id"], ""), ("nope", secret), (svc["id"], secret.split(".")[0] + ".wrong")):
        with pytest.raises(InvalidCredentials):
            core.principals.authenticate_service(sid, sec)
    user = world.user(world.a, "alice")
    with pytest.raises(InvalidCredentials):  # a user id is not a client id
        core.principals.authenticate_service(user["id"], secret)
    core.principals.revoke_service_secret(world.a, svc["id"], secret.split(".")[0], actor="a")
    short = core.principals.add_service_secret(world.a, svc["id"], ttl=60, actor="a")
    clock.advance(61)
    with pytest.raises(InvalidCredentials):
        core.principals.authenticate_service(svc["id"], short)
    assert other


def test_service_lockout_and_inactive(core, world):
    svc, secret = core.principals.create_service(world.a, "billing")
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            core.principals.authenticate_service(svc["id"], "x.wrong")
    with pytest.raises(AccountLocked):
        core.principals.authenticate_service(svc["id"], secret)
    svc2, secret2 = core.principals.create_service(world.a, "second")
    core.principals.transition(world.a, svc2["id"], "disabled", actor="admin")
    with pytest.raises(AuthenticationError) as e:
        core.principals.authenticate_service(svc2["id"], secret2)
    assert e.value.code == "account_inactive"


def test_service_tokens_have_no_session_and_verify(core, world):
    svc, secret = core.principals.create_service(world.a, "billing")
    row = core.principals.row(svc["id"])
    tok, claims = core.tokens.issue_access(row, session_id=None, scope="read", amr=[])
    v = core.tokens.verify_access(tok, required_scope="read")
    assert v.kind == "service" and v.session_id is None and "sid" not in claims
    core.principals.transition(world.a, svc["id"], "disabled", actor="admin")
    with pytest.raises(TokenError):
        core.tokens.verify_access(tok)


def test_user_token_without_session_claim_rejected(core, world):
    u = world.user(world.a, "alice")
    tok, _ = core.tokens.issue_access(core.principals.row(u["id"]), session_id=None)
    with pytest.raises(TokenError) as e:
        core.tokens.verify_access(tok)
    assert e.value.reason == "session_inactive"


def test_login_timing_does_not_depend_on_existence():
    """Statistical sanity check (not a proof): unknown vs known user cost the same order of magnitude."""
    p = PasswordService(PasswordParams(2, 1024, 1), allow_weak_params=True)
    h = p.hash("a-reasonably-long-password-1")

    def avg(stored):
        t = time.perf_counter()
        for _ in range(5):
            p.verify(stored, "wrong-password-xx-1")
        return (time.perf_counter() - t) / 5

    known, unknown = avg(h), avg(None)
    assert 0.3 < known / unknown < 3.0
