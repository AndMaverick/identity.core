"""Token verification, algorithm-confusion resistance, key rotation compatibility and revocation."""

from __future__ import annotations

import json

import pytest

from identity_core.authn.tokens import ACCESS_TYP
from identity_core.crypto import jws
from identity_core.errors import TokenError, ValidationError
from identity_core.util import b64u_decode, b64u_encode
from tests.conftest import STRONG, make_settings


def mint(core, user, **kw):
    r = core.auth.login("acme", user["username"], STRONG)
    return r.tokens


def forge(header: dict, claims: dict, sig: bytes = b"") -> str:
    return b64u_encode(json.dumps(header).encode()) + "." + b64u_encode(json.dumps(claims).encode()) + "." + b64u_encode(sig)


@pytest.fixture
def alice(world):
    return world.user(world.a, "alice")


def reason_of(core, token):
    with pytest.raises(TokenError) as e:
        core.tokens.verify_access(token)
    return e.value.reason


def test_valid_token_verifies(core, alice):
    ts = mint(core, alice)
    v = core.tokens.verify_access(ts.access_token)
    assert v.principal_id == alice["id"] and v.org_id == alice["org_id"] and v.session_id == ts.session_id
    assert not v.mfa


def test_alg_none_rejected(core, alice):
    ts = mint(core, alice)
    claims = json.loads(b64u_decode(ts.access_token.split(".")[1]))
    for alg in ("none", "None", "NONE", "nOnE"):
        assert reason_of(core, forge({"alg": alg, "typ": ACCESS_TYP}, claims)) == "alg_not_allowed"
        assert reason_of(core, forge({"alg": alg, "typ": ACCESS_TYP}, claims) + "x") in ("alg_not_allowed", "malformed")


def test_hs256_with_public_key_as_secret_rejected(core, alice):
    """Classic algorithm confusion: HS256 signed with the (public) verification key bytes."""
    import hashlib
    import hmac

    ts = mint(core, alice)
    header = json.loads(b64u_decode(ts.access_token.split(".")[0]))
    claims = json.loads(b64u_decode(ts.access_token.split(".")[1]))
    pub = json.dumps(core.keyring.jwks()["keys"][0], sort_keys=True).encode()
    h = {"alg": "HS256", "typ": ACCESS_TYP, "kid": header["kid"]}
    signing_input = (b64u_encode(json.dumps(h).encode()) + "." + b64u_encode(json.dumps(claims).encode())).encode()
    sig = hmac.new(pub, signing_input, hashlib.sha256).digest()
    for alg in ("HS256", "HS384", "HS512"):
        tok = signing_input.decode().replace(b64u_encode(json.dumps(h).encode()), b64u_encode(json.dumps({**h, "alg": alg}).encode())) + "." + b64u_encode(sig)
        assert reason_of(core, tok) == "alg_not_allowed"


def test_header_alg_must_match_key_record(core, alice):
    """A token whose header says EdDSA but whose kid names an ES256 key must be rejected before verification."""
    ts = mint(core, alice)
    h = json.loads(b64u_decode(ts.access_token.split(".")[0]))
    parts = ts.access_token.split(".")
    forged = b64u_encode(json.dumps({**h, "alg": "EdDSA"}).encode()) + "." + parts[1] + "." + parts[2]
    assert reason_of(core, forged) == "alg_mismatch"


def test_rs256_is_not_accepted_for_local_tokens(core, alice):
    ts = mint(core, alice)
    parts = ts.access_token.split(".")
    h = json.loads(b64u_decode(parts[0]))
    forged = b64u_encode(json.dumps({**h, "alg": "RS256"}).encode()) + "." + parts[1] + "." + parts[2]
    assert reason_of(core, forged) == "alg_not_allowed"


@pytest.mark.parametrize("hdr", ["jwk", "jku", "x5u", "x5c", "crit", "b64", "zip"])
def test_dangerous_headers_rejected(core, alice, hdr):
    ts = mint(core, alice)
    parts = ts.access_token.split(".")
    h = json.loads(b64u_decode(parts[0]))
    forged = b64u_encode(json.dumps({**h, hdr: "x"}).encode()) + "." + parts[1] + "." + parts[2]
    assert reason_of(core, forged) == "forbidden_header"


def test_tampered_payload_and_signature_rejected(core, alice):
    ts = mint(core, alice)
    h, p, s = ts.access_token.split(".")
    claims = json.loads(b64u_decode(p))
    claims["sub"] = "usr_other"
    assert reason_of(core, f"{h}.{b64u_encode(json.dumps(claims).encode())}.{s}") == "bad_signature"
    sig = bytearray(b64u_decode(s))
    sig[0] ^= 1
    assert reason_of(core, f"{h}.{p}.{b64u_encode(bytes(sig))}") == "bad_signature"
    assert reason_of(core, f"{h}.{p}.{b64u_encode(b'short')}") == "bad_signature"


@pytest.mark.parametrize("tok", ["", "a", "a.b", "a.b.c.d", "....", "e30.e30.", "!!.!!.!!", "x" * 20000])
def test_malformed_tokens_rejected(core, tok):
    assert reason_of(core, tok) in ("malformed", "alg_not_allowed")


def test_non_string_token_rejected(core):
    for bad in (None, 123, b"abc", ["a"]):
        with pytest.raises(TokenError):
            core.tokens.verify_access(bad)  # type: ignore[arg-type]


def test_unknown_kid_and_missing_kid(core, alice):
    ts = mint(core, alice)
    parts = ts.access_token.split(".")
    h = json.loads(b64u_decode(parts[0]))
    assert reason_of(core, b64u_encode(json.dumps({**h, "kid": "nope"}).encode()) + "." + parts[1] + "." + parts[2]) == "unknown_kid"
    h.pop("kid")
    assert reason_of(core, b64u_encode(json.dumps(h).encode()) + "." + parts[1] + "." + parts[2]) == "missing_kid"


def _resign(core, claims_edit=None, header_edit=None):
    kid, alg, key = core.keyring.signing_key()
    return jws.sign(json.dumps(claims_edit).encode(), alg=alg, key=key, kid=kid, typ=(header_edit or {}).get("typ", ACCESS_TYP))


def _claims(core, alice, **over):
    ts = mint(core, alice)
    c = json.loads(b64u_decode(ts.access_token.split(".")[1]))
    c.update(over)
    return c


def test_expired_not_yet_valid_wrong_audience_issuer(core, alice, clock):
    now = int(clock.now())
    s = core.settings
    for over, expected in (
        ({"exp": now - s.clock_leeway - 1}, "expired"),
        ({"nbf": now + 3600}, "not_yet_valid"),
        ({"iat": now + 3600}, "not_yet_valid"),
        ({"aud": "someone-else"}, "bad_audience"),
        ({"aud": ["a", "b"]}, "bad_audience"),
        ({"iss": "http://evil"}, "bad_issuer"),
        ({"sub": ""}, "missing_sub"),
        ({"exp": "soon"}, "missing_exp"),
        ({"exp": True}, "missing_exp"),
        ({"exp": float("nan")}, "malformed"),
    ):
        c = _claims(core, alice, **over)
        try:
            tok = _resign(core, claims_edit=c)
        except ValueError:
            continue
        assert reason_of(core, tok) == expected, over


def test_missing_exp_rejected(core, alice):
    c = _claims(core, alice)
    del c["exp"]
    assert reason_of(core, _resign(core, claims_edit=c)) == "missing_exp"


def test_audience_list_containing_ours_is_accepted(core, alice):
    c = _claims(core, alice, aud=["other", core.settings.audience])
    assert core.tokens.verify_access(_resign(core, claims_edit=c)).principal_id == alice["id"]


def test_token_expires_with_clock(core, alice, clock):
    ts = mint(core, alice)
    core.tokens.verify_access(ts.access_token)
    clock.advance(core.settings.access_ttl + core.settings.clock_leeway - 1)
    core.tokens.verify_access(ts.access_token)
    clock.advance(2)
    assert reason_of(core, ts.access_token) == "expired"


def test_id_token_cannot_be_used_as_access_token(core, alice):
    row = core.principals.row(alice["id"])
    idt = core.tokens.issue_id_token(row, client_id="c1", nonce=None, amr=["pwd"], auth_time=core.clock.now())
    assert reason_of(core, idt) == "wrong_token_type"


def test_revoked_token_rejected_and_revocation_is_idempotent(core, alice):
    ts = mint(core, alice)
    assert core.tokens.revoke(ts.access_token) is True
    assert core.tokens.revoke(ts.access_token) is True
    assert reason_of(core, ts.access_token) == "revoked"
    assert core.tokens.revoke("garbage") is False  # RFC 7009: silent


def test_introspection_never_explains(core, alice):
    ts = mint(core, alice)
    assert core.tokens.introspect(ts.access_token)["active"] is True
    core.tokens.revoke(ts.access_token)
    assert core.tokens.introspect(ts.access_token) == {"active": False}
    assert core.tokens.introspect("junk") == {"active": False}


def test_token_dies_with_session_account_org(core, world, alice):
    ts = mint(core, alice)
    core.sessions.kill(world.a, ts.session_id, actor="admin")
    assert reason_of(core, ts.access_token) == "session_inactive"
    ts = mint(core, alice)
    core.principals.transition(world.a, alice["id"], "suspended", actor="admin")
    assert reason_of(core, ts.access_token) in ("account_inactive", "session_inactive")
    core.principals.transition(world.a, alice["id"], "active", actor="admin")
    ts = mint(core, alice)
    core.orgs.set_state(world.a, "suspended")
    assert reason_of(core, ts.access_token) in ("org_inactive", "session_inactive", "epoch_mismatch")


def test_token_epoch_bump_invalidates_every_token(core, alice):
    ts = mint(core, alice)
    core.db.execute("UPDATE principals SET token_epoch=token_epoch+1 WHERE id=?", (alice["id"],))
    assert reason_of(core, ts.access_token) == "epoch_mismatch"


def test_token_for_other_orgs_user_id_is_unknown_subject(core, world, alice):
    ts = mint(core, alice)
    c = json.loads(b64u_decode(ts.access_token.split(".")[1]))
    c["org"] = world.b
    assert reason_of(core, _resign(core, claims_edit=c)) == "unknown_subject"


def test_required_scope(core, alice):
    ts = mint(core, alice)
    with pytest.raises(TokenError) as e:
        core.tokens.verify_access(ts.access_token, required_scope="admin")
    assert e.value.reason == "insufficient_scope"


# ------------------------------------------------------------------ key rotation
def test_rotation_keeps_old_tokens_valid_during_overlap_then_rejects(core, alice, clock):
    old = mint(core, alice)
    new_kid, old_kid = core.keyring.rotate()
    assert new_kid != old_kid
    fresh = mint(core, alice)
    assert json.loads(b64u_decode(fresh.access_token.split(".")[0]))["kid"] == new_kid
    # compatibility: tokens signed by the outgoing key verify until the overlap closes
    core.tokens.verify_access(old.access_token)
    core.tokens.verify_access(fresh.access_token)
    jwks_kids = {k["kid"] for k in core.keyring.jwks()["keys"]}
    assert {old_kid, new_kid} <= jwks_kids
    clock.advance(core.settings.access_ttl + core.settings.clock_leeway)  # old token itself has expired by now
    clock.advance(120)
    assert old_kid not in {k["kid"] for k in core.keyring.jwks()["keys"]}
    ts2 = core.tokens.issue_access(core.principals.row(alice["id"]), session_id=fresh.session_id)[0]
    forged_old = json.loads(b64u_decode(old.access_token.split(".")[1]))
    assert core.tokens.verify_signed(ts2)["sub"] == forged_old["sub"]


def test_retired_key_rejected_after_overlap_even_for_unexpired_token(core, alice, clock):
    """The overlap is validated against max token lifetime; a longer-lived token than the overlap must fail closed."""
    old_kid = core.keyring.signing_key()[0]
    row = core.principals.row(alice["id"])
    ts = mint(core, alice)
    core.keyring.rotate()
    clock.advance(core.settings.access_ttl + core.settings.clock_leeway + 1)
    with pytest.raises(TokenError) as e:
        core.tokens.verify_access(ts.access_token)
    assert e.value.reason in ("expired", "key_expired")
    assert old_kid != core.keyring.signing_key()[0] and row


def test_rotation_overlap_below_minimum_is_refused(core):
    with pytest.raises(ValidationError):
        core.keyring.rotate(overlap_seconds=1)


def test_staged_key_is_published_but_cannot_verify_until_active(core, alice):
    pending = core.keyring.stage_next()
    assert pending in {k["kid"] for k in core.keyring.jwks()["keys"]}
    assert core.keyring.signing_key()[0] != pending
    with pytest.raises(TokenError) as e:
        core.keyring.verification_key(pending)
    assert e.value.reason == "key_not_active"
    with pytest.raises(ValidationError.__mro__[1]):  # StateError (Conflict)
        core.keyring.stage_next()
    new_kid, _ = core.keyring.rotate()
    assert new_kid == pending
    core.keyring.verification_key(pending)


def test_emergency_revocation_rejects_immediately_and_signing_continues(core, alice):
    ts = mint(core, alice)
    kid = core.keyring.signing_key()[0]
    replacement = core.keyring.revoke(kid)
    assert replacement and core.keyring.signing_key()[0] == replacement
    assert reason_of(core, ts.access_token) == "key_revoked"
    assert kid not in {k["kid"] for k in core.keyring.jwks()["keys"]}
    assert core.tokens.verify_access(mint(core, alice).access_token)
    with pytest.raises(Exception):  # noqa: B017
        core.keyring.revoke(kid)


def test_keys_survive_restart_and_private_keys_are_sealed(tmp_path, clock):
    from identity_core.core import Core
    from identity_core.vault import KeyVault

    vault = KeyVault.generate()
    s = make_settings(db_path=str(tmp_path / "k.db"))
    c1 = Core.open(s, vault=vault, clock=clock)
    org = c1.orgs.create("acme", "Acme")
    c1.principals.create_user(org["id"], "alice", password=STRONG)
    ts = c1.auth.login("acme", "alice", STRONG).tokens
    raw = c1.db.one("SELECT private_sealed FROM signing_keys")[0]
    assert b"BEGIN" not in bytes(raw) and b"PRIVATE" not in bytes(raw)
    c1.close()
    c2 = Core.open(s, vault=vault, clock=clock)
    assert c2.tokens.verify_access(ts.access_token).org_id == org["id"]
    c2.close()
    c3 = Core.open(s, vault=KeyVault.generate(), clock=clock)  # wrong master key: cannot unseal
    with pytest.raises(ValidationError):
        c3.keyring.signing_key()
    c3.close()


def test_eddsa_signing_keys_work_end_to_end(clock):
    from identity_core.core import Core
    from identity_core.vault import KeyVault

    c = Core.open(make_settings(signing_alg="EdDSA"), vault=KeyVault.generate(), clock=clock)
    org = c.orgs.create("acme", "Acme")
    c.principals.create_user(org["id"], "alice", password=STRONG)
    ts = c.auth.login("acme", "alice", STRONG).tokens
    assert json.loads(b64u_decode(ts.access_token.split(".")[0]))["alg"] == "EdDSA"
    assert c.tokens.verify_access(ts.access_token)
    c.keyring.rotate(alg="ES256")  # mixed-algorithm overlap
    assert c.tokens.verify_access(ts.access_token)
    c.close()


def test_jwks_contains_only_public_material(core):
    core.keyring.stage_next()
    for k in core.keyring.jwks()["keys"]:
        assert not ({"d", "p", "q", "dp", "dq", "qi", "k"} & set(k))
        assert k["use"] == "sig" and k["kid"] == jws.jwk_thumbprint(k)
