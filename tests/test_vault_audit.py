from __future__ import annotations

import pytest

from identity_core.audit import GENESIS, scrub
from identity_core.errors import ValidationError
from identity_core.util import b64u_decode, canonical_json, loads_strict
from identity_core.vault import KeyVault


def test_vault_seal_open_roundtrip_and_aad_binding():
    v = KeyVault.generate()
    blob = v.seal("p", b"secret", aad=b"a")
    assert v.open("p", blob, aad=b"a") == b"secret"
    with pytest.raises(ValidationError):
        v.open("p", blob, aad=b"b")
    with pytest.raises(ValidationError):
        v.open("other-purpose", blob, aad=b"a")
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(ValidationError):
        v.open("p", bytes(tampered), aad=b"a")
    assert b"secret" not in blob


def test_vault_purposes_are_independent_and_deterministic():
    v = KeyVault(b"\x01" * 32)
    assert v.derive("a") != v.derive("b")
    assert v.mac("x", "d") == KeyVault(b"\x01" * 32).mac("x", "d")
    assert v.mac("x", "d") != v.mac("y", "d")
    with pytest.raises(ValidationError):
        KeyVault(b"short")


def test_strict_json_and_b64():
    with pytest.raises(ValueError):
        loads_strict('{"a":1,"a":2}')
    with pytest.raises(ValueError):
        loads_strict('{"a":NaN}')
    with pytest.raises(ValueError):
        loads_strict("[" * 100 + "]" * 100)
    for bad in ("ab=", "a b", "ab+/", "a"):
        with pytest.raises(ValueError):
            b64u_decode(bad)
    assert canonical_json({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'


def test_scrub_redacts_secret_like_keys_recursively():
    out = scrub({"password": "x", "nested": {"api_token": "t", "ok": 1}, "list": [{"secret": "s"}], "password_hash": "h"})
    assert out == {"password": "[REDACTED]", "nested": {"api_token": "[REDACTED]", "ok": 1}, "list": [{"secret": "[REDACTED]"}], "password_hash": "[REDACTED]"}


def _seed(core, org, n=5):
    for i in range(n):
        with core.db.tx() as tx:
            core.audit.record(tx, org, "tester", "thing.do", f"t{i}", {"i": i})


def test_audit_chain_verifies(core, world):
    _seed(core, world.a)
    r = core.audit.verify(world.a)
    assert r.ok and r.count >= 5 and len(r.head) == 64 and GENESIS != r.head


def test_audit_detects_modified_entry(core, world):
    _seed(core, world.a)
    core.db.execute("UPDATE audit_log SET actor='mallory' WHERE org_id=? AND seq=3", (world.a,))
    r = core.audit.verify(world.a)
    assert not r.ok and r.bad_seq == 3 and "MAC" in r.reason


def test_audit_detects_deleted_inserted_and_reordered(core, world):
    _seed(core, world.a)
    snap = core.audit.checkpoint(world.a)
    core.db.execute("DELETE FROM audit_log WHERE org_id=? AND seq=2", (world.a,))
    assert not core.audit.verify(world.a).ok
    # re-number to hide the gap: previous-link mismatch must still be caught
    core.db.execute("UPDATE audit_log SET seq=seq-1 WHERE org_id=? AND seq>2", (world.a,))
    r = core.audit.verify(world.a)
    assert not r.ok
    assert not core.audit.verify(world.a, expected_head=snap["head"], expected_count=snap["count"]).ok


def test_audit_tail_truncation_needs_checkpoint(core, world):
    _seed(core, world.a)
    cp = core.audit.checkpoint(world.a)
    core.db.execute("DELETE FROM audit_log WHERE org_id=? AND seq=?", (world.a, cp["count"]))
    assert core.audit.verify(world.a).ok  # a bare chain cannot see tail truncation (documented)
    r = core.audit.verify(world.a, expected_head=cp["head"], expected_count=cp["count"])
    assert not r.ok and "checkpoint" in r.reason


def test_audit_cannot_be_rechained_without_the_key(core, world):
    _seed(core, world.a)
    # an attacker with DB write access recomputes plain SHA-256 links: MACs still fail
    import hashlib
    import json

    rows = core.db.all("SELECT * FROM audit_log WHERE org_id=? ORDER BY seq", (world.a,))
    prev = GENESIS
    for r in rows:
        entry = {"org": r["org_id"], "seq": r["seq"], "ts": r["ts"], "actor": "evil", "action": r["action"], "target": r["target"], "detail": json.loads(r["detail"])}
        mac = hashlib.sha256(canonical_json(entry) + prev.encode()).hexdigest()
        core.db.execute("UPDATE audit_log SET actor='evil', prev_mac=?, mac=? WHERE org_id=? AND seq=?", (prev, mac, world.a, r["seq"]))
        prev = mac
    assert not core.audit.verify(world.a).ok


def test_audit_chains_are_per_org(core, world):
    _seed(core, world.a, 3)
    _seed(core, world.b, 2)
    core.db.execute("UPDATE audit_log SET actor='x' WHERE org_id=? AND seq=1", (world.a,))
    assert not core.audit.verify(world.a).ok and core.audit.verify(world.b).ok


def test_audit_query_is_org_scoped_and_escapes_like(core, world):
    _seed(core, world.a, 2)
    assert all(e["action"].startswith("thing") for e in core.audit.query(world.a, action_prefix="thing"))
    assert core.audit.query(world.a, action_prefix="%") == []
    assert core.audit.query(world.b, action_prefix="thing") == []
