"""Two-phase driver for the upgrade-from-history check (tests/test_upgrade_from_history.py).

Run as `python upgrade_phase.py create STATE.json DB` against an OLD source tree, then
`python upgrade_phase.py open STATE.json DB` against the CURRENT tree. Only the public library surface that exists in both
trees is used. The result of each phase is printed as one JSON object.
"""

from __future__ import annotations

import json
import sys

import identity_core
from identity_core.authn.oauth import pkce_challenge
from identity_core.authz.repo import ApprovalGrant
from identity_core.config import Settings
from identity_core.core import Core
from identity_core.db import schema_version
from identity_core.vault import KeyVault

PW = "correct-horse-battery-9X"
CB = "https://app.test/cb"


def settings(db: str) -> Settings:
    return Settings(db_path=db, password_time_cost=1, password_memory_kib=8, password_parallelism=1, allow_weak_password_params=True,
                    issuer="http://idp.test", audience="api.test").validate()


def client_refresh_token(core: Core, org: str, client: dict, uma_access: str) -> str:
    verified = core.tokens.verify_access(uma_access)
    verifier = "v" * 64
    out = core.oauth.authorize(verified, client_id=client["client_id"], redirect_uri=CB, scope="openid profile", state="s", nonce="n",
                               code_challenge=pkce_challenge(verifier), code_challenge_method="S256")
    code = out["code"]
    tok = core.oauth.token({"grant_type": "authorization_code", "code": code, "redirect_uri": CB, "code_verifier": verifier},
                           client_id=client["client_id"], client_secret=client["client_secret"])
    return tok["refresh_token"]


def create(state_path: str, db: str) -> dict:
    vault = KeyVault.generate()
    core = Core.open(settings(db), vault=vault)
    org = core.orgs.create("acme", "Acme")["id"]
    admin = core.principals.create_user(org, "root", password=PW)
    uma = core.principals.create_user(org, "uma", password=PW)
    core.authz_repo.create_role(org, "everything", ["*"], actor="test")
    core.authz_repo.assign_role(org, admin["id"], "everything", actor="test", approved=ApprovalGrant("test"))
    client = core.oauth.register_client(org, "app", kind="confidential", redirect_uris=[CB], scopes=["openid", "profile"], actor="test")
    uma_login = core.auth.login("acme", "uma", PW).tokens
    assert uma_login is not None
    first_party = core.auth.login("acme", "uma", PW).tokens
    assert first_party is not None
    tokens = {"replayed_in_old": client_refresh_token(core, org, client, uma_login.access_token),
              "kept_for_new": client_refresh_token(core, org, client, uma_login.access_token)}
    # The defect this tree is expected to carry (R4-01): the client's refresh token is accepted at the first-party endpoint.
    try:
        core.auth.refresh(tokens["replayed_in_old"])
        replay_in_old = "accepted"
    except Exception as exc:
        replay_in_old = f"refused:{type(exc).__name__}"
    state = {"org": org, "admin": admin["id"], "uma": uma["id"], "client": client, "key": vault.export_b64(),
             "kept_client_refresh": tokens["kept_for_new"], "first_party_refresh": first_party.refresh_token}
    with open(state_path, "w") as f:
        json.dump(state, f)
    out = {"source": identity_core.__file__, "schema_version": schema_version(core.db), "replay_at_first_party_endpoint": replay_in_old,
           "audit_ok": core.audit.verify(org).ok}
    core.close()
    return out


def open_current(state_path: str, db: str) -> dict:
    with open(state_path) as f:
        st = json.load(f)
    out: dict = {"source": identity_core.__file__}
    core = Core.open(settings(db), vault=KeyVault.from_b64(st["key"]))
    out["schema_version"] = schema_version(core.db)
    out["logins"] = {n: core.auth.login("acme", n, PW).tokens is not None for n in ("root", "uma")}
    out["first_party_refresh"] = "accepted" if core.auth.refresh(st["first_party_refresh"]).refresh_token else "refused"
    try:
        core.auth.refresh(st["kept_client_refresh"])
        out["old_client_token_at_first_party_endpoint"] = "accepted"
    except Exception as exc:
        out["old_client_token_at_first_party_endpoint"] = f"refused:{type(exc).__name__}"
    cl = st["client"]
    ok = core.oauth.token({"grant_type": "refresh_token", "refresh_token": st["kept_client_refresh"]},
                          client_id=cl["client_id"], client_secret=cl["client_secret"])
    out["old_client_token_at_client_endpoint"] = "accepted" if ok.get("refresh_token") else "refused"
    out["audit_ok"] = core.audit.verify(st["org"]).ok
    out["admin_holds_org_users_create"] = core.authorizer.check_uncached(st["org"], st["admin"], "org.users.create", f"org:{st['org']}").allowed
    out["uma_holds_org_users_create"] = core.authorizer.check_uncached(st["org"], st["uma"], "org.users.create", f"org:{st['org']}").allowed
    core.principals.create_user(st["org"], "new_after_upgrade", password=PW)
    out["new_write_after_upgrade"] = True
    core.close()
    return out


if __name__ == "__main__":
    phase, state_file, database = sys.argv[1:4]
    print(json.dumps(create(state_file, database) if phase == "create" else open_current(state_file, database)))
