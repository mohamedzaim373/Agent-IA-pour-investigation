"""Authentification Keycloak (OpenID Connect) : vérification des jetons et droits issus des rôles."""

from __future__ import annotations

import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.api import create_app
from app.auth import TokenStore
from app.oidc import JwksCache

ISSUER = "http://keycloak.test/realms/soc"
CLIENT = "soc-investigator"


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


KEY = _key()
OTHER_KEY = _key()


def jwk(private, kid):
    data = jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key(), as_dict=True)
    return dict(data, kid=kid, use="sig", alg="RS256")


def token(roles=("analyst",), *, key=KEY, kid="k1", exp=300, iss=ISSUER, aud=(CLIENT, "account"), azp=CLIENT,
          typ="Bearer", username="ymansouri", realm_roles=(), sid="s-1", alg="RS256", extra=None):
    now = int(time.time())
    claims = {"iss": iss, "sub": f"uuid-{username}", "iat": now, "exp": now + exp, "typ": typ, "azp": azp,
              "aud": list(aud), "preferred_username": username, "name": f"Y. {username}", "sid": sid,
              "resource_access": {CLIENT: {"roles": list(roles)}}, "realm_access": {"roles": list(realm_roles)}}
    claims.update(extra or {})
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


class Fetcher:
    def __init__(self, keys):
        self.keys = keys
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return {"keys": self.keys}


@pytest.fixture()
def kc_settings(settings):
    from dataclasses import replace

    return replace(settings, auth_mode="keycloak", keycloak_url="http://keycloak.test", keycloak_realm="soc",
                   keycloak_client_id=CLIENT)


def make_client(settings, investigator, fetcher):
    app = create_app(settings, investigator, jwks=JwksCache("http://keycloak.test/certs", fetch=fetcher))
    return TestClient(app)


@pytest.fixture()
def fetcher():
    return Fetcher([jwk(KEY, "k1")])


@pytest.fixture()
def kc(kc_settings, investigator, fetcher):
    with make_client(kc_settings, investigator, fetcher) as c:
        yield c


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def test_public_auth_config(kc):
    cfg = kc.get("/api/auth/config").json()
    assert cfg == {"mode": "keycloak", "keycloak": {"url": "http://keycloak.test", "realm": "soc", "client_id": CLIENT}}


def test_valid_token_maps_roles_to_soc_rights(kc, investigator):
    me = kc.get("/api/me", headers=bearer(token())).json()
    assert me["analyst_id"] == "ymansouri" and me["name"] == "Y. ymansouri" and me["role"] == "analyst"
    assert me["max_autonomy"] == "N2" and "ti_lookup" in me["tools"] and me["can_approve"]
    sessions = [e for e in investigator.audit.entries() if e.event_type == "session_start"]
    kc.get("/api/me", headers=bearer(token()))
    assert len([e for e in investigator.audit.entries() if e.event_type == "session_start"]) == len(sessions) == 1
    assert sessions[0].actor == "analyst:ymansouri"


def test_roles_are_cumulative_and_realm_roles_count(kc):
    me = kc.get("/api/me", headers=bearer(token(("junior",), realm_roles=("auditor",), username="mix"))).json()
    assert me["role"] == "auditor+junior" and me["max_autonomy"] == "N1"
    assert me["can_read_audit"] and "ti_lookup" not in me["tools"]


@pytest.mark.parametrize("bad,reason", [
    (lambda: token(exp=-120), "expiré"),
    (lambda: token(iss="http://evil/realms/soc"), "autre realm"),
    (lambda: token(aud=("account",), azp="autre-client"), "autre application"),
    (lambda: token(typ="ID"), "type de jeton"),
    (lambda: token(key=OTHER_KEY), "invalide"),
    (lambda: token(kid="inconnue"), "clé inconnue"),
    (lambda: "pas.un.jeton", "illisible"),
])
def test_invalid_tokens_are_rejected(kc, bad, reason):
    res = kc.get("/api/me", headers=bearer(bad()))
    assert res.status_code == 401 and reason in res.json()["detail"], res.json()


def test_unsigned_and_symmetric_tokens_are_rejected(kc):
    unsigned = jwt.encode({"iss": ISSUER, "sub": "x", "exp": int(time.time()) + 60, "iat": int(time.time())}, None,
                          algorithm="none", headers={"kid": "k1"})
    assert kc.get("/api/me", headers=bearer(unsigned)).status_code == 401
    # Attaque par confusion d'algorithme : HS256 signé avec la clé publique du realm.
    pub = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    import base64
    import hashlib
    import hmac
    import json

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    now = int(time.time())
    signing_input = (b64(json.dumps({"alg": "HS256", "kid": "k1", "typ": "JWT"}).encode()) + "." +
                     b64(json.dumps({"iss": ISSUER, "sub": "x", "iat": now, "exp": now + 60, "azp": CLIENT,
                                     "resource_access": {CLIENT: {"roles": ["soc_manager"]}}}).encode()))
    forged = signing_input + "." + b64(hmac.new(pub, signing_input.encode(), hashlib.sha256).digest())
    res = kc.get("/api/me", headers=bearer(forged))
    assert res.status_code == 401 and "algorithme" in res.json()["detail"]


def test_user_without_soc_role_is_forbidden(kc):
    res = kc.get("/api/me", headers=bearer(token(("offline_access",))))
    assert res.status_code == 403 and "aucun rôle SOC" in res.json()["detail"]


def test_static_tokens_refused_in_keycloak_mode(kc, kc_settings):
    static = TokenStore(kc_settings.data_dir / "tokens.json").issue("jdupont")
    res = kc.get("/api/me", headers=bearer(static))
    assert res.status_code == 401 and "Keycloak" in res.json()["detail"]


def test_mixed_mode_accepts_both(kc_settings, investigator, fetcher):
    from dataclasses import replace

    mixed = replace(kc_settings, auth_mode="mixed")
    with make_client(mixed, investigator, fetcher) as c:
        static = TokenStore(mixed.data_dir / "tokens.json").issue("jdupont")
        assert c.get("/api/me", headers=bearer(static)).json()["analyst_id"] == "jdupont"
        assert c.get("/api/me", headers=bearer(token())).json()["analyst_id"] == "ymansouri"


def test_key_rotation_reloads_jwks(kc_settings, investigator):
    fetch = Fetcher([jwk(KEY, "k1")])
    with make_client(kc_settings, investigator, fetch) as c:
        assert c.get("/api/me", headers=bearer(token())).status_code == 200
        fetch.keys = [jwk(KEY, "k1"), jwk(OTHER_KEY, "k2")]
        import app.oidc as oidc

        c.app  # noqa: B018 - la clé k2 apparaît après le délai minimal de rechargement
        orig = oidc.time.monotonic
        oidc.time.monotonic = lambda: orig() + 60
        try:
            res = c.get("/api/me", headers=bearer(token(key=OTHER_KEY, kid="k2", username="nouveau")))
        finally:
            oidc.time.monotonic = orig
        assert res.status_code == 200 and fetch.calls == 2


def test_keycloak_user_runs_and_approves_an_investigation(kc):
    analyst = bearer(token(username="ymansouri"))
    res = kc.post("/api/investigations", json={"scenario_id": "S4", "autonomy_level": "N0"}, headers=analyst)
    assert res.status_code == 202
    inv_id = res.json()["investigation_id"]
    deadline = time.time() + 60
    while time.time() < deadline:
        info = kc.get(f"/api/investigations/{inv_id}", headers=analyst).json()
        for p in info.get("pending_approval_list", []):
            ok = kc.post(f"/api/approvals/{p['id']}", json={"approve": True, "reason": "ok"},
                         headers=bearer(token(("soc_manager",), username="chef", sid="s-2")))
            assert ok.status_code == 200
        if info["status"] in {"completed", "stopped", "error"}:
            break
        time.sleep(0.2)
    assert info["status"] == "completed" and info["analyst_id"] == "ymansouri"
    audit = kc.get(f"/api/audit/{inv_id}", headers=analyst).json()
    decisions = [e for e in audit if e["event_type"] == "approval_decision"]
    assert decisions and all(e["actor"] == "analyst:chef" and e["decision"] == "approved" for e in decisions)


def test_auditor_from_keycloak_is_read_only(kc):
    auditor = bearer(token(("auditor",), username="audit", sid="s-3"))
    assert kc.post("/api/investigations", json={"scenario_id": "S4"}, headers=auditor).status_code == 403
    assert kc.get("/api/audit/verify", headers=auditor).json()["ok"]
