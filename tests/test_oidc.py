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
    assert cfg == {"mode": "keycloak", "login": "password",
                   "keycloak": {"url": "http://keycloak.test", "realm": "soc", "client_id": CLIENT}}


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


# ------------------------------------------------- connexion par e-mail et mot de passe (cookies HttpOnly)
class FakeKeycloak:
    """Point de terminaison « token » de Keycloak : flux password et refresh_token."""

    def __init__(self, users):
        self.users = users           # e-mail -> (mot de passe, rôles, identifiant)
        self.calls = []
        self.refresh = {}

    def __call__(self, url, data):
        self.calls.append((url, dict(data, password="***") if "password" in data else dict(data)))
        if url.endswith("/logout"):
            self.refresh.pop(data.get("refresh_token"), None)
            return 204, {}
        if data["grant_type"] == "password":
            user = self.users.get(data["username"])
            if user is None or user[0] != data["password"]:
                return 401, {"error": "invalid_grant", "error_description": "Invalid user credentials"}
            roles, username, exp = user[1], user[2], user[3] if len(user) > 3 else 300
        elif data["grant_type"] == "refresh_token":
            if data["refresh_token"] not in self.refresh:
                return 400, {"error": "invalid_grant", "error_description": "Session not active"}
            roles, username, exp = self.refresh[data["refresh_token"]]
        else:
            return 400, {"error": "unsupported_grant_type"}
        rt = f"rt-{len(self.calls)}"
        self.refresh[rt] = (roles, username, exp)
        return 200, {"access_token": token(roles, username=username, exp=exp, sid=f"s-{username}"), "expires_in": exp,
                     "refresh_token": rt, "refresh_expires_in": 1800, "token_type": "Bearer"}


@pytest.fixture()
def kc_login(kc_settings, investigator, fetcher):
    fake = FakeKeycloak({"jdupont@lab.local": ("Motdepasse-Demo-2026", ["analyst"], "jdupont"),
                         "aaudit@lab.local": ("Motdepasse-Demo-2026", ["auditor"], "aaudit"),
                         "court@lab.local": ("Motdepasse-Demo-2026", ["analyst"], "court", -60)})
    app = create_app(kc_settings, investigator, jwks=JwksCache("http://keycloak.test/certs", fetch=fetcher), kc_post=fake)
    with TestClient(app) as c:
        yield c, fake


def test_login_with_email_and_password_sets_httponly_cookies(kc_login, investigator):
    c, fake = kc_login
    r = c.post("/api/auth/login", json={"email": "jdupont@lab.local", "password": "Motdepasse-Demo-2026"})
    assert r.status_code == 200, r.text
    assert r.json()["analyst_id"] == "jdupont" and r.json()["role"] == "analyst"
    cookies = r.headers.get_list("set-cookie")
    assert any(h.startswith("soc_at=") and "HttpOnly" in h and "SameSite=strict" in h and "Path=/api" in h for h in cookies)
    assert any(h.startswith("soc_rt=") and "HttpOnly" in h for h in cookies)
    assert "access_token" not in r.text  # aucun jeton exposé au JavaScript
    assert fake.calls[0][1]["username"] == "jdupont@lab.local" and fake.calls[0][1]["grant_type"] == "password"
    assert c.get("/api/me").json()["analyst_id"] == "jdupont"  # session portée par le cookie
    assert any(e.event_type == "session_start" and e.actor == "analyst:jdupont" for e in investigator.audit.entries())


def test_wrong_password_is_refused_and_audited(kc_login, investigator):
    c, _ = kc_login
    r = c.post("/api/auth/login", json={"email": "jdupont@lab.local", "password": "faux"})
    assert r.status_code == 401 and "incorrect" in r.json()["detail"]
    assert "soc_at" not in r.headers.get("set-cookie", "")
    failed = [e for e in investigator.audit.entries() if e.event_type == "login_failed"]
    assert failed and failed[-1].details["login"] == "jdupont@lab.local" and "faux" not in str(failed[-1].details)
    assert c.get("/api/me").status_code == 401


def test_cookie_session_requires_csrf_header_on_writes(kc_login):
    c, _ = kc_login
    c.post("/api/auth/login", json={"email": "jdupont@lab.local", "password": "Motdepasse-Demo-2026"})
    r = c.post("/api/alerts", json={"alert": {"manual": True, "host": "WS-01", "timestamp": "2026-12-01T10:00:00Z",
                                              "title": "test"}})
    assert r.status_code == 403 and "CSRF" in r.json()["detail"]
    r = c.post("/api/alerts", headers={"X-SOC-Client": "1"},
               json={"alert": {"manual": True, "host": "WS-01", "timestamp": "2026-12-01T10:00:00Z", "title": "test"}})
    assert r.status_code == 201, r.text


def test_expired_access_token_is_refreshed_transparently(kc_login):
    c, fake = kc_login
    assert c.post("/api/auth/login", json={"email": "court@lab.local", "password": "Motdepasse-Demo-2026"}).status_code == 401
    # Jeton d'accès expiré dans le cookie, jeton de rafraîchissement valide : nouvelle paire posée sans reconnexion
    status_, body = fake("http://kc/token", {"grant_type": "password", "username": "jdupont@lab.local",
                                             "password": "Motdepasse-Demo-2026"})
    c.cookies.set("soc_at", token(["analyst"], username="jdupont", exp=-120), path="/api")
    c.cookies.set("soc_rt", body["refresh_token"], path="/api")
    r = c.get("/api/me")
    assert r.status_code == 200 and r.json()["analyst_id"] == "jdupont"
    assert any(h.startswith("soc_at=") for h in r.headers.get_list("set-cookie"))
    assert fake.calls[-1][1]["grant_type"] == "refresh_token"


def test_logout_ends_keycloak_session_and_clears_cookies(kc_login, investigator):
    c, fake = kc_login
    c.post("/api/auth/login", json={"email": "aaudit@lab.local", "password": "Motdepasse-Demo-2026"})
    assert c.get("/api/me").json()["role"] == "auditor"
    r = c.post("/api/auth/logout")
    assert r.status_code == 200 and any(url.endswith("/logout") for url, _ in fake.calls)
    assert all("Max-Age=0" in h or "expires=" in h.lower() for h in r.headers.get_list("set-cookie"))
    assert c.get("/api/me").status_code == 401
    assert any(e.event_type == "session_end" and e.actor == "analyst:aaudit" for e in investigator.audit.entries())
