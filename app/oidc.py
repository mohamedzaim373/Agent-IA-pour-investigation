"""Authentification OpenID Connect avec Keycloak (ENF-05, GP-03).

Keycloak authentifie les analystes (identifiant, mot de passe, MFA, SSO…) ; le service
ne voit jamais leur mot de passe. L'interface obtient un jeton d'accès par le flux
« Authorization Code + PKCE » et l'envoie dans l'en-tête Authorization. Le service :

  1. vérifie la signature du jeton avec les clés publiques du realm (JWKS, mises en
     cache, rechargées si une clé inconnue apparaît : rotation des clés) ;
  2. contrôle l'émetteur (realm), l'expiration, le type (jeton d'accès, pas d'identité)
     et le destinataire (audience ou client autorisé) ;
  3. traduit les rôles Keycloak (rôles du client et du realm) en droits SOC définis dans
     config/analysts.yaml : un rôle Keycloak « analyst » donne les droits du rôle
     « analyst » du fichier. Plusieurs rôles se cumulent.

Les droits restent donc décidés par la politique du projet ; Keycloak décide qui est qui.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

import jwt
import requests

from gateway.policy import AnalystIdentity, IdentityDirectory

ALLOWED_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"]


class AuthError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass
class KeycloakConfig:
    issuer: str
    jwks_url: str
    client_id: str
    audience: str
    verify_tls: bool = True
    leeway_s: int = 30


class JwksCache:
    """Clés publiques du realm, rechargées au plus toutes les 10 s si une clé est inconnue."""

    def __init__(self, url: str, verify_tls: bool = True, fetch: Callable[[], dict[str, Any]] | None = None):
        self.url = url
        self.verify_tls = verify_tls
        self._fetch = fetch or self._http_fetch
        self._keys: dict[str, jwt.PyJWK] = {}
        self._loaded_at = 0.0
        self._lock = threading.Lock()

    def _http_fetch(self) -> dict[str, Any]:
        resp = requests.get(self.url, timeout=5, verify=self.verify_tls)
        resp.raise_for_status()
        return resp.json()

    def _reload(self) -> None:
        try:
            data = self._fetch()
        except (requests.RequestException, ValueError) as exc:
            raise AuthError(503, f"Keycloak injoignable (clés du realm) : {exc}") from exc
        keys = {}
        for k in data.get("keys", []):
            if k.get("use", "sig") != "sig" or not k.get("kid"):
                continue
            try:
                keys[k["kid"]] = jwt.PyJWK(k)
            except jwt.PyJWKError:
                continue  # algorithme non pris en charge (ex. clé de chiffrement RSA-OAEP)
        self._keys = keys
        self._loaded_at = time.monotonic()

    def get(self, kid: str) -> jwt.PyJWK:
        with self._lock:
            if kid not in self._keys and time.monotonic() - self._loaded_at > 10:
                self._reload()
            key = self._keys.get(kid)
        if key is None:
            raise AuthError(401, "jeton signé par une clé inconnue du realm")
        return key


class KeycloakVerifier:
    def __init__(self, config: KeycloakConfig, jwks: JwksCache | None = None):
        self.config = config
        self.jwks = jwks or JwksCache(config.jwks_url, config.verify_tls)

    def verify(self, token: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise AuthError(401, "jeton illisible") from exc
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:  # refuse « none » et les algorithmes symétriques
            raise AuthError(401, f"algorithme de signature refusé : {alg}")
        key = self.jwks.get(str(header.get("kid", "")))
        try:
            claims = jwt.decode(
                token, key=key.key, algorithms=[alg], issuer=self.config.issuer, leeway=self.config.leeway_s,
                options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": False},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthError(401, "jeton expiré : reconnectez-vous") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthError(401, "jeton émis par un autre realm") from exc
        except jwt.PyJWTError as exc:
            raise AuthError(401, f"jeton invalide : {exc}") from exc
        if claims.get("typ") not in (None, "Bearer"):
            raise AuthError(401, f"type de jeton refusé : {claims.get('typ')} (jeton d'accès attendu)")
        aud = claims.get("aud") or []
        aud = [aud] if isinstance(aud, str) else list(aud)
        if self.config.audience not in aud and claims.get("azp") != self.config.client_id:
            raise AuthError(401, "jeton destiné à une autre application")
        return claims

    def roles(self, claims: dict[str, Any]) -> set[str]:
        realm = set((claims.get("realm_access") or {}).get("roles") or [])
        client = set(((claims.get("resource_access") or {}).get(self.config.client_id) or {}).get("roles") or [])
        return realm | client

    def identity(self, claims: dict[str, Any], directory: IdentityDirectory) -> AnalystIdentity:
        analyst_id = str(claims.get("preferred_username") or claims["sub"])
        name = str(claims.get("name") or analyst_id)
        try:
            identity = directory.from_roles(analyst_id, name, self.roles(claims))
        except KeyError as exc:
            raise AuthError(403, str(exc).strip("'\"")) from exc
        directory.register(identity)
        return identity


KC_ERRORS = {
    "invalid_grant": "E-mail ou mot de passe incorrect.",
    "unauthorized_client": "Connexion par mot de passe non autorisée pour ce client Keycloak (activer « Direct access grants »).",
    "invalid_client": "Client Keycloak inconnu (KEYCLOAK_CLIENT_ID).",
}


class KeycloakPasswordGrant:
    """Connexion par e-mail et mot de passe : le service transmet les identifiants à Keycloak (flux « password »
    du client) qui les vérifie (protection contre la force brute, comptes désactivés…) ; le mot de passe n'est ni
    journalisé ni conservé. Les jetons obtenus sont placés dans des cookies HttpOnly : l'interface ne les voit
    jamais (aucun jeton dans le stockage du navigateur)."""

    def __init__(self, token_url: str, logout_url: str, client_id: str, verify_tls: bool = True,
                 post: Callable[[str, dict[str, str]], tuple[int, dict[str, Any]]] | None = None):
        self.token_url = token_url
        self.logout_url = logout_url
        self.client_id = client_id
        self.verify_tls = verify_tls
        self._post = post or self._http_post

    def _http_post(self, url: str, data: dict[str, str]) -> tuple[int, dict[str, Any]]:
        try:
            resp = requests.post(url, data=data, timeout=10, verify=self.verify_tls)
        except requests.RequestException as exc:
            raise AuthError(503, f"Keycloak injoignable : {exc}") from exc
        try:
            body = resp.json() if resp.content else {}
        except ValueError:
            body = {}
        return resp.status_code, body

    def _token(self, data: dict[str, str]) -> dict[str, Any]:
        status, body = self._post(self.token_url, {"client_id": self.client_id, **data})
        if status == 200 and body.get("access_token"):
            return body
        err = str(body.get("error") or "")
        desc = str(body.get("error_description") or "")
        if "disabled" in desc.lower():
            raise AuthError(401, "Compte désactivé ou temporairement bloqué après trop d'échecs. Réessayez plus tard.")
        if "not fully set up" in desc.lower():
            raise AuthError(401, "Compte incomplet : une action est requise dans Keycloak (mot de passe, OTP…).")
        if status >= 500:
            raise AuthError(503, "Keycloak indisponible.")
        raise AuthError(401, KC_ERRORS.get(err, f"Connexion refusée par Keycloak ({err or status})."))

    def login(self, username: str, password: str) -> dict[str, Any]:
        return self._token({"grant_type": "password", "username": username, "password": password, "scope": "openid"})

    def refresh(self, refresh_token: str) -> dict[str, Any]:
        try:
            return self._token({"grant_type": "refresh_token", "refresh_token": refresh_token})
        except AuthError as exc:
            raise AuthError(401, "session expirée : reconnectez-vous") from exc

    def logout(self, refresh_token: str) -> None:
        try:
            self._post(self.logout_url, {"client_id": self.client_id, "refresh_token": refresh_token})
        except AuthError:
            pass


def looks_like_jwt(token: str) -> bool:
    parts = token.split(".")
    return len(parts) == 3 and all(parts)


class Authenticator:
    """Résout l'identité d'une requête selon le mode : token, keycloak ou mixed."""

    def __init__(self, *, mode: str, directory: IdentityDirectory, token_store: Any,
                 verifier: KeycloakVerifier | None, on_new_session: Callable[[AnalystIdentity, dict[str, Any]], None] | None = None):
        if mode not in {"token", "keycloak", "mixed"}:
            raise ValueError(f"AUTH_MODE inconnu : {mode} (token | keycloak | mixed)")
        if mode != "token" and verifier is None:
            raise ValueError("AUTH_MODE=keycloak/mixed : KEYCLOAK_URL doit être défini")
        self.mode = mode
        self.directory = directory
        self.tokens = token_store
        self.verifier = verifier
        self.on_new_session = on_new_session
        self._sessions: set[str] = set()
        self._lock = threading.Lock()

    def authenticate(self, token: str | None) -> AnalystIdentity:
        if not token:
            raise AuthError(401, "jeton absent")
        if self.mode in {"keycloak", "mixed"} and looks_like_jwt(token):
            assert self.verifier is not None
            claims = self.verifier.verify(token)
            identity = self.verifier.identity(claims, self.directory)
            sid = str(claims.get("sid") or claims.get("session_state") or "")
            if sid and self.on_new_session:
                with self._lock:
                    new = sid not in self._sessions
                    self._sessions.add(sid)
                if new:
                    self.on_new_session(identity, claims)
            return identity
        if self.mode == "keycloak":
            raise AuthError(401, "jeton Keycloak attendu")
        analyst_id = self.tokens.verify(token)
        if analyst_id is None:
            raise AuthError(401, "jeton absent ou invalide")
        try:
            return self.directory.get(analyst_id)
        except KeyError as exc:
            raise AuthError(403, str(exc).strip("'\"")) from exc

    def public_config(self, settings: Any) -> dict[str, Any]:
        """Configuration publique pour l'interface (aucun secret : le client est public, PKCE)."""
        out: dict[str, Any] = {"mode": self.mode, "login": "password" if self.mode != "token" else "token",
                               "keycloak": None}
        if self.mode != "token":
            out["keycloak"] = {"url": settings.keycloak_url.rstrip("/"), "realm": settings.keycloak_realm,
                               "client_id": settings.keycloak_client_id}
        return out


def build_authenticator(settings: Any, directory: IdentityDirectory, token_store: Any,
                        on_new_session: Callable[[AnalystIdentity, dict[str, Any]], None] | None = None,
                        jwks: JwksCache | None = None) -> Authenticator:
    verifier = None
    if settings.auth_mode in {"keycloak", "mixed"} and settings.keycloak_url:
        verifier = KeycloakVerifier(KeycloakConfig(
            issuer=settings.keycloak_issuer, jwks_url=settings.keycloak_jwks_url,
            client_id=settings.keycloak_client_id, audience=settings.keycloak_audience or settings.keycloak_client_id,
            verify_tls=settings.keycloak_verify_tls,
        ), jwks)
    return Authenticator(mode=settings.auth_mode, directory=directory, token_store=token_store, verifier=verifier,
                         on_new_session=on_new_session)


def jwks_from_json(data: dict[str, Any]) -> Callable[[], dict[str, Any]]:
    """Source de clés fixe (tests)."""
    return lambda: json.loads(json.dumps(data))
