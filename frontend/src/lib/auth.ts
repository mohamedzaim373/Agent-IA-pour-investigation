import Keycloak from "keycloak-js";
import { backend, setTokenProvider } from "./backend";
import { getBaseUrl, getSession, setSession } from "./settings";

/**
 * Authentification de l'interface. Le mode est annoncé par le service (GET /api/auth/config) :
 *   - token    : jeton délivré par scripts.create_token, saisi à la connexion ;
 *   - keycloak : OpenID Connect avec Keycloak (Authorization Code + PKCE, client public) ;
 *   - mixed    : les deux.
 * Avec Keycloak, le jeton d'accès reste en mémoire (jamais dans le stockage du navigateur) ;
 * il est rafraîchi avant chaque requête s'il expire dans moins de 30 s.
 */

export interface AuthConfig {
  mode: "token" | "keycloak" | "mixed";
  keycloak: { url: string; realm: string; client_id: string } | null;
}

let config: AuthConfig = { mode: "token", keycloak: null };
let kc: Keycloak | null = null;
let initError: string | null = null;

export const authConfig = () => config;
export const keycloakError = () => initError;
export const keycloakEnabled = () => config.mode !== "token" && !!kc;

async function establishSession(): Promise<void> {
  if (!kc?.token) return;
  const res = await backend.login(kc.token);
  setSession({ token: "", user: res.user, provider: "keycloak" }, false);
}

function endSession() {
  if (getSession()?.provider === "keycloak") setSession(null, false);
}

/** À appeler une fois avant le premier rendu : traite le retour de Keycloak et restaure la session SSO. */
export async function initAuth(): Promise<void> {
  try {
    const res = await fetch(`${getBaseUrl()}/auth/config`, { headers: { Accept: "application/json" } });
    if (res.ok) config = (await res.json()) as AuthConfig;
  } catch {
    return; // service injoignable : la page de connexion l'affichera
  }
  if (config.mode === "token" || !config.keycloak) return;

  kc = new Keycloak({ url: config.keycloak.url, realm: config.keycloak.realm, clientId: config.keycloak.client_id });
  kc.onTokenExpired = () => void kc?.updateToken(30).catch(endSession);
  kc.onAuthLogout = endSession;
  kc.onAuthRefreshError = endSession;
  setTokenProvider(async () => {
    const s = getSession();
    if (s?.provider !== "keycloak") return s?.token || undefined;
    try {
      await kc?.updateToken(30);
    } catch {
      endSession();
      return undefined;
    }
    return kc?.token;
  });
  try {
    const authenticated = await kc.init({
      onLoad: "check-sso",
      pkceMethod: "S256",
      checkLoginIframe: false,
      silentCheckSsoRedirectUri: `${window.location.origin}/silent-check-sso.html`,
    });
    if (authenticated) await establishSession();
    else endSession();
  } catch (e) {
    initError = e instanceof Error ? e.message : `Keycloak injoignable (${config.keycloak.url}).`;
    endSession();
  }
}

/** Redirige vers la page de connexion Keycloak (retour sur `path`). */
export function loginWithKeycloak(path = "/") {
  void kc?.login({ redirectUri: `${window.location.origin}${path}` });
}

/** Déconnexion : session locale, puis session SSO Keycloak le cas échéant. */
export async function logout(): Promise<void> {
  const provider = getSession()?.provider;
  setSession(null, provider !== "keycloak");
  if (provider === "keycloak" && kc) await kc.logout({ redirectUri: `${window.location.origin}/login` });
}

/** Lien vers la gestion du compte Keycloak (mot de passe, MFA, sessions). */
export const accountUrl = () => (config.keycloak ? `${config.keycloak.url}/realms/${config.keycloak.realm}/account` : null);
