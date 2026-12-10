import { backend } from "./backend";
import { getBaseUrl, setSession } from "./settings";

/**
 * Connexion de l'analyste : e-mail et mot de passe vérifiés par Keycloak.
 *
 * L'interface envoie les identifiants à POST /api/auth/login ; le service les transmet à Keycloak et pose
 * la session dans des cookies HttpOnly (illisibles par le JavaScript, jamais dans le stockage du navigateur).
 * Le jeton d'accès expiré est renouvelé par le service, sans action de l'interface. Les requêtes modifiantes
 * portent l'en-tête X-SOC-Client (protection CSRF).
 *
 * Le mode « token » (jetons de service, tests automatisés) reste accepté par le service.
 */

export interface AuthConfig {
  mode: "token" | "keycloak" | "mixed";
  login: "password" | "token";
  keycloak: { url: string; realm: string; client_id: string } | null;
}

let config: AuthConfig = { mode: "keycloak", login: "password", keycloak: null };
let reachable = true;

export const authConfig = () => config;
export const serviceReachable = () => reachable;

/** À appeler avant le premier rendu : lit le mode de connexion et restaure une session existante (cookie). */
export async function initAuth(): Promise<void> {
  try {
    const res = await fetch(`${getBaseUrl()}/auth/config`, { headers: { Accept: "application/json" } });
    if (res.ok) config = (await res.json()) as AuthConfig;
  } catch {
    reachable = false;
    return;
  }
  if (config.login !== "password") return;
  try {
    const res = await backend.session();
    setSession({ token: "", user: res.user, provider: "keycloak" }, false);
  } catch {
    setSession(null, false); // pas de session : page de connexion
  }
}

export async function loginWithPassword(email: string, password: string): Promise<void> {
  const res = await backend.passwordLogin(email, password);
  setSession({ token: "", user: res.user, provider: "keycloak" }, false);
}

/** Déconnexion : fin de la session Keycloak (SSO) et suppression des cookies par le service. */
export async function logout(): Promise<void> {
  try {
    await backend.logout();
  } finally {
    setSession(null, true);
  }
}

/** Gestion du compte Keycloak (mot de passe, double authentification, sessions). */
export const accountUrl = () => (config.keycloak ? `${config.keycloak.url}/realms/${config.keycloak.realm}/account` : null);
