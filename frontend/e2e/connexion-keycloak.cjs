// Connexion Keycloak de bout en bout (vrai serveur Keycloak, vrai navigateur).
//
//   BASE_URL=http://localhost:8000 KC_PASSWORD=... node frontend/e2e/connexion-keycloak.cjs
//
// Prérequis : application en AUTH_MODE=keycloak ou mixed, realm config/keycloak/soc-realm.json importé
// (utilisateurs jdupont / aaudit, mot de passe SOC_DEMO_PASSWORD), Playwright pour Node.
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const BASE = process.env.BASE_URL || "http://localhost:8000";
const PASSWORD = process.env.KC_PASSWORD;
const OUT = process.env.SHOTS_DIR || path.join(__dirname, "captures");
fs.mkdirSync(OUT, { recursive: true });
if (!PASSWORD) {
  console.error("KC_PASSWORD requis (mot de passe des comptes de démonstration du realm).");
  process.exit(2);
}
const results = [];
const ok = (name, cond, detail = "") => {
  results.push({ name, ok: !!cond });
  console.log(`${cond ? "OK  " : "ÉCHEC"} ${name}${detail ? " — " + detail : ""}`);
};

async function keycloakLogin(page, username, password) {
  await page.goto(BASE + "/");
  await page.waitForURL("**/login");
  await page.getByRole("button", { name: "Se connecter avec Keycloak" }).click();
  await page.waitForURL(/\/realms\/soc\/protocol\/openid-connect\/auth/);
  await page.fill("#username", username);
  await page.fill("#password", password);
  await page.click("#kc-login");
}

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  const apiAuth = [];
  page.on("request", (r) => {
    if (r.url().includes("/api/me")) apiAuth.push(r.headers()["authorization"] || "");
  });

  // 1. Page de connexion : bouton Keycloak et jeton (mode mixte)
  await page.goto(BASE + "/");
  await page.waitForURL("**/login");
  ok("page de connexion : bouton Keycloak", await page.getByRole("button", { name: "Se connecter avec Keycloak" }).isVisible());
  await page.screenshot({ path: path.join(OUT, "kc-01-login.png") });

  // 2. Mauvais mot de passe : refusé par Keycloak
  await keycloakLogin(page, "jdupont", "mauvais-mot-de-passe");
  await page.locator("#input-error, .kc-feedback-text, [id*=error]").first().waitFor({ timeout: 15000 });
  ok("mot de passe erroné refusé par Keycloak", /realms\/soc/.test(page.url()));
  await page.screenshot({ path: path.join(OUT, "kc-02-erreur.png") });

  // 3. Connexion réussie (PKCE) et retour dans l'application
  await page.fill("#password", PASSWORD);
  await page.click("#kc-login");
  await page.waitForURL(BASE + "/", { timeout: 20000 });
  await page.getByText("Alertes à traiter").waitFor();
  const header = await page.locator("header.sticky").innerText();
  ok("connexion Keycloak et retour sur le tableau de bord", header.includes("Jeanne Dupont") && header.includes("Keycloak"), header.replace(/\n/g, " ").slice(0, 120));
  ok("jeton Keycloak (JWT) envoyé à l'API", apiAuth.some((h) => h.startsWith("Bearer ey")));
  const stored = await page.evaluate(() => JSON.stringify(window.localStorage));
  ok("jeton absent du stockage du navigateur", !stored.includes("eyJ"));
  await page.screenshot({ path: path.join(OUT, "kc-03-dashboard.png") });

  // 4. Action réelle avec l'identité Keycloak : lancement et validation
  await page.goto(BASE + "/alerts");
  await page.locator("tbody tr").first().waitFor();
  await page.locator("tbody tr", { hasText: "S4-alert-012" }).getByRole("button", { name: "Lancer" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Lancer", exact: true }).click();
  await page.waitForURL("**/investigations/INV-*");
  await page.getByText("Terminée", { exact: true }).first().waitFor({ timeout: 60000 });
  await page.getByRole("tab", { name: "Traçabilité" }).click();
  await page.getByText("analyst:jdupont").first().waitFor({ timeout: 10000 }).catch(() => {});
  ok("investigation menée sous l'identité Keycloak", (await page.locator("body").innerText()).includes("Analyste : jdupont"));

  // 5. Rechargement : la session SSO est restaurée sans nouvelle saisie
  await page.reload();
  await page.getByText("Versions enregistrées").first().waitFor({ timeout: 20000 }).catch(() => {});
  ok("session restaurée après rechargement (check-sso)", !page.url().includes("/login") && (await page.locator("header.sticky").innerText()).includes("Jeanne Dupont"));

  // 6. Déconnexion : session locale et session Keycloak fermées
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await page.waitForURL("**/login", { timeout: 20000 });
  await page.goto(BASE + "/");
  await page.waitForURL("**/login", { timeout: 20000 });
  ok("déconnexion SSO (pas de reconnexion automatique)", page.url().endsWith("/login"));

  // 7. Auditeur Keycloak : lecture de l'audit, aucun lancement
  await keycloakLogin(page, "aaudit", PASSWORD);
  await page.waitForURL(BASE + "/", { timeout: 20000 });
  await page.goto(BASE + "/audit");
  await page.getByRole("button", { name: "Vérifier l'intégrité" }).click();
  await page.getByText("Chaîne intègre").first().waitFor({ timeout: 20000 });
  const body = await page.locator("body").innerText();
  ok("auditeur Keycloak : vérification de la chaîne", body.includes("Vérification locale"));
  ok("connexions Keycloak journalisées (session_start)", body.includes("session_start"));
  await page.screenshot({ path: path.join(OUT, "kc-04-audit.png") });
  await page.goto(BASE + "/alerts");
  ok("auditeur Keycloak : lancement impossible", !(await page.getByRole("button", { name: "Nouvelle investigation" }).isEnabled()));

  ok("aucune erreur JavaScript", errors.length === 0, errors.slice(0, 2).join(" | "));
  await browser.close();
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} vérifications réussies`);
  process.exit(failed ? 1 : 0);
})().catch((e) => {
  console.error("ARRÊT :", e.message.split("\n")[0]);
  process.exit(2);
});
