// Connexion Keycloak par e-mail + mot de passe et chaîne automatique, de bout en bout
// (vrai serveur Keycloak, vrai navigateur).
//
//   BASE_URL=http://localhost:8000 KC_PASSWORD=... node frontend/e2e/connexion-keycloak.cjs
//
// Prérequis : application en AUTH_MODE=keycloak, BACKEND=simulation, realm config/keycloak/soc-realm.json
// importé (jdupont@lab.local / aaudit@lab.local, mot de passe SOC_DEMO_PASSWORD), Playwright pour Node.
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

async function login(page, email, password) {
  await page.goto(BASE + "/");
  await page.waitForURL("**/login");
  await page.fill("#email", email);
  await page.fill("#password", password);
  await page.click("button[type=submit]");
}

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));

  // 1. Page de connexion : e-mail et mot de passe, pas de champ jeton
  await page.goto(BASE + "/");
  await page.waitForURL("**/login");
  ok("formulaire e-mail + mot de passe", (await page.locator("#email").isVisible()) && (await page.locator("#password").isVisible()));
  ok("aucun champ jeton", (await page.locator("#token").count()) === 0);
  await page.screenshot({ path: path.join(OUT, "kc-01-login.png") });

  // 2. Mauvais mot de passe : refusé par Keycloak, message clair
  await login(page, "jdupont@lab.local", "mauvais-mot-de-passe");
  const alert = await page.locator("[role=alert]").first().innerText({ timeout: 15000 });
  ok("mot de passe erroné refusé", alert.includes("incorrect"), alert);

  // 3. Connexion réussie : session en cookie HttpOnly, aucun jeton visible
  await page.fill("#password", PASSWORD);
  await page.click("button[type=submit]");
  await page.waitForURL(BASE + "/", { timeout: 20000 });
  await page.getByRole("heading", { name: "Centre d’opérations" }).or(page.getByRole("heading", { name: "Centre d'opérations" })).first().waitFor();
  const header = await page.locator("header").first().innerText();
  ok("connexion et centre d'opérations", header.includes("Jeanne Dupont"), header.replace(/\n/g, " ").slice(0, 100));
  ok("jeton absent du stockage du navigateur", !(await page.evaluate(() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage))).includes("eyJ"));
  ok("cookie de session inaccessible au JavaScript", (await page.evaluate(() => document.cookie)) === "");

  // 4. Chaîne automatique : rejeu S6 → incident corrélé → investigation IA → ticket
  await page.getByRole("button", { name: "Rejouer" }).click();
  let inc = null;
  for (let i = 0; i < 90 && !inc; i++) {
    const list = await page.evaluate(async () => (await fetch("/api/incidents")).json());
    inc = list.find((x) => x.ticket) || null;
    if (!inc) await page.waitForTimeout(1000);
  }
  ok("incident corrélé, investigué et ticket ouvert sans clic", !!inc, inc ? `${inc.id} · ${inc.alert_count} alertes · ${inc.ticket.id}` : "délai dépassé");
  await page.screenshot({ path: path.join(OUT, "kc-02-operations.png") });
  if (inc) {
    await page.goto(BASE + "/incidents/" + inc.id);
    await page.getByText("Histoire de l'attaque").waitFor({ timeout: 15000 });
    await page.getByText(inc.ticket.id).first().waitFor({ timeout: 15000 });
    ok("page incident : histoire, analyse et ticket", (await page.getByText("Analyse de l'agent IA").count()) > 0);
    await page.screenshot({ path: path.join(OUT, "kc-03-incident.png"), fullPage: true });
  }

  // 5. Rechargement : session conservée (rafraîchissement transparent)
  await page.reload();
  await page.waitForTimeout(1500);
  ok("session conservée après rechargement", !page.url().includes("/login"));

  // 6. Déconnexion : session Keycloak fermée, API refusée
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await page.waitForURL("**/login", { timeout: 20000 });
  const status = await page.evaluate(async () => (await fetch("/api/me")).status);
  ok("déconnexion (API refusée ensuite)", status === 401, `HTTP ${status}`);

  // 7. Auditeur : lecture de l'audit, aucun lancement
  await login(page, "aaudit@lab.local", PASSWORD);
  await page.waitForURL(BASE + "/", { timeout: 20000 });
  await page.goto(BASE + "/audit");
  await page.getByRole("button", { name: "Vérifier l'intégrité" }).click();
  await page.getByText("Chaîne intègre").first().waitFor({ timeout: 20000 });
  const body = await page.locator("body").innerText();
  ok("auditeur : vérification de la chaîne", body.includes("Vérification locale"));
  ok("connexions journalisées", body.includes("session_start") || body.includes("login"));
  await page.goto(BASE + "/alerts");
  ok("auditeur : lancement impossible", !(await page.getByRole("button", { name: "Nouvelle investigation" }).isEnabled()));

  ok("aucune erreur JavaScript", errors.length === 0, errors.slice(0, 2).join(" | "));
  await browser.close();
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} vérifications réussies`);
  process.exit(failed ? 1 : 0);
})().catch((e) => {
  console.error("ARRÊT :", e.message.split("\n")[0]);
  process.exit(2);
});
