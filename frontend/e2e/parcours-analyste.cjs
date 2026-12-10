// Parcours complet de l'analyste dans l'application unifiée, piloté dans un vrai navigateur.
//
//   scripts/run_e2e.sh            (démarre un service neuf, crée les jetons, lance ce parcours)
//
// Variables : BASE_URL, ANALYST_TOKEN (jdupont), AUDITOR_TOKEN (aaudit), SHOTS_DIR.
// Prérequis : Playwright pour Node (npm i -g playwright && npx playwright install chromium).
// Le service doit démarrer sur une base neuve en BACKEND=simulation (file des alertes du laboratoire simulé :
// une alerte par scénario S1 à S5, 19 pour le scénario Linux S6).
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const W = process.env.SHOTS_DIR || path.join(__dirname, "captures");
fs.mkdirSync(path.join(W, "shots"), { recursive: true });
const BASE = process.env.BASE_URL || "http://localhost:8000";
const TOK = process.env.ANALYST_TOKEN;
const TOK_AUD = process.env.AUDITOR_TOKEN;
if (!TOK || !TOK_AUD) {
  console.error("ANALYST_TOKEN et AUDITOR_TOKEN sont requis (python -m scripts.create_token jdupont / aaudit).");
  process.exit(2);
}
const results = [];
const ok = (name, cond, detail = "") => { results.push({ name, ok: !!cond, detail }); console.log(`${cond ? "OK  " : "ÉCHEC"} ${name}${detail ? " — " + detail : ""}`); };

async function login(page, token) {
  await page.goto(BASE + "/");
  await page.waitForURL("**/login");
  await page.fill("#token", token);
  await page.click("button[type=submit]");
  await page.waitForURL(BASE + "/");
}

async function waitText(page, text, timeout = 30000) {
  await page.getByText(text, { exact: false }).first().waitFor({ timeout });
}

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));

  // Nombre d'alertes attendu : lu dans l'API (aucune valeur figée)
  const expectedAlerts = (await (await fetch(BASE + "/api/alerts?status=new", { headers: { Authorization: "Bearer " + TOK } })).json()).length;
  const expectedScenarios = (await (await fetch(BASE + "/api/scenarios", { headers: { Authorization: "Bearer " + TOK } })).json()).length;

  // 1. Connexion, centre d'opérations et indicateurs
  await login(page, TOK);
  await page.getByRole("heading", { name: "Centre d'opérations" }).waitFor();
  ok("connexion et centre d'opérations", (await page.title()).startsWith("Centre d'opérations"), await page.title());
  await page.screenshot({ path: path.join(W, "shots", "01-operations.png") });
  await page.click("nav >> text=Indicateurs");
  await waitText(page, "Alertes à traiter");
  await page.waitForFunction(() => !document.body.innerText.includes("Alertes à traiter\n…"));
  const statAlerts = await page.locator("text=Alertes à traiter").locator("xpath=..").innerText();
  ok("indicateurs servis par le serveur", statAlerts.includes(String(expectedAlerts)), statAlerts.replace(/\n/g, " "));

  // 2. File d'alertes et lancement depuis une alerte (niveau par défaut N1)
  await page.click("nav >> text=Alertes");
  await page.waitForURL("**/alerts");
  const alertTable = page.locator("table", { has: page.locator("th", { hasText: "Horodatage" }) });
  await alertTable.locator("tbody tr").first().waitFor();
  const rows = await alertTable.locator("tbody tr").count();
  ok("file d'alertes servie par le serveur", rows === expectedAlerts, `${rows} alertes`);
  const s1 = page.locator("tbody tr", { hasText: "S1-alert-013" });
  await s1.getByRole("button", { name: "Lancer" }).click();
  await page.getByRole("dialog").getByText("Niveau d'autonomie").waitFor();
  await page.screenshot({ path: path.join(W, "shots", "02-launch-dialog.png") });
  await page.getByRole("dialog").getByRole("button", { name: "Lancer", exact: true }).click();
  await page.waitForURL("**/investigations/INV-*");
  const invUrl = page.url();
  ok("lancement et ouverture de l'investigation", /INV-/.test(invUrl), invUrl);

  // 3. Validation humaine (TI externe au niveau N1)
  await waitText(page, "Validation humaine requise", 30000);
  await page.screenshot({ path: path.join(W, "shots", "03-approval.png") });
  let approvals = 0;
  for (let i = 0; i < 10; i++) {
    const banner = page.getByText("Validation humaine requise").first();
    if (!(await banner.isVisible().catch(() => false))) break;
    await page.getByRole("button", { name: "Approuver" }).first().click();
    await page.fill("#motif", "réputation d'une IP publique : pas de donnée personnelle");
    await page.getByRole("dialog").getByRole("button", { name: "Approuver" }).click();
    await page.getByRole("dialog").waitFor({ state: "detached" });
    approvals++;
    await page.waitForTimeout(2500);
  }
  ok("approbations depuis le suivi en direct", approvals >= 1, `${approvals} demande(s) approuvée(s)`);
  await waitText(page, "Terminée", 60000);
  await page.screenshot({ path: path.join(W, "shots", "04-live-done.png"), fullPage: true });
  ok("investigation terminée avec verdict", await page.getByText("Vrai positif").first().isVisible());

  // 4. Onglets
  await page.getByRole("tab", { name: "Observables" }).click();
  await waitText(page, "203.0.113.45");
  ok("onglet Observables (enrichissements réels)", await page.getByText("exposé à la TI").first().isVisible());
  await page.screenshot({ path: path.join(W, "shots", "05-observables.png"), fullPage: true });
  await page.getByRole("tab", { name: "Chronologie" }).click();
  await waitText(page, "Chronologie argumentée");
  const provisional = await page.getByText("Chronologie provisoire").count();
  ok("onglet Chronologie (définitive)", provisional === 0 && (await page.getByText("Observé").count()) > 0);
  await page.getByRole("tab", { name: "ATT&CK" }).click();
  await waitText(page, "T1059.001");
  await page.getByRole("button", { name: /T1105/ }).first().click();
  ok("onglet ATT&CK et justification", await page.getByText("Fragments ATT&CK cités").isVisible());
  await page.screenshot({ path: path.join(W, "shots", "06-attack.png"), fullPage: true });
  await page.getByRole("tab", { name: "Rapport" }).click();
  await waitText(page, "Rapport d'investigation");
  ok("onglet Rapport (serveur)", await page.getByText("ancrage 100 %").isVisible());
  await page.screenshot({ path: path.join(W, "shots", "07-report.png"), fullPage: true });
  // tiroir de preuve
  await page.locator("button[title^='Ouvrir la preuve']").first().click();
  await waitText(page, "Empreinte SHA-256");
  ok("tiroir de preuve (requête, extrait, empreinte, audit)", await page.getByText("Voir dans le journal").isVisible());
  await page.screenshot({ path: path.join(W, "shots", "08-evidence.png") });
  await page.keyboard.press("Escape");
  await page.getByRole("tab", { name: "Traçabilité" }).click();
  await waitText(page, "Versions enregistrées");
  ok("onglet Traçabilité (versions, audit)", await page.getByText("offline/rules-baseline-1.0").first().isVisible());

  // 5. Nouvelle investigation (scénario S3, N0) puis arrêt manuel
  await page.goto(BASE + "/alerts");
  await page.getByRole("button", { name: "Nouvelle investigation" }).click();
  await page.getByRole("dialog").getByText("S3 — ").click();
  await page.locator("label[for=lvl-N0]").click();
  await page.getByRole("dialog").getByRole("button", { name: "Lancer l'investigation" }).click();
  await page.waitForURL("**/investigations/INV-*");
  await waitText(page, "Validation humaine requise", 30000);
  await page.getByRole("button", { name: "Arrêter l'enquête" }).click();
  await page.fill("#motif", "test d'arrêt depuis l'interface");
  await page.getByRole("dialog").getByRole("button", { name: "Arrêter l'enquête" }).click();
  await page.getByText("Arrêtée", { exact: true }).first().waitFor({ timeout: 30000 });
  await page.getByText("arrêt manuel par jdupont", { exact: false }).first().waitFor({ timeout: 10000 });
  ok("arrêt manuel avec motif", await page.getByText("arrêt manuel par jdupont").first().isVisible());
  await page.getByRole("tab", { name: "Rapport" }).click();
  await waitText(page, "Rapport partiel");
  ok("rapport partiel après arrêt", await page.getByText("Rapport partiel").isVisible());
  await page.screenshot({ path: path.join(W, "shots", "09-stopped.png") });

  // 6. Consigne de l'analyste (scénario S4, N0)
  await page.goto(BASE + "/alerts");
  await page.getByRole("button", { name: "Nouvelle investigation" }).click();
  await page.getByRole("dialog").getByText("S4 — ").click();
  await page.locator("label[for=lvl-N0]").click();
  await page.getByRole("dialog").getByRole("button", { name: "Lancer l'investigation" }).click();
  await page.waitForURL("**/investigations/INV-*");
  await waitText(page, "Validation humaine requise", 30000);
  await page.getByRole("button", { name: "Imposer une piste" }).click();
  await page.fill("#motif", "vérifier l'IP 198.51.100.77 dans les journaux");
  await page.getByRole("dialog").getByRole("button", { name: "Transmettre" }).click();
  await waitText(page, "Consignes de l'analyste");
  ok("consigne transmise et visible dans le plan", await page.getByText("vérifier l'IP 198.51.100.77").first().isVisible());
  for (let i = 0; i < 30; i++) {
    if (await page.getByText("Terminée").first().isVisible().catch(() => false)) break;
    const btn = page.getByRole("button", { name: "Approuver" }).first();
    if (await btn.isVisible().catch(() => false)) {
      await btn.click();
      await page.fill("#motif", "lecture interne en N0");
      await page.getByRole("dialog").getByRole("button", { name: "Approuver" }).click();
      await page.getByRole("dialog").waitFor({ state: "detached" });
    }
    await page.waitForTimeout(1500);
  }
  const taken = await page.getByText("prise en compte", { exact: true }).first().waitFor({ timeout: 20000 }).then(() => true).catch(() => false);
  ok("consigne prise en compte par l'agent", taken);
  await page.screenshot({ path: path.join(W, "shots", "10-directive.png"), fullPage: true });

  // 7. Approbations : historique
  await page.click("nav >> text=Approbations");
  await waitText(page, "Historique des décisions");
  const hist = await page.getByText("Approuvée").count();
  ok("historique des approbations", hist >= 2, `${hist} décision(s) approuvée(s)`);

  // 8. Politique servie par le serveur
  await page.click("nav >> text=Politique");
  await waitText(page, "Matrice niveaux");
  ok("politique (fichier, matrice, outils)", (await page.getByText("policy.yaml").count()) > 0 && (await page.getByText("Sur approbation").count()) >= 2);
  await page.screenshot({ path: path.join(W, "shots", "11-policy.png"), fullPage: true });

  // 9. Paramètres et connecteurs
  await page.click("nav >> text=Paramètres");
  await waitText(page, "laboratoire simulé :");
  ok("connecteurs contrôlés par le serveur", (await page.getByText("Opérationnel").count()) >= 7);
  await page.screenshot({ path: path.join(W, "shots", "12-settings.png"), fullPage: true });

  // 10. Évaluation : campagne lancée depuis l'interface
  await page.click("nav >> text=Évaluation");
  await page.getByRole("button", { name: "Lancer une campagne" }).click();
  await page.getByRole("button", { name: "Campagne en cours…" }).waitFor({ timeout: 10000 });
  await page.screenshot({ path: path.join(W, "shots", "13a-evaluation-running.png") });
  await page.getByRole("button", { name: "Lancer une campagne" }).waitFor({ timeout: 120000 });
  await waitText(page, "Résultats par scénario");
  const evalRows = await page.locator("text=Résultats par scénario").locator("xpath=ancestor::section").locator("tbody tr").count();
  ok("campagne d'évaluation", evalRows === expectedScenarios, `${evalRows} scénarios`);
  await page.screenshot({ path: path.join(W, "shots", "13-evaluation.png"), fullPage: true });

  // 10 bis. Chaîne automatique : rejeu S6 → incident corrélé → investigation → ticket SOC
  await page.goto(BASE + "/");
  await page.getByRole("button", { name: "Rejouer" }).click();
  let inc = null;
  for (let i = 0; i < 120 && !inc; i++) {
    const list = await (await fetch(BASE + "/api/incidents", { headers: { Authorization: "Bearer " + TOK } })).json();
    inc = list.find((x) => x.ticket) || null;
    if (!inc) await page.waitForTimeout(1000);
  }
  ok("chaîne automatique : incident investigué et ticket ouvert", !!inc, inc ? `${inc.id} · ${inc.alert_count} alertes · ${inc.ticket.id}` : "délai dépassé");
  if (inc) {
    await page.goto(BASE + "/tickets");
    await page.getByText(inc.ticket.id).first().waitFor({ timeout: 15000 });
    ok("ticket visible dans Tickets SOC", true);
    await page.screenshot({ path: path.join(W, "shots", "13b-tickets.png") });
  }

  // 11. Audit en tant qu'auditeur : vérification locale + serveur
  await page.getByRole("button", { name: "Se déconnecter" }).click();
  await page.waitForURL("**/login");
  await page.fill("#token", TOK_AUD);
  await page.click("button[type=submit]");
  await page.waitForURL(BASE + "/");
  await page.click("nav >> text=Journal d'audit");
  await page.getByRole("button", { name: "Vérifier l'intégrité" }).click();
  await waitText(page, "Chaîne intègre");
  const banner = await page.getByRole("status").first().innerText();
  ok("vérification locale et serveur de la chaîne", banner.includes("Vérification locale") && banner.includes("intègre"), banner.split("\n")[0]);
  await page.screenshot({ path: path.join(W, "shots", "14-audit.png") });
  ok("auditeur : pas de lancement possible", !(await page.goto(BASE + "/alerts").then(() => page.getByRole("button", { name: "Nouvelle investigation" }).isEnabled())));

  const real = errors.filter((e) => !e.includes("favicon"));
  ok("aucune erreur JavaScript dans la console", real.length === 0, real.slice(0, 3).join(" | "));
  fs.writeFileSync(path.join(W, "results.json"), JSON.stringify(results, null, 1));
  await browser.close();
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} vérifications réussies`);
  process.exit(failed ? 1 : 0);
})().catch(async (e) => {
  console.error("ARRÊT DU PARCOURS :", e.message.split("\n")[0]);
  process.exit(2);
});
