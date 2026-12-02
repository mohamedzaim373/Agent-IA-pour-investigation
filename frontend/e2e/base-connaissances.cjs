// Base de connaissances (RAG hybride), TI structurée et corrélation d'alertes, pilotées dans un vrai navigateur.
//
//   KB_E2E=1 scripts/run_e2e.sh      (après le parcours de l'analyste, sur le même service)
//
// Variables : BASE_URL, ANALYST_TOKEN (jdupont), SHOTS_DIR. Le service tourne en BACKEND=simulation.
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const W = process.env.SHOTS_DIR || path.join(__dirname, "captures");
fs.mkdirSync(path.join(W, "shots"), { recursive: true });
const BASE = process.env.BASE_URL || "http://localhost:8000";
const TOK = process.env.ANALYST_TOKEN;
if (!TOK) {
  console.error("ANALYST_TOKEN est requis (python -m scripts.create_token jdupont).");
  process.exit(2);
}
const results = [];
const ok = (name, cond, detail = "") => { results.push({ name, ok: !!cond, detail }); console.log(`${cond ? "OK  " : "ÉCHEC"} ${name}${detail ? " — " + detail : ""}`); };
const api = async (p, opts = {}) => (await fetch(BASE + "/api" + p, { ...opts, headers: { Authorization: "Bearer " + TOK, "Content-Type": "application/json" } })).json();

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));

  // Attente de l'index Qdrant (construit ou mis à jour au démarrage)
  for (let i = 0; i < 180; i++) {
    const st = await api("/kb/stats");
    if (st.status === "ready" || st.status === "outdated") break;
    await new Promise((r) => setTimeout(r, 2000));
  }
  const stats = await api("/kb/stats");
  const seed = (await api("/alerts?status=new")).find((a) => a.rule_id === "5763");

  await page.goto(BASE + "/");
  await page.waitForURL("**/login");
  await page.fill("#token", TOK);
  await page.click("button[type=submit]");
  await page.waitForURL(BASE + "/");

  // 1. Base de connaissances : état de l'index et collections
  await page.click("nav >> text=Base de connaissances");
  await page.waitForURL("**/knowledge");
  await page.getByText("Documents indexés").waitFor();
  const overview = await page.locator("main").innerText();
  ok("état de l'index Qdrant", overview.includes("Index prêt") || overview.includes("à mettre à jour"), `${stats.status}, ${stats.encoder}`);
  ok("cinq collections affichées", ["Règles Wazuh", "MITRE ATT&CK", "Sigma", "Réponse aux incidents", "Guides de détection"].every((c) => overview.includes(c)));
  await page.screenshot({ path: path.join(W, "shots", "kb-01-overview.png") });

  // 2. Recherche hybride : identifiant exact puis requête sémantique, avec score et rangs dense / BM25
  await page.getByLabel("Requête").fill("5712");
  await page.getByRole("button", { name: "Rechercher" }).click();
  await page.locator("[data-testid=kb-hit]").first().waitFor({ timeout: 30000 });
  const first = await page.locator("[data-testid=kb-hit]").first().innerText();
  ok("identifiant de règle retrouvé en tête (BM25 + routage exact)", first.includes("5712"), first.split("\n").slice(0, 2).join(" "));
  await page.getByLabel("Requête").fill("adversary guessing passwords against ssh");
  await page.getByRole("button", { name: "Rechercher" }).click();
  await page.waitForFunction(() => [...document.querySelectorAll("[data-testid=kb-hit]")].some((e) => /brute|password/i.test(e.textContent)), null, { timeout: 30000 });
  const hits = await page.locator("[data-testid=kb-hit]").allInnerTexts();
  ok("recherche sémantique multi-sources", hits.length >= 5 && hits.some((h) => /dense #\d/.test(h)) && hits.some((h) => /rerank/.test(h)), `${hits.length} résultats`);
  await page.screenshot({ path: path.join(W, "shots", "kb-02-search.png") });

  // 3. Document complet : contenu d'origine (XML d'une règle Wazuh)
  await page.getByLabel("Requête").fill("5712");
  await page.getByRole("button", { name: "Rechercher" }).click();
  await page.locator("[data-testid=kb-hit]", { hasText: "5712" }).first().click();
  await page.locator("[data-testid=kb-content]").waitFor();
  const xml = await page.locator("[data-testid=kb-content]").innerText();
  ok("règle Wazuh affichée en XML d'origine", xml.includes('<rule id="5712"') && xml.includes("<if_matched_sid>5710</if_matched_sid>"));
  await page.screenshot({ path: path.join(W, "shots", "kb-03-document.png") });
  await page.keyboard.press("Escape");

  // 4. Contexte d'une alerte (S6 : 5763) : règle, parentes, techniques, détections, procédures, trace
  await page.goto(BASE + `/knowledge?alert=${encodeURIComponent(seed.id)}`);
  await page.getByText("Trace de la récupération").waitFor({ timeout: 60000 });
  const ctxText = await page.locator("main").innerText();
  ok("contexte RAG guidé par l'alerte", ctxText.includes("5763") && ctxText.includes("T1110") && ctxText.includes("wazuh_rule_lookup") && ctxText.includes("Playbook"));
  await page.screenshot({ path: path.join(W, "shots", "kb-04-alert-context.png"), fullPage: true });

  // 5. CVE : CISA KEV et NVD
  await page.getByRole("tab", { name: /CVE/ }).click();
  await page.getByRole("button", { name: "Chercher" }).click();
  await page.getByText("CISA KEV —").waitFor({ timeout: 20000 });
  const cve = await page.locator("main").innerText();
  ok("fiche CVE (KEV + CVSS)", cve.includes("CVE-2021-4034") && cve.includes("7.8") && cve.includes("priorité critical"));
  await page.screenshot({ path: path.join(W, "shots", "kb-05-cve.png") });

  // 6. Corrélation depuis l'alerte : séquence vérifiée, vérifications, vulnérabilités de l'hôte
  await page.goto(BASE + `/correlation?alert=${encodeURIComponent(seed.id)}`);
  await page.locator("[data-testid=correlation-conclusion]").waitFor({ timeout: 60000 });
  const concl = await page.locator("[data-testid=correlation-conclusion]").innerText();
  ok("séquence force brute → connexion → exécution vérifiée", concl.includes("Séquence vérifiée") && concl.includes("deploy"), concl.slice(0, 120));
  const checks = await page.locator("[data-testid=correlation-checks] li").count();
  const confirmed = await page.locator("[data-testid=correlation-checks] [aria-label=confirmée]").count();
  ok("vérifications sur les événements bruts", checks === 4 && confirmed === 4, `${confirmed}/${checks} confirmées`);
  await page.getByText("CVE-2021-4034").first().waitFor({ timeout: 20000 });
  ok("vulnérabilités de l'hôte priorisées (KEV)", (await page.locator("main").innerText()).includes("KEV"));
  await page.screenshot({ path: path.join(W, "shots", "kb-06-correlation.png"), fullPage: true });

  // 7. Investigation S6 : rapport avec corrélation, vulnérabilités, étapes et références
  const launched = await api("/investigations", { method: "POST", body: JSON.stringify({ alert_id: seed.id, autonomy_level: "N2" }) });
  let info = {};
  for (let i = 0; i < 120; i++) {
    info = await api(`/investigations/${launched.investigation_id}`);
    if (["completed", "stopped", "error"].includes(info.status)) break;
    await new Promise((r) => setTimeout(r, 1000));
  }
  await page.goto(BASE + `/investigations/${launched.investigation_id}?tab=rapport`);
  await page.locator("[data-testid=report-references]").waitFor({ timeout: 30000 });
  const report = await page.locator("main").textContent(); // textContent : titres de section en capitales par CSS
  ok("rapport : verdict, risque et corrélation", info.verdict === "true_positive" && report.includes("risque") && report.includes("Corrélation d'alertes"),
     `${info.status} / ${info.verdict}`);
  ok("rapport : vulnérabilités KEV, étapes d'investigation, références",
     report.includes("CVE-2021-4034") && report.includes("Étapes d'investigation recommandées") && report.includes("wazuh:rule:5763"));
  await page.screenshot({ path: path.join(W, "shots", "kb-07-report.png"), fullPage: true });

  ok("aucune erreur JavaScript", errors.length === 0, errors.slice(0, 3).join(" | "));
  await browser.close();
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} vérifications réussies`);
  process.exit(failed.length ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
