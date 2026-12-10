# Interface de l'analyste et API (application unifiée)

L'interface (`frontend/`, React + TanStack Router et Query + Tailwind + shadcn/ui) est construite dans
`app/static/` et servie par FastAPI à la racine ; l'API est sous `/api`. Un seul processus, une seule
origine : pas de CORS, un seul port à ouvrir dans le laboratoire (8000).

Aucune donnée de l'interface n'est figée : tout vient de l'API, elle-même alimentée par la base
(investigations, preuves, rapports, approbations, alertes, campagnes), le journal d'audit, la politique
chargée (`config/policy.yaml`) et, pour une enquête en cours, le fil d'événements de l'agent.

## Écrans et routes

| Écran | Routes utilisées |
|---|---|
| Connexion | `GET /api/auth/config`, `POST /api/auth/login` (e-mail + mot de passe vérifiés par Keycloak, cookies HttpOnly), `POST /api/auth/logout`, `GET /api/me`, `GET /api/health` — voir [authentification.md](authentification.md) |
| Centre d'opérations | `GET /api/pipeline`, `GET /api/pipeline/events?after=` (toutes les 2 s), `GET /api/incidents`, `GET /api/alerts`, `POST /api/pipeline/replay` (simulation), `POST /api/pipeline/poll` (live) |
| Incidents | `GET /api/incidents`, `GET /api/incidents/{id}` (alertes, rapport, ticket), `POST /api/incidents/{id}/investigate`, `POST /api/incidents/{id}/close` — voir [chaine_automatique.md](chaine_automatique.md) |
| Tickets SOC | `GET /api/tickets`, `GET /api/tickets/{id}`, `POST /api/tickets/{id}/notes`, `POST /api/tickets/{id}/status`, `POST /api/tickets/sync` |
| Indicateurs (`/metrics`) | `GET /api/stats`, `GET /api/investigations`, `GET /api/alerts?status=new`, `GET /api/health/connectors` |
| Alertes | `GET /api/alerts` (filtres niveau, hôte, recherche, statut), `POST /api/alerts/sync` (lecture de `wazuh-alerts-*`), `POST /api/alerts` (alerte collée ou saisie), `POST /api/alerts/{id}/dismiss`, `GET /api/scenarios`, `POST /api/investigations` (`alert_id`, `scenario_id` ou `alert`), `GET /api/policy` |
| Investigation | `GET /api/investigations/{id}`, `…/events?after=` (toutes les 2 s), `…/plan`, `…/hypotheses`, `…/observables`, `…/tool-calls`, `…/timeline`, `…/attack`, `…/evidence/{EV}`, `…/report`, `…/report.md`, `POST …/directives`, `POST …/stop`, `GET /api/audit/{id}` |
| Approbations | `GET /api/approvals?status=all`, `POST /api/approvals/{id}` |
| Journal d'audit | `GET /api/audit` (périmètre selon le rôle), `GET /api/audit/verify`, `GET /api/audit/chain` |
| Politique | `GET /api/policy` |
| Évaluation | `GET /api/evaluations`, `POST /api/evaluations` |
| Base de connaissances | `GET /api/kb/stats`, `GET /api/kb/search` (filtres, mode hybride / dense / BM25, reranking), `GET /api/kb/documents/{doc_id}`, `GET /api/kb/wazuh-rules/{id}`, `POST /api/kb/alert-context`, `GET /api/ti/cve/{cve}`, `POST /api/kb/reindex` (responsable SOC) — voir [rag.md](rag.md) |
| Corrélation | `POST /api/correlations` (`alert_id`, fenêtre), `GET /api/correlations`, `GET /api/correlations/{id}`, `GET /api/hosts/{host}/vulnerabilities` |
| Paramètres | `GET /api/health`, `GET /api/health/connectors?force=true` |
| Intégration Wazuh | `POST /api/alerts/wazuh` (en-tête `X-Webhook-Token`) : alerte ajoutée à la file et envoyée dans la chaîne automatique (incident corrélé → investigation → ticket) |

La documentation interactive de l'API est disponible sur `/api/docs`.

## Comportements notables

- **Suivi en direct** : la page d'une investigation active interroge les événements de l'agent toutes
  les 2 s ; chaque lot rafraîchit le plan, les appels d'outils, les hypothèses, les validations et les
  jauges de budget (consommation réelle, maxima lus dans la politique).
- **Chronologie et ATT&CK provisoires** : pendant l'enquête, la chronologie montre les événements bruts
  collectés et l'onglet ATT&CK les candidats du RAG (confiance réduite) ; à la fin, ils sont remplacés
  par la chronologie argumentée et les rattachements validés du rapport.
- **Validation humaine** : les demandes apparaissent dans la page de l'investigation et dans
  « Approbations » ; un refus exige un motif ; l'identité et le motif sont journalisés (GT-04).
- **Consignes** : « Imposer une piste » (texte libre : IP, domaines, empreintes, hôtes cités sont
  vérifiés par l'agent) et « Invalider l'hypothèse » sont pris en compte à la révision suivante du plan
  et affichés comme « en attente » puis « prise en compte ».
- **Arrêt manuel** : l'agent cesse d'appeler des outils, les validations en attente sont refusées,
  l'enquête se conclut avec les preuves collectées (rapport partiel, statut « Arrêtée »).
- **Vérification locale du journal** : l'interface télécharge les lignes brutes (`/api/audit/chain`) et
  recalcule chaque empreinte SHA-256 avec le même JSON canonique que `gateway/audit.py` (Web Crypto, ou
  implémentation JavaScript en HTTP sur une IP du laboratoire). Les deux vérifications, locale et
  serveur, sont affichées côte à côte. Test croisé Python ↔ navigateur : `frontend/src/lib/audit-chain.test.ts`.
- **Droits** : l'auditeur est en lecture seule (aucun lancement, aucune décision) mais lit tout le
  journal ; un analyste ne voit que les entrées d'audit de ses propres investigations.

## Base de connaissances, corrélation et rapport enrichi

- La fiche d'une alerte propose « Contexte (base de connaissances) » et « Corréler les alertes liées ».
- L'onglet Rapport affiche le risque, la corrélation (séquence et vérifications), les vulnérabilités de l'hôte
  (KEV), les étapes d'investigation recommandées, les détections équivalentes et les références ; chaque élément
  renvoie à sa preuve.

## Validation de bout en bout

`scripts/run_e2e.sh` démarre un service neuf (laboratoire simulé), crée les jetons de démonstration et
exécute `frontend/e2e/parcours-analyste.cjs` dans Chromium : connexion, file d'alertes, lancement,
validations, six onglets, tiroir de preuve, arrêt manuel et rapport partiel, consigne, historique des
approbations, politique, connecteurs, campagne d'évaluation, vérification locale et serveur de la chaîne
en tant qu'auditeur, droits de l'auditeur, absence d'erreur JavaScript (23 vérifications), puis
`frontend/e2e/base-connaissances.cjs` sur l'index Qdrant réel : état de l'index, identifiant exact en tête, recherche
sémantique avec rangs dense / BM25 et reranking, règle en XML d'origine, contexte d'une alerte, fiche CVE, corrélation
vérifiée (4 vérifications confirmées), vulnérabilités KEV, rapport S6 enrichi (13 vérifications).
