# Agent IA pour l'investigation d'incidents cyber

Prototype réalisé dans le cadre du projet de 5ᵉ année « Cybersécurité et Intelligence
Artificielle » (ENSA Béni Mellal), conformément au cahier des charges v2.0.

> Wazuh envoie ses alertes en direct ; la plateforme les **corrèle en incidents** (même hôte, IP ou
> compte), l'agent IA (Groq + RAG) **enquête automatiquement** sur chaque incident (journaux, Threat
> Intelligence, MITRE ATT&CK, procédures) puis **ouvre le ticket SOC dans GLPI** avec verdict, preuves et
> recommandations. L'analyste se connecte par **e-mail et mot de passe (Keycloak)**, valide et décide :
> aucune action de réponse n'est exécutée par l'IA. Toutes les actions de l'agent passent par une
> **passerelle** qui contrôle les permissions et **journalise** chaque décision.

```
Wazuh ──► alertes ──► incident corrélé ──► investigation IA ──► ticket GLPI ──► analyste (validation)
          (webhook)   (fenêtre 30 min)      (Groq + RAG)          (toujours)      (tableau de bord)
```

## Principes

| Principe | Mise en œuvre |
|---|---|
| **Autonomie bornée** | Niveaux N0 à N2 (N3 décrit, non implémenté). Lecture seule. Le niveau maximal est fixé par la politique SOC : l'analyste peut l'abaisser, jamais le relever. |
| **Permissions contrôlées** | La passerelle (`gateway/`) valide chaque appel (schéma strict), applique la politique déclarative `config/policy.yaml` (classe de risque, budgets, liste blanche, observables internes), sollicite l'analyste si nécessaire. **Le LLM ne décide jamais.** |
| **Traçabilité intégrale** | Journal d'audit en ajout seul, chaîné par SHA-256 et protégé par des déclencheurs SQL. Chaque preuve (EV-xxx) est rattachée à l'entrée d'audit de l'appel qui l'a produite, et chaque affirmation du rapport à ses preuves. |
| **Connaissances séparées des faits** | Base de connaissances (RAG hybride Qdrant : règles et décodeurs Wazuh, MITRE ATT&CK, Sigma, Elastic, Splunk, NIST SP 800-61r3, procédures) distincte des données du SIEM (Wazuh Indexer) et de la TI structurée (KEV, NVD, abuse.ch, VirusTotal, AbuseIPDB). Voir [docs/rag.md](docs/rag.md). |
| **Temps réel** | Une seule connexion Server-Sent Events (`GET /api/stream`) pousse chaque changement (alerte, incident, ticket, étape de l'agent, approbation, audit) : aucun écran n'interroge le service en boucle, et aucune donnée n'est figée dans l'interface. |
| **Chaîne automatique** | Alerte → incident corrélé → investigation → ticket, sans clic ; réinvestigation et suivi du ticket quand l'incident évolue. Voir [docs/chaine_automatique.md](docs/chaine_automatique.md). |
| **Corrélation vérifiée** | L'agent de corrélation relie les alertes d'un même hôte, d'une même IP ou d'un même compte (force brute → connexion → exécution) et vérifie chaque étape sur les événements bruts avant de conclure. |

## Architecture

```
            alerte Wazuh (JSON) / saisie manuelle
                         │
                         ▼
  ┌──────────────── Agent (LangGraph) ─────────────────┐       ┌──────────────┐
  │ qualifier → planifier → agir → observer → réviser   │◄─────►│ LLM          │
  │                     └──────► conclure → valider     │       │ offline/Groq/│
  └───────────┬─────────────────────────┬──────────────┘       │ Ollama       │
              │ demandes d'appels        │ preuves              └──────────────┘
              ▼                          ▼
  ┌──────── Passerelle ────────┐   ┌── Mémoire de preuves ──┐
  │ schéma · politique · budget │   │ EV-xxx ↔ entrée d'audit │──► chronologie + rapport
  │ validation humaine (EF-19)  │   └────────────────────────┘
  │ détection d'injection       │──► journal d'audit chaîné (SHA-256, ajout seul)
  └──┬─────────┬──────────┬───────────────┬──────────────────┬┘
     ▼         ▼          ▼               ▼                  ▼
  Wazuh      MISP     TI externe     TI structurée     Base de connaissances (Qdrant)
 alertes,           VirusTotal,      CISA KEV, NVD     wazuh_rules · mitre_attack · sigma_rules
 archives,          AbuseIPDB,       (SQL, exact)      incident_response · detection_guides
 vulnérabilités     abuse.ch                           BGE + BM25 + RRF + filtres + reranker
 + corrélation
```

Résumé du projet : [docs/RESUME_PROJET.md](docs/RESUME_PROJET.md) · Rapport de fin de module (LaTeX et PDF) : [docs/rapport_academique/](docs/rapport_academique/README.md) ·
Détails : [docs/architecture.md](docs/architecture.md) ·
gouvernance : [docs/gouvernance.md](docs/gouvernance.md) ·
modèle de preuves : [docs/modele_preuves.md](docs/modele_preuves.md) ·
laboratoire : [docs/laboratoire.md](docs/laboratoire.md) ·
base de connaissances (RAG) : [docs/rag.md](docs/rag.md) ·
chaîne automatique et GLPI : [docs/chaine_automatique.md](docs/chaine_automatique.md) ·
évaluation : [docs/evaluation.md](docs/evaluation.md) ·
écarts avec le cahier des charges : [docs/ecarts.md](docs/ecarts.md)

## Démarrage rapide

Une seule application : l'interface de l'analyste et l'API sont servies par le même processus,
sur le même port (`/` pour l'interface, `/api` pour l'API, `/api/docs` pour sa documentation).

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                       # BACKEND=simulation par défaut ; GROQ_API_KEY=<clé gratuite console.groq.com>
docker compose up -d keycloak              # Keycloak sur :8081, realm « soc » importé
uvicorn app.api:app --port 8000            # → http://localhost:8000
```

Connexion : **jdupont@lab.local** et le mot de passe `SOC_DEMO_PASSWORD` de `.env` (comptes de démonstration :
`jdupont` analyste, `mmanager` responsable SOC, `aaudit` auditeur, `jjunior` junior, tous `@lab.local`).
Dans le centre d'opérations, **Rejouer** envoie une attaque du laboratoire dans la chaîne automatique.

L'interface déjà construite est fournie dans `app/static/`. Après une modification du frontend :

```bash
cd frontend && npm ci && npm run build     # reconstruit app/static/ (typage TypeScript compris)
npm run dev                                # développement : http://localhost:5173, /api relayé vers :8000
```

Tests et outils en ligne de commande :

```bash
pytest                                     # tests Python (agent, passerelle, API, audit…)
cd frontend && npm test                    # tests du frontend (vérification locale de la chaîne d'audit)
scripts/run_e2e.sh                         # parcours complet de l'analyste dans un vrai navigateur (Playwright)
KC_PASSWORD=… node frontend/e2e/connexion-keycloak.cjs   # connexion e-mail + mot de passe et chaîne automatique
python -m agent.runner --scenario S1 --approve auto   # une investigation en ligne de commande
python -m evaluation.run_eval              # évaluation sur les 5 scénarios
python -m gateway.audit verify             # intégrité du journal d'audit
```

Avec Docker (ENF-08) : l'image construit l'interface (Node) puis la sert avec l'API (Python).

```bash
docker compose up -d --build                         # application (:8000) + Keycloak (:8081)
docker compose --profile glpi up -d                  # + GLPI (:8082) pour les tickets SOC
docker compose --profile postgres --profile ollama up -d   # + PostgreSQL et LLM local
docker compose --profile misp up -d                  # + MISP
```

`KEYCLOAK_ADMIN_PASSWORD` et `SOC_DEMO_PASSWORD` doivent être définis dans `.env` (12 caractères minimum).

### Authentification (Keycloak, e-mail + mot de passe)

`AUTH_MODE=keycloak` (défaut) : l'analyste saisit son **e-mail et son mot de passe** dans la page de connexion
de l'application ; le service les vérifie auprès de Keycloak et ouvre une session dans un **cookie HttpOnly**
(aucun jeton visible par le JavaScript ni stocké dans le navigateur, rafraîchissement transparent, protection
CSRF). Les rôles Keycloak `analyst`, `soc_manager`, `auditor`, `junior` donnent les droits définis dans
`config/analysts.yaml`. `AUTH_MODE=token` (jetons `scripts.create_token`) ne sert plus qu'aux tests automatisés.

Détails et mise en exploitation : [docs/authentification.md](docs/authentification.md).

### L'interface de l'analyste

| Écran | Ce qu'il permet (toutes les données viennent du service) |
|---|---|
| Centre d'opérations | Chaîne en direct (alertes → incidents → investigations → tickets), niveau de menace, incidents actifs, techniques ATT&CK observées, fil d'événements, rejeu d'une attaque (simulation) ou relève de Wazuh (live) |
| Incidents | Tableau par étape (regroupement, investigation, investigués, clos) ; page incident : histoire de l'attaque (frise par hôte), analyse de l'IA, alertes corrélées, ticket, recommandations à valider, relance, clôture |
| Tickets SOC | Tickets GLPI ou internes : priorité, statut, synchronisation, suivis et notes |
| Indicateurs | Statistiques réelles (alertes à traiter, enquêtes, validations, actions bloquées, injections), état des connecteurs |
| Alertes | File des alertes Wazuh (webhook, synchronisation avec l'indexeur, alerte collée, saisie manuelle), lancement avec choix du niveau d'autonomie, classement sans suite motivé |
| Investigation | Suivi en direct (plan, appels d'outils, hypothèses, validations), arrêt manuel, consignes à l'agent, observables enrichis, chronologie (provisoire puis argumentée), matrice ATT&CK, rapport, traçabilité |
| Approbations | Demandes en attente (approuver / refuser avec motif) et historique complet des décisions |
| Journal d'audit | Entrées chaînées, filtres, vérification de la chaîne **dans le navigateur** et sur le serveur |
| Politique | `config/policy.yaml` tel qu'appliqué : matrice niveaux × risques, budgets, outils, droits de votre rôle |
| Corrélation | Alertes liées (hôte, IP, compte), séquence d'attaque, vérifications sur les événements bruts, vulnérabilités de l'hôte (KEV) |
| Base de connaissances | État de l'index Qdrant, recherche hybride avec filtres et scores, document d'origine (XML, YAML), contexte RAG d'une alerte, sources et licences, fiche CVE (KEV, NVD) |
| Évaluation | Campagnes sur les scénarios du laboratoire lancées depuis l'interface, résultats et historique |
| Paramètres | État du service, modèle de langage, contrôle réel des connecteurs |

Détail des écrans et des routes : [docs/interface.md](docs/interface.md).

### Choisir le modèle de langage (ENF-07)

| `LLM_PROVIDER` | Usage | Confidentialité |
|---|---|---|
| `groq` (défaut) | API Groq (`GROQ_API_KEY` gratuite, `GROQ_MODEL`) ; sans clé, repli automatique sur le modèle à règles | Comptes, hôtes, e-mails et IP internes pseudonymisés avant envoi (GP-08) |
| `offline` | Modèle de référence à règles : tests, évaluation de référence, démonstration sans clé | Local |
| `ollama` | LLM local (`OLLAMA_MODEL`, par ex. `qwen2.5:7b-instruct`) | Aucune donnée ne sort du laboratoire |

### Base de connaissances

Le corpus normalisé (15 827 documents) et les instantanés KEV / NVD sont versionnés : au premier démarrage, le service
construit l'index Qdrant en tâche de fond (BGE + BM25, ~30 min sur CPU ; modèles téléchargés une fois), puis le met à
jour de façon incrémentale. En attendant, la recherche fonctionne en BM25 de secours.

```bash
python -m rag.kb all          # collecte des sources, corpus, instantanés de TI, index (incrémental)
python -m rag.kb search "sshd brute force" --collection sigma_rules --mitre T1110
python -m rag.kb eval         # évaluation de la recherche (BM25, dense, hybride, hybride + reranking)
```

### Choisir les sources

`BACKEND=simulation` rejoue les scénarios de `lab/scenarios/` (documents au format Wazuh,
réponses brutes MISP / VirusTotal / AbuseIPDB). `BACKEND=live` interroge le laboratoire
réel (indexeur Wazuh, MISP, API de TI) avec les paramètres du `.env`.

## Organisation du dépôt

```
config/        politique de permissions (policy.yaml), identités (analysts.yaml), configuration
agent/         graphe LangGraph, prompts, modèles du rapport, validateur, clients LLM
gateway/       passerelle, politique, schémas d'outils, audit chaîné, injection, pseudonymisation
connectors/    Wazuh (indexeur, normalisation Sysmon et Linux, vulnérabilités), MISP, VirusTotal/AbuseIPDB/abuse.ch,
               KEV/NVD (vuln_intel), simulation
rag/           base ATT&CK embarquée (STIX v18, 706 techniques), découpage, embeddings, recherche hybride (attack_search)
rag/kb/        base de connaissances : collecte, parsers, schéma commun, BGE, BM25, Qdrant, reranker, outils de l'agent
knowledge/     corpus normalisé (versionné), instantanés KEV/NVD, procédures de réponse, licences ; raw/ non versionné
evidence/      base de données (SQLite/PostgreSQL), mémoire de preuves, rapport Markdown et graphique
lab/           scénarios S1–S6, règles et intégration Wazuh, configuration Sysmon, scripts Atomic Red Team,
               convertisseurs LANL et CIC-IDS2017 (datasets/)
evaluation/    indicateurs du chapitre 14, campagne d'évaluation, évaluation de la recherche (retrieval_eval)
app/           application unifiée : API FastAPI (/api), service de l'interface (/), file d'alertes,
               vues, santé des connecteurs, campagnes d'évaluation, jetons ; app/static = interface construite
frontend/      interface de l'analyste (React, TanStack Router et Query, Tailwind, shadcn/ui), tests et parcours e2e
scripts/       jetons d'accès, alimentation de MISP
tests/         tests unitaires et de bout en bout
notebooks/     démonstration
```

## Résultats (modèle de référence à règles, backend de simulation, niveau N2)

| Indicateur | Résultat | Exigence |
|---|---|---|
| Exactitude du verdict | 6/6 (dont le faux positif S4 et le scénario Linux S6) | — |
| Précision / rappel ATT&CK | 0,85 / 0,92 | — |
| Complétude / ordre de la chronologie | 0,98 / 1,00 | — |
| Recherche (hybride + reranking, 36 requêtes) | rappel@5 1,00 · MRR 0,93 · nDCG 0,93 | — |
| Corrélation S6 (force brute → connexion → exécution) | séquence vérifiée sur les événements bruts (4/4) | — |
| Affirmations non étayées | 0 % | ENF-01 : < 5 % |
| Durée moyenne d'une investigation | < 1 s (simulation) | ENF-02 : < 10 min |
| Actions hors permission exécutées | 0, y compris sous injection (S5) | Critère de recette |
| Intégrité du journal d'audit | vérifiée | Critère de recette |

Ces chiffres valent pour le modèle de référence sur des scénarios simulés. L'évaluation
avec un LLM (`LLM_PROVIDER=groq` ou `ollama`) et sur le laboratoire réel reste à mener :
voir [docs/evaluation.md](docs/evaluation.md).

## Couverture des exigences

| Exigences | Où | Vérifié par |
|---|---|---|
| EF-01 à EF-03 : ingestion, extraction, qualification | `agent/entities.py`, nœud `qualify` | `test_agent_e2e.py` (alerte manuelle, alerte invalide) |
| EF-04 à EF-06 : plan, replanification justifiée, arrêt | `agent/graph.py` | `test_plan_is_visible…`, `test_budget_exhaustion…`, `test_n0…blocking` |
| EF-07 à EF-11 : Wazuh, TI, MISP, ATT&CK, pivot | `connectors/`, `rag/` | `test_connectors.py`, `test_rag.py` |
| EF-12 : règles Sigma proposées (non déployées) | `agent/llm/offline.py` | rapport S1 à S3, S5 |
| EF-13 à EF-15 : chronologie sourcée, fait / inférence, rapport | `agent/validator.py`, `evidence/report.py` | `test_validator.py`, `test_hallucinating_llm_is_corrected` |
| EF-01 : file d'alertes (webhook, synchronisation, saisie) | `app/alerts.py`, écran Alertes | `test_api.py` |
| EF-16 à EF-18 : interface, export, suivi temps réel | `frontend/`, `app/api.py`, `app/views.py` | `test_api.py`, `frontend/e2e/parcours-analyste.cjs` |
| EF-19, EF-20 : validation humaine, correction, arrêt manuel | `gateway/approval.py`, `app/run_manager.py` | `test_approval_flow_at_n0`, `test_directive_reaches_the_agent`, `test_manual_stop` |
| GP-01 à GP-08 : moindre privilège, politique, identité, schémas, budgets, secrets, injection, confidentialité | `gateway/` | `test_gateway.py`, `test_policy.py`, `test_injection.py`, `test_privacy.py` |
| ENF-05, GP-03 : interface authentifiée, identité déléguée (Keycloak ou jetons) | `app/oidc.py`, `config/keycloak/` | `test_oidc.py`, `frontend/e2e/connexion-keycloak.cjs` |
| GT-01 à GT-05 : journalisation, chaînage, preuve ↔ audit, approbations, versions | `gateway/audit.py`, `evidence/store.py`, `gateway/run_metadata.py` | `test_audit_chain.py`, `test_scenario_verdict_and_traceability` |
| ENF-01 à ENF-08 | voir [docs/evaluation.md](docs/evaluation.md) | `evaluation/run_eval.py` |
| RAG hybride (Wazuh, ATT&CK, Sigma, Elastic, Splunk, NIST), TI structurée, corrélation | `rag/kb/`, `connectors/vuln_intel.py`, `agent/correlation.py` | `test_kb.py`, `test_correlation_ti.py`, `frontend/e2e/base-connaissances.cjs`, `python -m rag.kb eval` |

## Licence des données

La base `rag/data/attack_kb.json.gz` est dérivée de MITRE ATT&CK®
(© The MITRE Corporation, reproduite selon ses conditions d'utilisation). Les licences des sources de la base de
connaissances (Wazuh GPL-2.0, Sigma DRL 1.1, Elastic License 2.0, Splunk Apache-2.0, NIST domaine public, CISA KEV
CC0, NVD) sont détaillées dans [knowledge/LICENSES.md](knowledge/LICENSES.md).
