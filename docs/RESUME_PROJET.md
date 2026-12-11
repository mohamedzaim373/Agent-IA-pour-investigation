# Résumé du projet : Agent IA pour l'investigation d'incidents cyber

Projet de 5ᵉ année « Cybersécurité et Intelligence Artificielle » (ENSA Béni Mellal), conforme au cahier des charges v2.0.

## 1. En une phrase

La plateforme reçoit en direct les alertes de **Wazuh**, les **regroupe en incidents**, fait **enquêter automatiquement un agent IA** sur chaque incident (Groq + RAG), puis **ouvre un ticket SOC** (GLPI ou tickets internes) avec le verdict, les preuves et les recommandations. L'analyste valide et décide : l'IA n'exécute aucune action de réponse.

```
Wazuh ──► alertes ──► incident corrélé ──► investigation IA ──► ticket SOC ──► analyste
          (webhook     (même hôte, IP,       (Groq + RAG +        (toujours)     (validation,
          ou relève)    compte, 30 min)       journaux + TI)                      tableau de bord)
```

## 2. Le problème traité

Un SOC reçoit des centaines d'alertes Wazuh par jour. Pour chacune, l'analyste doit lire la règle, chercher les événements liés, vérifier les adresses IP, les hachages et les CVE, rattacher l'activité à MITRE ATT&CK, puis rédiger un ticket. La plateforme automatise ce travail de premier niveau et garde l'analyste dans la boucle pour toute décision.

## 3. Fonctionnement de la chaîne automatique

1. **Réception** : Wazuh pousse ses alertes par webhook (`/api/alerts/wazuh`), ou la plateforme relève l'indexeur Wazuh toutes les 30 s. Les alertes de faible niveau (moins de 5) sont filtrées.
2. **Corrélation** : les alertes d'un même hôte, d'une même IP ou d'un même compte, dans une fenêtre de 30 minutes, forment un incident. On obtient par exemple la suite force brute SSH → connexion réussie → commande suspecte.
3. **Investigation IA** : quand l'incident se stabilise, l'agent enquête. Il interroge les journaux Wazuh, la threat intelligence et la base de connaissances, puis rend un verdict (malveillant, suspect, bénin) avec des preuves numérotées (EV-xxx).
4. **Ticket SOC** : chaque incident investigué reçoit un ticket dans GLPI ou dans le système de tickets interne. Le ticket contient le verdict, le score de risque, les techniques MITRE, la chronologie et les recommandations.
5. **Suivi** : si de nouvelles alertes rejoignent l'incident, l'agent réinvestigue et le ticket est mis à jour.
6. **Validation humaine** : les actions de réponse (bloquer une IP, isoler une machine) sont seulement **proposées**. L'analyste décide.

## 4. Architecture

```
                   Wazuh (VM)                               PC hôte (Docker)
  ┌──────────────────────────────────┐        ┌─────────────────────────────────────────────┐
  │ Manager ──intégration webhook────┼───────►│ FastAPI (API + interface React, port 8000)  │
  │ Indexer (wazuh-alerts-*, :9200) ◄┼────────┤  ├─ Chaîne : corrélation → agent → ticket    │
  └──────────────────────────────────┘        │  ├─ Agent LangGraph ◄──► LLM (Groq / Ollama) │
                                              │  ├─ Passerelle (politique, audit, approbation)│
                                              │  ├─ RAG hybride (Qdrant + BM25 + reranker)   │
                                              │  └─ Flux temps réel (SSE /api/stream)        │
                                              │ Keycloak (connexion, port 8081)              │
                                              │ PostgreSQL / SQLite (audit, incidents)       │
                                              │ GLPI (tickets, optionnel, port 8082)         │
                                              └─────────────────────────────────────────────┘
```

### Les briques principales

| Dossier | Rôle |
|---|---|
| `app/` | API FastAPI : réception des alertes, chaîne automatique (`pipeline.py`), tickets (`ticketing.py`), authentification Keycloak (`oidc.py`, `auth.py`), temps réel (`live.py`) |
| `agent/` | Agent d'investigation LangGraph : qualifier → planifier → agir → observer → réviser → conclure → valider ; corrélation et extraction d'entités |
| `gateway/` | Passerelle de sécurité : schéma strict de chaque appel, politique `config/policy.yaml`, budgets, détection d'injection de prompt, pseudonymisation, journal d'audit chaîné |
| `connectors/` | Wazuh Indexer, MISP, VirusTotal, AbuseIPDB, abuse.ch, CISA KEV, NVD |
| `rag/` | Base de connaissances : ingestion, découpage, embeddings BGE, index Qdrant, recherche hybride et reranking |
| `frontend/` | Interface React (TanStack Router, TanStack Query, Tailwind, shadcn/ui) |
| `lab/` | Laboratoire : configuration Wazuh, règles locales, scénarios d'attaque S1 à S6, convertisseurs de jeux de données |
| `evaluation/` | Évaluation de l'agent et de la recherche |
| `tests/` | Tests pytest (serveur) ; `frontend/e2e/` pour les parcours navigateur |

## 5. Base de connaissances (RAG hybride)

Les **connaissances** (comment fonctionnent les attaques et les détections) sont séparées des **faits** (ce qui s'est passé dans le SIEM).

| Collection Qdrant | Sources | Découpage |
|---|---|---|
| `wazuh_rules` | Règles et décodeurs Wazuh (XML) | une règle complète par document |
| `mitre_attack` | MITRE ATT&CK Enterprise (STIX 2.1) | une technique ou sous-technique par document |
| `sigma_rules` | SigmaHQ (YAML) | une règle par document |
| `incident_response` | NIST SP 800-61 Rev. 3, procédures | sections de 500 à 800 tokens |
| `detection_guides` | Elastic Detection Rules, Splunk Security Content | une règle ou une analyse par document |

En tout, environ **15 800 documents**, chacun avec ses métadonnées (source, rule_id, mitre_id, sévérité, URL).

**Recherche :** BM25 (correspondances exactes d'ID de règle, de technique, de commande) + recherche vectorielle BGE, fusionnées par RRF, filtrées par métadonnées, puis reclassées par un reranker.

**Threat intelligence structurée** (recherche exacte, pas vectorielle) : CISA KEV, NVD, abuse.ch (URLhaus, ThreatFox, MalwareBazaar), VirusTotal, AbuseIPDB, MISP.

**Résultats mesurés** sur 36 requêtes annotées :

| Configuration | Recall@5 | MRR |
|---|---|---|
| BM25 seul | 0,89 | 0,84 |
| Vecteurs seuls | 0,94 | 0,89 |
| Hybride | 1,00 | 0,91 |
| **Hybride + reranking** | **1,00** | **0,93** |

## 6. Sécurité et gouvernance

- **Autonomie bornée** : niveaux N0 à N2 (N3 décrit mais non implémenté). Le responsable SOC fixe le niveau maximal ; l'analyste peut l'abaisser, jamais le relever.
- **L'IA ne décide jamais** : chaque appel d'outil passe par la passerelle, qui le valide ou le refuse, ou demande l'approbation de l'analyste.
- **Traçabilité** : journal d'audit en ajout seul, chaîné par SHA-256, protégé par des déclencheurs SQL. Chaque affirmation du rapport renvoie à ses preuves, et chaque preuve à l'entrée d'audit qui l'a produite.
- **Protection contre l'injection de prompt** : le contenu des journaux est traité comme une donnée, jamais comme une instruction (scénario S5).
- **Connexion** : e-mail et mot de passe via **Keycloak** (OIDC). La session est gardée dans des cookies HttpOnly invisibles pour JavaScript, avec une protection CSRF.
- **Rôles** : analyste, analyste junior, responsable SOC, auditeur (lecture et vérification de la chaîne d'audit).

## 7. Interface

| Écran | Contenu |
|---|---|
| **Connexion** | E-mail et mot de passe Keycloak ; étapes de la chaîne tirées de la configuration réelle |
| **Centre d'opérations** | La chaîne en direct, les incidents actifs, le fil d'événements, le bouton « Rejouer » une attaque de démonstration |
| **Incidents** | Tableau par étape ; page détaillée avec la frise de l'attaque, l'analyse de l'IA, la matrice ATT&CK et le ticket |
| **Tickets SOC** | Liste filtrable par statut, lien vers GLPI |
| **Alertes / Investigations** | File d'alertes, investigation manuelle, suivi en temps réel des étapes de l'agent |
| **Approbations** | Demandes de validation humaine en attente |
| **Corrélation** | Regroupement d'alertes à la demande |
| **Base de connaissances** | État de l'index, recherche hybride avec scores |
| **Indicateurs / Évaluation** | Durées, verdicts, comparaison aux objectifs |
| **Audit** | Journal chaîné et vérification d'intégrité |

**Temps réel :** une seule connexion Server-Sent Events (`/api/stream`) pousse chaque changement. Aucun écran n'interroge le serveur en boucle, et une pastille « Temps réel / Hors ligne » indique l'état de la connexion. Aucune donnée n'est figée dans l'interface : tactiques ATT&CK, niveaux, statuts, collections et objectifs viennent du serveur (`/api/reference`, `/api/health`).

## 8. Technologies

| Couche | Choix |
|---|---|
| Backend | Python, FastAPI, LangGraph / LangChain |
| LLM | Groq (Llama, gratuit), Ollama en local, ou moteur à règles hors ligne |
| Recherche | Qdrant, BM25, embeddings BGE, reranker BGE |
| Données | Wazuh Indexer (événements), PostgreSQL ou SQLite (audit, incidents) |
| Authentification | Keycloak 26 (OIDC) |
| Tickets | GLPI (API REST) ou tickets internes |
| Frontend | React, TypeScript, Vite, TanStack, Tailwind, shadcn/ui |
| Déploiement | Docker Compose |

## 9. Laboratoire et évaluation

Six scénarios d'attaque au format Wazuh :

| Scénario | Description |
|---|---|
| S1 | PowerShell encodé |
| S2 | Persistance |
| S3 | Accès aux identifiants |
| S4 | Faux positif (SCCM) |
| S5 | Tentative d'injection de prompt dans les journaux |
| S6 | Force brute SSH → connexion → exécution (19 alertes corrélées en 1 incident) |

**Résultats :** verdict correct sur les 6 scénarios, et chaque affirmation de chaque rapport est appuyée par une preuve. Des convertisseurs (`lab/datasets/convert.py`) transforment les jeux de données LANL et CIC-IDS2017 en scénarios Wazuh ; ces jeux de données doivent être téléchargés à part, après acceptation de leurs conditions.

**Tests :** tests serveur pytest, tests de l'interface vitest, parcours navigateur Playwright (25/25 et 13/13), et parcours de connexion contre un vrai Keycloak (14/14).

## 10. Déploiement : Wazuh dans une VM, plateforme sur le PC hôte

```bash
git clone -b claude/claude-code-identification-f35zxd https://github.com/mohamedzaim373/Agent-IA-pour-investigation.git
cd Agent-IA-pour-investigation
cp .env.example .env
docker compose up -d --build                 # application :8000 + Keycloak :8081
docker compose --profile glpi up -d          # optionnel : GLPI :8082
```

Variables principales de `.env` :

| Variable | Valeur |
|---|---|
| `BACKEND` | `live` pour lire Wazuh (`simulation` pour le laboratoire) |
| `WAZUH_INDEXER_URL` | `https://<IP_VM>:9200` |
| `WAZUH_USER` / `WAZUH_PASSWORD` | identifiants de l'indexeur |
| `WEBHOOK_TOKEN` | secret partagé avec l'intégration Wazuh (`<api_key>`) |
| `GROQ_API_KEY` | clé gratuite sur console.groq.com |
| `TICKETING` + `GLPI_*` | `glpi` pour créer les tickets dans GLPI |
| `SOC_DEMO_PASSWORD` | mot de passe des comptes de démonstration |

Côté VM, l'intégration webhook (bloc `<integration>` de `lab/wazuh/ossec.conf`) pointe vers `http://<IP_HÔTE>:8000/api/alerts/wazuh`.

Connexion : http://localhost:8000 avec `jdupont@lab.local` et le mot de passe `SOC_DEMO_PASSWORD`.

## 11. Limites connues

- **GLPI** n'a été testé que contre un faux serveur GLPI, pas contre une vraie instance.
- **Groq** : sans clé, l'agent tourne avec le moteur à règles ; une partie des recommandations reste alors en anglais.
- **abuse.ch** demande une clé gratuite (`ABUSECH_AUTH_KEY`).
- **Premier démarrage** : la construction de l'index de connaissances prend environ 30 minutes sur CPU ; en attendant, la recherche fonctionne en BM25 seul.
- **Licence Elastic (ELv2)** : usage interne autorisé, mais pas d'offre en service hébergé. On peut les exclure avec `python -m rag.kb build --exclude elastic`.

## 12. Documentation détaillée

| Document | Sujet |
|---|---|
| [architecture.md](architecture.md) | Architecture technique |
| [chaine_automatique.md](chaine_automatique.md) | Chaîne automatique et GLPI |
| [rag.md](rag.md) | Base de connaissances et évaluation de la recherche |
| [authentification.md](authentification.md) | Keycloak et sessions |
| [gouvernance.md](gouvernance.md) | Politique, autonomie, approbations |
| [modele_preuves.md](modele_preuves.md) | Preuves et audit |
| [interface.md](interface.md) | Écrans, temps réel, routes de l'API |
| [laboratoire.md](laboratoire.md) | Laboratoire Wazuh et scénarios |
| [evaluation.md](evaluation.md) | Méthode et résultats d'évaluation |
| [ecarts.md](ecarts.md) | Écarts avec le cahier des charges |
