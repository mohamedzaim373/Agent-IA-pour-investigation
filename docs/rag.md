# Base de connaissances : RAG hybride, TI structurée et corrélation d'alertes

La plateforme sépare quatre sources d'information, chacune avec son stockage et son mode d'accès :

| Source | Ce qu'elle sait | Stockage | Accès |
|---|---|---|---|
| **Base de connaissances (RAG)** | comment fonctionnent les attaques, ce que détectent les règles, comment enquêter | Qdrant (5 collections) | recherche hybride : dense (BGE) + BM25 + RRF + filtres + reranking |
| **SIEM** | ce qui s'est réellement passé dans l'infrastructure | Wazuh Indexer (`wazuh-alerts-*`, `wazuh-archives-*`, `wazuh-states-vulnerabilities-*`) | requêtes exactes (`search_logs`, `get_process_tree`, `host_vulnerabilities`) |
| **Threat Intelligence** | réputation des indicateurs externes, vulnérabilités exploitées | tables SQL (KEV, NVD), API (VirusTotal, AbuseIPDB, abuse.ch), MISP | recherches exactes, **jamais d'embeddings** |
| **LLM** | raisonne sur les trois précédentes | — | ne voit que des preuves citables (EV-xxx), ne décide d'aucune action |

Une affirmation sur l'infrastructure doit s'appuyer sur le SIEM ; la base de connaissances explique et oriente,
elle ne prouve rien (règle 6 du prompt système). Tout accès passe par la passerelle et est journalisé.

```
 alerte Wazuh ─► normalisation ─► agent (LangGraph) ──────────────────────────────► rapport
                                     │  passerelle (politique, budget, audit)        (verdict, risque, chronologie,
        ┌────────────────────────────┼─────────────────────────────┐                  corrélation, vulnérabilités,
        ▼                            ▼                             ▼                  étapes, recommandations,
 wazuh_rule_lookup             knowledge_search              correlate_alerts          références [KB:doc_id])
 (règle exacte, parentes,      (Qdrant : dense + BM25        (alertes liées par hôte /
  décodeur, MITRE)              + RRF + filtres + rerank)     IP / compte, vérifiées sur
        │                            │                        les événements bruts)
        └──── base de connaissances ─┘                              │
              (corpus normalisé)                                    ▼
                                     cve_lookup / host_vulnerabilities / ti_lookup / misp_lookup
                                     (KEV, NVD, vulnérabilités Wazuh, VirusTotal, AbuseIPDB, abuse.ch, MISP)
```

## 1. Sources de connaissance

Toutes les sources sont collectées par `python -m rag.kb fetch` dans `knowledge/raw/` (non versionné), avec leur
révision dans `knowledge/raw/sources.lock.json`. Le corpus normalisé (`knowledge/corpus/*.jsonl.gz`, 11 Mo) et son
manifeste sont versionnés : l'application fonctionne sans réseau.

| Domaine | Source (révision) | Documents | Découpage | Licence |
|---|---|---|---|---|
| A. Wazuh | `wazuh/wazuh` tag **v4.14.9** (`ruleset/rules`, `ruleset/decoders`) + règles du laboratoire | 4 519 règles, 634 décodeurs | **une règle par document**, XML d'origine conservé | GPL-2.0 |
| B. ATT&CK | `mitre/cti` Enterprise STIX 2.1 (v18, 2026-11-04) | 706 techniques, 178 groupes, 842 logiciels, 57 campagnes, 44 mitigations, 106 composants de données | **une technique ou sous-technique par document** (description, stratégies de détection et analytiques v18, composants de données, mitigations, procédures) | ATT&CK Terms of Use |
| C. Sigma | `SigmaHQ/sigma` (rules, emerging-threats, threat-hunting) | 3 779 règles | **une règle par document** (YAML d'origine) | DRL 1.1 (attribution) |
| D. NIST | SP 800-61 **Rev. 3** (avril 2025, PDF) | 33 fragments | **par section, 500 à 800 jetons** ; section 3 découpée par élément CSF 2.0 (ex. RS.MI-02) | domaine public |
| D. Procédures | `knowledge/playbooks/*.md` (6 procédures du projet) | 48 fragments | **par procédure** (qualification, investigation, preuves, confinement, éradication, faux positifs, clôture) | projet |
| E. Elastic | `elastic/detection-rules` (production uniquement) | 2 271 règles | une règle par document (requête + guide d'investigation) | Elastic License 2.0 |
| E. Splunk | `splunk/security_content` | 2 234 détections, 376 analytic stories | une détection / une story par document | Apache-2.0 |
| F. TI | CISA KEV (miroir GitHub officiel, catalogue 2026.11.30), NVD API 2.0 (`hasKev`) | 1 810 CVE + 1 810 fiches CVSS | tables `kev_catalog`, `cve_records` | CC0 ; NVD (mention obligatoire) |

Licences : voir [knowledge/LICENSES.md](../knowledge/LICENSES.md). Le contenu ELv2 (Elastic) peut être utilisé en
interne mais pas fourni comme service géré à des tiers ; `python -m rag.kb build --exclude elastic` le retire du corpus.

### Schéma commun (`rag/kb/schema.py`)

```json
{
  "doc_id": "wazuh:rule:5712", "collection": "wazuh_rules", "source": "Wazuh", "document_type": "detection_rule",
  "title": "5712 — sshd: brute force trying to get access to the system. Non existent user.",
  "text": "texte indexé (dense + BM25)", "content": "<rule id=\"5712\" ...> (contenu d'origine)", "content_format": "xml",
  "rule_id": "5712", "mitre_ids": ["T1110"], "tactics": ["credential-access"], "severity": "medium", "level": 10,
  "platforms": [], "tags": ["syslog", "sshd", "authentication_failures"], "version": "4.14.9",
  "source_url": "https://github.com/wazuh/wazuh/blob/v4.14.9/ruleset/rules/0095-sshd_rules.xml",
  "updated_at": "2026-10-08", "license": "GPL-2.0 — © Wazuh Inc.",
  "extra": {"if_matched_sid": ["5710"], "frequency": 8, "timeframe": 120, "same": ["same_source_ip"], "compliance": ["pci_dss_11.4", "..."]}
}
```

`mitre_ids` contient l'identifiant exact et sa technique parente (T1110.001 → T1110.001, T1110) : un filtre sur T1110
retrouve les documents rattachés à ses sous-techniques. Le texte indexé d'une règle Wazuh reprend sa description, ses
conditions, ses règles parentes et enfants, sa fréquence et le nom des techniques ATT&CK ; les groupes de conformité
(PCI DSS, RGPD…) restent en métadonnées pour ne pas bruiter la recherche.

## 2. Pipeline d'ingestion

```bash
python -m rag.kb fetch      # collecte (clonage partiel git, HTTP) -> knowledge/raw + sources.lock.json
python -m rag.kb build      # parsing -> normalisation -> découpage -> knowledge/corpus/*.jsonl.gz + manifest.json
python -m rag.kb ti         # instantanés KEV / NVD -> knowledge/ti
python -m rag.kb index      # embeddings + index Qdrant (incrémental)
python -m rag.kb all        # les quatre étapes
```

| Étape | Mise en œuvre |
|---|---|
| Parsing | XML Wazuh tolérant (plusieurs racines, `\<` et `&` non échappés, `--` en commentaire) ; STIX 2.1 (relations `uses`, `detects`, `mitigates`, `attributed-to`, analytiques ATT&CK v18) ; YAML Sigma (multi-documents) ; TOML Elastic ; YAML Splunk ; PDF NIST (`pypdf`, plan du document, en-têtes de page retirés, paragraphes recomposés) |
| Normalisation | `KBDocument` : texte indexé + contenu d'origine + métadonnées ; corpus trié et compressé sans horodatage : son empreinte ne change que si une source change |
| Embeddings | `BAAI/bge-small-en-v1.5` (ONNX quantifié, 384 dimensions, CPU) via fastembed ; instruction BGE pour les requêtes ; repli TF-IDF + LSA sans téléchargement |
| BM25 | calculé côté client (saturation du TF, normalisation par longueur), IDF calculé par Qdrant (`Modifier.IDF`) ; tokenisation qui conserve `T1059.001`, `CVE-2021-4034`, `powershell.exe`, `-enc`, IP, empreintes, numéros de règle |
| Indexation | Qdrant : vecteur dense nommé `dense` + vecteur creux `bm25` + charge utile complète ; **mise à jour incrémentale** (seuls les documents dont le texte change sont ré-encodés) ; index de charge utile (keyword) en mode serveur |

Indexation complète du corpus (15 827 documents) : ~30 min sur 4 cœurs ; mise à jour incrémentale après une
modification : ~1 min. Au démarrage du service, l'index est construit en tâche de fond s'il manque ou si le corpus a
changé ; en attendant, la recherche utilise un **BM25 en mémoire de secours** sur le corpus normalisé (mode dégradé
signalé dans l'interface et dans la trace).

## 3. Collections Qdrant

| Collection | Contenu | Documents |
|---|---|---|
| `wazuh_rules` | règles et décodeurs Wazuh | 5 153 |
| `mitre_attack` | techniques, groupes, logiciels, campagnes, mitigations, composants de données | 1 933 |
| `sigma_rules` | règles Sigma | 3 779 |
| `incident_response` | NIST SP 800-61r3 et procédures | 81 |
| `detection_guides` | Elastic Detection Rules, Splunk Security Content | 4 881 |

Mode embarqué par défaut (`KB_QDRANT_PATH`, aucun service à déployer) ; mode serveur avec le profil Docker `qdrant`
(`KB_QDRANT_URL=http://qdrant:6333`), recommandé dès que plusieurs processus accèdent à l'index.

## 4. Recherche hybride (`rag/kb/engine.py`)

```
requête ─┬─ dense (BGE, cosinus)         ─┐
         ├─ BM25 (creux, IDF Qdrant)      ─┼─ fusion RRF (k = 60) ─ filtres de métadonnées ─ cross-encoder ─ résultats
         └─ routage des identifiants exacts┘   (source, type, rule_id,   (ms-marco-MiniLM-L-6-v2,
            (Txxxx, numéro de règle)            mitre_ids, tactique,       tête de liste) + signaux exacts
                                                plateforme, niveau)        + préférence de plateforme
```

- **Routage exact** : une technique ou un numéro de règle cité dans la requête fait entrer sa fiche parmi les
  candidats, même si elle est noyée parmi les documents qui la mentionnent (ex. `T1003.001` est citée par une centaine
  de logiciels et de groupes).
- **Filtres** : appliqués dans Qdrant (`must` / `MatchAny`) avant la fusion.
- **Reranking** : le cross-encoder relit les 2 × k premiers candidats ; score final = 0,75 × reranker + 0,25 × RRF
  normalisé + correspondances exactes (la fiche de la technique citée passe devant les listes qui la mentionnent).
- Chaque résultat expose son rang dense, son rang BM25, son score RRF et son score de reranking (interface, API).

### Récupération guidée par l'alerte (`alert_context`)

1. Règle Wazuh exacte (`rule.id`), règles parentes (`if_sid`, `if_matched_sid`, 3 niveaux), enfants et décodeur.
2. Techniques ATT&CK de l'alerte et de la règle (origine indiquée : alerte, règle, règle parente) → fiches exactes.
3. Recherche hybride des détections équivalentes **filtrée par technique** (Sigma, Elastic, Splunk), relâchée si
   nécessaire, avec préférence pour la plateforme de l'alerte (Windows / Linux).
4. Procédures de réponse (filtrées par technique) et sections NIST pertinentes.
5. Techniques voisines proposées par la recherche sémantique (non rattachées par la règle).
6. Reranking de chaque liste, références citables et **trace** des étapes (affichée dans l'interface).

L'agent utilise les mêmes briques par la passerelle : `wazuh_rule_lookup` puis `knowledge_search` (détections
équivalentes et procédures), ce qui journalise chaque accès (GT-01).

## 5. TI structurée (pas d'embeddings)

| Outil | Données | Remarques |
|---|---|---|
| `cve_lookup` | CISA KEV (date d'ajout, échéance, usage par des rançongiciels, action requise) + NVD (CVSS v4/v3.1, CWE) | base locale ; API NVD pour une CVE absente (identifiant public uniquement, limite 5 req / 30 s sans clé) ; priorité : KEV + rançongiciels ou CVSS ≥ 9 → critique |
| `host_vulnerabilities` | `wazuh-states-vulnerabilities-*` (Wazuh 4.8+) | priorisées avec KEV ; KEV et rançongiciels en tête |
| `ti_lookup` | VirusTotal, AbuseIPDB, **URLhaus, ThreatFox, MalwareBazaar** | fournisseurs choisis selon le type d'observable ; abuse.ch exige une clé `ABUSECH_AUTH_KEY` gratuite depuis 2025 ; observables internes jamais exposés (GP-08) |

## 6. Agent de corrélation d'alertes (`agent/correlation.py`)

1. **Collecte** : alertes de `wazuh-alerts-*` dans la fenêtre (± 120 min par défaut) partageant l'hôte, l'IP source ou
   le compte de l'alerte, avec un pivot (comptes connectés depuis l'IP suivie, IP externes des échecs).
2. **Grappe** : deux alertes sont liées si elles partagent une IP externe, ou l'hôte et (l'IP ou un compte), ou un
   compte non système ; les alertes du même hôte postérieures à une connexion réussie suivie sont rattachées.
3. **Séquences** : force brute → connexion réussie depuis la même source → activité post-authentification ; activité
   multi-étapes sur un hôte (≥ 2 tactiques ATT&CK, ≥ 2 alertes distinctes).
4. **Vérification sur les événements bruts** (`wazuh-archives-*`) : échecs réels depuis la source, connexion réussie
   depuis la même source (méthode d'authentification), ordre chronologique, **commandes attribuées au compte** (uid de
   la session PAM → `auid` des commandes auditd, ou utilisateur sudo).
5. **Conclusion prudente** : « compromission probable, à confirmer » seulement si toutes les vérifications sont
   confirmées ; sinon « séquence suspecte, compromission non établie ». La mise en garde « une séquence ne prouve pas
   une compromission » accompagne chaque résultat.

Disponible pour l'agent (outil `correlate_alerts`), dans l'API (`POST /api/correlations`, journalisé
`alert_correlation`) et dans l'interface (écran « Corrélation », bouton « Corréler » d'une alerte).

## 7. Rapport

Le rapport ajoute : **risque** (score 0-100 et facteurs), **corrélation** (séquence, vérifications, conclusion),
**vulnérabilités** (KEV, CVSS, preuves), **étapes d'investigation** (procédures et guides cités), **détections
équivalentes**, **recommandations** (actions de confinement *proposées*, soumises à l'analyste) et **références**
(documents de la base renvoyés par un outil, avec leur preuve). Le validateur rejette une référence qui n'a pas été
renvoyée par la base dans la preuve citée, et une vulnérabilité sans preuve.

## 8. Évaluation

### Recherche (`python -m rag.kb eval`, résultats complets dans [rag_eval.json](rag_eval.json))

36 requêtes annotées (règles Wazuh, ATT&CK, Sigma, guides, réponse aux incidents ; 6 requêtes d'identifiants exacts),
index complet (15 827 documents, BGE, cross-encoder) :

| Configuration | Rappel@5 | MRR@10 | nDCG@10 | Succès@1 | Identifiants exacts @1 | ms / requête |
|---|---|---|---|---|---|---|
| BM25 seul | 0,889 | 0,842 | 0,844 | 0,806 | **1,00** | 49 |
| Dense seul (BGE) | 0,944 | 0,894 | 0,881 | 0,861 | 0,50 | 45 |
| Hybride (RRF + routage exact) | **1,00** | 0,905 | 0,909 | 0,833 | **1,00** | 74 |
| Hybride + reranking | **1,00** | **0,931** | **0,927** | **0,861** | **1,00** | 612 |

La recherche dense seule manque la moitié des requêtes par identifiant exact (numéro de règle, technique) ; BM25 les
trouve mais rate des reformulations ; l'hybride cumule les deux et le reranking améliore l'ordre.

Récupération guidée par l'alerte sur S1 à S6 : règle exacte retrouvée 6/6, technique de la vérité terrain 5/5 (S4,
faux positif, sans objet), détection équivalente rattachée à une technique attendue 5/5, ~4,7 s par alerte.

### Investigations

Voir [evaluation.md](evaluation.md) : S1 à S6 avec les nouveaux outils, verdicts 6/6, ancrage 100 %.

### Jeux de données d'évaluation (séparés de la base de connaissances)

`lab/datasets/convert.py` convertit **LANL** (authentifications + équipe rouge) et **CIC-IDS2017** (flux étiquetés)
en scénarios au format Wazuh, rejouables par le backend de simulation ou réinjectables dans un Wazuh de laboratoire :

```bash
python -m lab.datasets.convert lanl --auth auth.txt.gz --redteam redteam.txt.gz --start 150000 --end 160000 --out investigation_lab/datasets/lanl.json
python -m lab.datasets.convert cicids --csv Tuesday-WorkingHours.pcap_ISCX.csv --out investigation_lab/datasets/cic.json
python -m evaluation.run_eval --scenarios investigation_lab/datasets/lanl.json investigation_lab/datasets/cic.json
```

Les jeux de données ne sont pas redistribués (conditions d'utilisation de LANL et de l'UNB) ; les tests utilisent de
petits extraits synthétiques au même format (`tests/fixtures/datasets/`).

## 9. Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `KB_ENABLED` | `true` | active la base de connaissances |
| `KB_AUTO_INDEX` | `true` | construit / met à jour l'index au démarrage (tâche de fond) |
| `KB_QDRANT_PATH` | `investigation_lab/data/qdrant` | Qdrant embarqué (`:memory:` pour les tests) |
| `KB_QDRANT_URL` | — | Qdrant serveur (`http://qdrant:6333`) |
| `KB_EMBEDDING_MODEL` | `BAAI/bge-small-en-v1.5` | modèle dense (`lsa` : sans téléchargement) |
| `KB_RERANKER_MODEL` | `Xenova/ms-marco-MiniLM-L-6-v2` | reranker (`lexical` : sans modèle) |
| `KB_MODELS_DIR` | `.cache/fastembed` | cache des modèles (`/app/models` dans l'image) |
| `KB_NVD_ONLINE`, `NVD_API_KEY` | `true`, — | API NVD pour les CVE hors instantané |
| `ABUSECH_AUTH_KEY` | — | URLhaus, ThreatFox, MalwareBazaar |

## 10. Interfaces

- Écran **Base de connaissances** : état de l'index et des collections, recherche hybride avec filtres, mode
  (hybride / dense / BM25) et reranking, rangs et scores par résultat, document complet (XML / YAML d'origine),
  contexte d'une alerte avec la trace de récupération, sources et licences, fiche CVE.
- Écran **Corrélation** : corrélation autour d'une alerte, séquence, vérifications, alertes corrélées, vulnérabilités
  de l'hôte ; historique des corrélations.
- API : `/api/kb/stats`, `/api/kb/search`, `/api/kb/documents/{doc_id}`, `/api/kb/wazuh-rules/{id}`,
  `/api/kb/alert-context`, `/api/kb/reindex` (responsable SOC), `/api/ti/cve/{cve}`, `/api/ti/kev`,
  `/api/hosts/{host}/vulnerabilities`, `/api/correlations`.
