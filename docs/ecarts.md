# Écarts avec le cahier des charges v2.0

| Point du cahier | Réalisation | Justification |
|---|---|---|
| PostgreSQL « indispensable » (10.2) | SQLite par défaut, PostgreSQL par `DB_URL` (profil Docker `postgres`) | Même schéma (SQLAlchemy) ; SQLite simplifie le développement et les tests. Le fonctionnement sur PostgreSQL, déclencheurs d'ajout seul compris, est vérifié par `tests/test_postgres.py` |
| ChromaDB « indispensable » (10.2) | **Qdrant** pour la base de connaissances (15 827 documents, 5 collections, embarqué ou serveur) ; l'outil `attack_search` garde son index ATT&CK en mémoire (ChromaDB en option) | Qdrant combine vecteurs denses, vecteurs creux (BM25 avec IDF), filtres de métadonnées et mise à jour incrémentale dans un même index ([rag.md](rag.md)) |
| Modèle d'embeddings | **BGE** (`BAAI/bge-small-en-v1.5`, ONNX, CPU) + cross-encoder pour la base de connaissances ; TF-IDF + LSA en repli sans réseau et pour `attack_search` | Recherche hybride + reranking : rappel@5 1,00, MRR 0,93 sur 36 requêtes annotées ; la recherche dense seule manque la moitié des identifiants exacts |
| « Ollama ou API d'un LLM » | Ollama et Groq (API compatible OpenAI) + modèle de référence à règles | Le modèle à règles sert de référence d'évaluation et permet de tout tester sans clé |
| TI : VirusTotal, AbuseIPDB, OTX | VirusTotal, AbuseIPDB, URLhaus, ThreatFox, MalwareBazaar (abuse.ch, clé Auth-Key), CISA KEV, NVD | EF-08 exige au moins deux sources ; OTX s'ajoute comme un connecteur supplémentaire (ENF-06). Les indicateurs sont recherchés exactement, jamais vectorisés |
| Laboratoire : 3 à 5 scénarios réels | 6 scénarios simulés au format Wazuh (dont S6, Linux) ; scripts de rejeu fournis ; convertisseurs LANL et CIC-IDS2017 | Le laboratoire virtualisé n'était pas disponible dans l'environnement de développement. Le jalon J3 (« une alerte réelle du lab ») reste à démontrer avec `BACKEND=live` |
| Export PDF ou Markdown (EF-17) | Markdown et JSON ; graphique PNG | Markdown satisfait EF-17 ; le PDF s'obtient par conversion (pandoc) |
| Configuration réduite à 16 Go (11.2) | Répartition corrigée dans `docs/laboratoire.md` | La somme annoncée (2 + 4 + 6 + 8 Go) dépasse 16 Go |
| Tactiques ATT&CK | Base v18 (novembre 2026) : *Defense Evasion* est scindée en *Stealth* et *Defense Impairment* | Les anciens noms sont acceptés comme alias dans le filtre par tactique |
| Interface « Streamlit · FastAPI » (10.1) | Interface React (TanStack, Tailwind, shadcn/ui) servie par FastAPI : une seule application | Interface plus riche (suivi en direct, matrice ATT&CK, vérification locale de l'audit) sans second service à déployer |
| Interface authentifiée (ENF-05) | Keycloak : e-mail + mot de passe dans l'application, session en cookie HttpOnly (jetons de service réservés aux tests) | Keycloak ajoute SSO, MFA, politique de mot de passe et gestion centralisée des comptes, sans changer la politique de droits du projet |
| Rattachement ATT&CK via la passerelle | `attack_search` est un outil de la passerelle | Le schéma du chapitre 13 montre un accès direct de l'agent aux connaissances ; le passage par la passerelle garantit la journalisation (GT-01) |

## Limites connues

- Le modèle de référence à règles reconnaît un ensemble fini de comportements (commandes et
  événements listés dans `agent/llm/offline.py`) ; il ne remplace pas un LLM sur des
  attaques non couvertes.
- La détection d'injection repose sur des motifs : elle signale, mais la protection réelle
  vient du contrôle hors LLM (passerelle) et du balisage.
- Les validations automatiques de l'évaluation (`AutoApprover`) sont tracées comme telles ;
  en usage réel, l'analyste tranche dans l'interface.
- Le niveau N3 est décrit (outil déclaré, désactivé) mais non implémenté, conformément au
  périmètre.
- Base de connaissances : le modèle BGE est anglophone (sources anglaises) ; la première indexation complète prend
  ~30 min sur CPU (les mises à jour sont incrémentales) ; Qdrant embarqué n'accepte qu'un processus : au-delà, utiliser
  le mode serveur. abuse.ch exige une clé gratuite (`ABUSECH_AUTH_KEY`) depuis 2025.
- Le modèle à règles ne reconnaît que les comportements Linux listés (téléchargement vers /tmp, script depuis /tmp,
  crontab, pkexec, force brute) ; sur les extraits LANL convertis, il qualifie correctement le verdict mais rattache peu
  de techniques : un LLM est attendu pour ces données.
