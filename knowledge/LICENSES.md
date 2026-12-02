# Licences et attributions de la base de connaissances

Le corpus normalisé (`knowledge/corpus/`) et les instantanés de TI (`knowledge/ti/`) reprennent des contenus tiers.
Chaque document conserve sa licence (`license`) et son origine (`source_url`, révision dans `corpus/manifest.json`).
Les sources brutes ne sont pas versionnées : `python -m rag.kb fetch` les télécharge depuis leurs dépôts officiels.

| Source | Licence | Conditions principales |
|---|---|---|
| Wazuh ruleset (règles et décodeurs, v4.14.9) — © Wazuh Inc., © Trend Micro (OSSEC) | GNU GPL v2 | redistribution sous la même licence, avec la notice de copyright ; texte : https://github.com/wazuh/wazuh/blob/v4.14.9/LICENSE |
| MITRE ATT&CK® Enterprise (STIX 2.1) — © The MITRE Corporation | ATT&CK Terms of Use | reproduction et distribution autorisées avec la mention : « © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. » https://attack.mitre.org/resources/legal-and-branding/terms-of-use/ |
| Sigma (SigmaHQ) — © les auteurs de chaque règle | Detection Rule License (DRL) 1.1 | usage et redistribution autorisés, attribution obligatoire (auteur et dépôt, conservés dans `extra.author` et `source_url`) ; https://github.com/SigmaHQ/Detection-Rule-License |
| Elastic Detection Rules — © Elasticsearch B.V. | Elastic License 2.0 | usage, copie et redistribution autorisés ; interdiction de fournir le logiciel à des tiers comme service géré, de contourner les clés de licence et de retirer les notices ; exclusion possible : `python -m rag.kb build --exclude elastic` |
| Splunk Security Content — © Splunk Inc. | Apache License 2.0 | redistribution avec la licence et les notices |
| NIST SP 800-61 Rev. 3 (A. Nelson, S. Rekhi, M. Souppaya, K. Scarfone, 2025) | domaine public (œuvre du gouvernement fédéral américain) | citer : NIST SP 800-61r3, https://doi.org/10.6028/NIST.SP.800-61r3 |
| CISA Known Exploited Vulnerabilities | CC0 1.0 | aucune restriction ; source : https://github.com/cisagov/kev-data |
| NVD (National Vulnerability Database) | données publiques | « This product uses data from the NVD API but is not endorsed or certified by the NVD. » |
| Procédures `knowledge/playbooks/` | projet | rédigées pour la plateforme, alignées sur NIST SP 800-61r3 |

Les jeux de données d'évaluation (LANL, CIC-IDS2017) ne font pas partie de la base de connaissances et ne sont pas
redistribués : chaque utilisateur les télécharge après avoir accepté leurs conditions d'utilisation.
