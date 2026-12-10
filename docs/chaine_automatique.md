# Chaîne automatique : alerte Wazuh → incident → investigation IA → ticket SOC

Aucune action de l'analyste n'est nécessaire pour qu'une attaque détectée par Wazuh devienne un ticket
documenté : l'analyste intervient ensuite pour **valider** le verdict et **décider** des actions de réponse.

```
 Wazuh manager ──webhook──►  1. Réception          POST /api/alerts/wazuh (X-Webhook-Token)
 Wazuh indexer ──lecture──►     (ou relève périodique de wazuh-alerts-*, BACKEND=live)
                               │  niveau < PIPELINE_MIN_LEVEL → file d'alertes seulement
                               ▼
                            2. Corrélation         même hôte, même IP source ou même compte,
                               │                   dans PIPELINE_WINDOW_MIN minutes (horodatage Wazuh)
                               │                   → rattachée à l'incident ouvert, sinon nouvel incident
                               ▼
                            3. Regroupement        on attend PIPELINE_QUIET_S secondes sans nouvelle alerte
                               │                   (au plus PIPELINE_MAX_HOLD_S ; 10 s si niveau ≥ PIPELINE_URGENT_LEVEL)
                               ▼
                            4. Investigation IA    agent LangGraph (Groq) sur l'incident entier :
                               │                   RAG (règles Wazuh, ATT&CK, procédures), journaux, TI,
                               │                   vérification de la séquence sur les événements bruts
                               ▼
                            5. Ticket SOC          toujours créé : GLPI (TICKETING=glpi) ou interne
                                                   verdict, risque, preuves, techniques, IOC, recommandations
```

## Règles de la chaîne (`app/pipeline.py`)

| Règle | Détail |
|---|---|
| Un incident = un ensemble d'alertes liées | Entités communes (hôte, IP source, compte) dans la fenêtre. Le titre vient des schémas reconnus par l'agent de corrélation (ex. « Force brute SSH, connexion réussie puis activité suspecte »). |
| L'enquête porte sur l'incident | L'agent reçoit le résumé de l'incident et jusqu'à 25 alertes ; son rapport alimente le ticket. |
| Nouvelles alertes après l'enquête | L'incident est rouvert, réinvestigué, et un **suivi** est ajouté au ticket existant (pas de doublon). |
| Niveau d'autonomie | `PIPELINE_AUTONOMY=N2` : lecture seule (journaux, TI, base de connaissances) sans validation, pour que la chaîne ne s'arrête pas. Les outils plus risqués restent soumis à la politique. |
| Actions de réponse | **Jamais exécutées** : bloquer une IP, isoler un hôte ou désactiver un compte figurent dans le ticket comme recommandations « à valider ». |
| Reprise | Au redémarrage, les incidents interrompus sont repris. Un ticket non transmis à GLPI est renvoyé toutes les 2 minutes. |
| Parallélisme | Au plus `PIPELINE_MAX_PARALLEL` enquêtes simultanées (quota Groq). |

## Ticket SOC

| Champ GLPI | Contenu |
|---|---|
| Titre | `[SOC][Critique] <titre de l'incident> — <hôte> (<verdict>)` |
| Description | tableau du verdict (confiance, risque, sévérité), synthèse, facteurs de risque, corrélation, techniques ATT&CK, chronologie, IOC, recommandations à valider, étapes d'investigation, table des alertes Wazuh, lien vers l'incident dans l'application |
| Priorité / urgence / impact | dérivées de la sévérité et du risque (1 à 6) |
| Type | Incident |
| Entité, catégorie, groupe | `GLPI_ENTITY_ID`, `GLPI_CATEGORY_ID`, `GLPI_GROUP_ID` (facultatifs) |
| Suivis | réinvestigations et notes des analystes |
| Statut | relu dans GLPI à chaque synchronisation (Nouveau, En cours, En attente, Résolu, Clos) |

Sans GLPI (`TICKETING=internal`), les tickets sont gérés dans l'application (page « Tickets SOC ») : statut,
notes, historique. Si GLPI est mal configuré au démarrage, l'application bascule sur le fournisseur interne et
l'indique dans la page.

## Mise en place de GLPI

### Option A : GLPI dans Docker (profil `glpi`)

```bash
docker compose --profile glpi up -d          # GLPI sur http://localhost:8082 (base MariaDB incluse)
```

Terminez l'assistant d'installation, puis connectez-vous avec `glpi` / `glpi` et changez ce mot de passe.

### Option B : GLPI existant (VM, serveur)

Dans GLPI :

1. **Configuration → Générale → API** : activer l'API REST et la connexion avec un jeton utilisateur.
2. **Clients de l'API** : ajouter un client (plage IP de la machine qui héberge la plateforme) et copier son
   **App-Token**.
3. **Administration → Utilisateurs → (compte technique, ex. `soc-bot`) → Jetons d'accès distant** : générer le
   **jeton API** de l'utilisateur. Donnez-lui un profil capable de créer des tickets dans l'entité voulue.

Puis dans `.env` :

```ini
TICKETING=glpi
GLPI_URL=http://192.168.56.30/glpi          # sans /apirest.php
GLPI_APP_TOKEN=<App-Token du client API>
GLPI_USER_TOKEN=<jeton API du compte soc-bot>
GLPI_VERIFY_TLS=false                       # true en HTTPS avec un certificat valide
GLPI_ENTITY_ID=0
SOC_APP_URL=http://192.168.56.1:8000        # lien vers l'incident écrit dans le ticket
```

Vérification : **Paramètres → contrôler les connecteurs** (ligne « Ticketing »), puis « Tickets SOC →
Synchroniser ».

## Réglages

| Variable | Défaut | Rôle |
|---|---|---|
| `PIPELINE_ENABLED` | `true` | active la chaîne automatique |
| `PIPELINE_MIN_LEVEL` | `5` | niveau Wazuh minimal pour ouvrir ou alimenter un incident |
| `PIPELINE_WINDOW_MIN` | `30` | fenêtre de corrélation (minutes) |
| `PIPELINE_QUIET_S` | `45` | silence attendu avant l'enquête |
| `PIPELINE_MAX_HOLD_S` | `300` | attente maximale avant l'enquête |
| `PIPELINE_URGENT_LEVEL` | `12` | niveau qui déclenche l'enquête sous 10 s |
| `PIPELINE_POLL_S` | `30` | relève de l'indexeur en mode `live` (0 = webhook seul) |
| `PIPELINE_MAX_PARALLEL` | `2` | enquêtes simultanées |
| `PIPELINE_AUTONOMY` | `N2` | niveau d'autonomie des enquêtes automatiques |

## Démonstration sans Wazuh

En `BACKEND=simulation`, le centre d'opérations propose « Rejouer » : les alertes d'un scénario du laboratoire
(S6 : force brute SSH → connexion réussie → téléchargement → crontab → pkexec) sont envoyées dans la chaîne
comme si Wazuh les transmettait. On voit l'incident se former, l'enquête démarrer, puis le ticket s'ouvrir.

## API

| Route | Rôle |
|---|---|
| `GET /api/incidents`, `GET /api/incidents/{id}` | incidents, alertes, rapport et ticket |
| `POST /api/incidents/{id}/investigate`, `POST /api/incidents/{id}/close` | relancer, clore (motif) |
| `GET /api/pipeline`, `GET /api/pipeline/events?after=` | état et fil d'événements de la chaîne |
| `POST /api/pipeline/replay` (simulation), `POST /api/pipeline/poll` (live) | rejeu, relève immédiate |
| `GET /api/tickets`, `GET /api/tickets/{id}` | tickets |
| `POST /api/tickets/{id}/notes`, `POST /api/tickets/{id}/status`, `POST /api/tickets/sync` | suivi, statut (interne), synchronisation GLPI |

## Tests

`tests/test_pipeline.py` : corrélation du scénario S6 en un seul incident (19 alertes), bruit de faible niveau,
rejeu et réouverture avec suivi, actions de l'analyste, création GLPI (faux serveur GLPI : session, ticket,
suivis, statut), GLPI injoignable puis renvoi, jetons refusés, priorités, repli sur le fournisseur interne.
`tests/test_api.py::test_webhook_alert_becomes_incident_investigation_and_ticket` : du webhook au ticket.
