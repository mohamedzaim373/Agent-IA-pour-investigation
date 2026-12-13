# API PrepCast

Base : `/api`. Authentification : `Authorization: Bearer <access_token>` (15 min). Le jeton de
renouvellement (7 jours) est un cookie httpOnly posé sur `/api/auth`. Les erreurs renvoient
`{"detail": "<message en français>"}`. Une ressource d'un autre établissement répond toujours 404.

Pour un compte multi-sites, l'en-tête `X-Establishment-Id: <id>` choisit le site actif.

Rôles : **A** accueil, **C** cuisine, **D** direction.

## Authentification

| Méthode | Chemin | Rôles | Rôle |
|---|---|---|---|
| POST | `/auth/login` | public | `{email, password}` → `{access_token, expires_in, user}` + cookie ; 5 échecs / 5 min max |
| POST | `/auth/refresh` | cookie | nouveau jeton d'accès |
| POST | `/auth/logout` | tous | efface le cookie |
| GET | `/auth/me` | tous | utilisateur courant |

## Établissement, services, réglages

| Méthode | Chemin | Rôles | Rôle |
|---|---|---|---|
| GET | `/establishments/mine` | A C D | sites accessibles |
| GET | `/establishments/me` | A C D | site actif |
| GET / PUT | `/establishments/me/settings` | D | `{cost_stockout_mad, cost_waste_mad}` (Cr, Cs) → + `critical_ratio` ; un changement relance l'entraînement |
| GET / POST | `/establishments/me/users` | D | liste / création `{email, role, password}` |
| PATCH | `/establishments/me/users/{id}` | D | `{role?, is_active?}` |
| GET | `/services` | A C D | services du site |
| GET | `/services/{id}/dishes` | A C D | plats (actifs et inactifs) |
| GET | `/services/{id}/today` | A C D | service du jour : effectifs, contexte, horloge, fermeture, clients attendus |

## Accueil : effectifs et signaux

| Méthode | Chemin | Rôles | Rôle |
|---|---|---|---|
| GET / PATCH | `/service-days/{id}` | A C D (PATCH : A D) | `{expected?, served?, weather?, weekday?, season?, ramadan?, group_share?}` |
| GET | `/service-days/{id}/signals` | A C D | journal, annulés compris |
| POST | `/service-days/{id}/signals` | A D | `{type: departure\|arrival\|traffic_drop, amount, note}` ; note ≤ 120 caractères, sans nom ni téléphone |
| DELETE | `/signals/{id}` | A D | annule (le signal reste au journal, barré) |
| POST | `/signals/{id}/restore` | A D | rétablit |

Exemple :

```http
POST /api/service-days/1/signals
{"type": "departure", "amount": 30, "note": "Groupe d'un tour-opérateur"}
→ 201 {"id": 1, "type": "departure", "amount": 30, "note": "…", "at": "09:12", "cancelled_at": null}
```

## Cuisine : prévision et décisions

| Méthode | Chemin | Rôles | Rôle |
|---|---|---|---|
| GET | `/forecast/{service_day_id}` | C D | tous les plats actifs d'un coup |
| POST | `/service-days/{id}/decisions` | C D | `{dish_id, chef_qty?}` : sans `chef_qty` = valider le conseil |
| POST | `/service-days/{id}/decisions/all` | C D | valider tout le menu |
| PUT | `/service-days/{id}/stocks/{dish_id}` | C D | `{quantity}` stock en place |

Réponse de `/forecast` (scénario de démo, signal actif) :

```json
{
  "now": "09:30", "close_time": "10:00", "minutes_to_close": 30,
  "attendance": {"planned": 100, "served": 60, "remaining": 40, "departures": 30,
                 "arrivals": 0, "traffic_drop_pct": 0, "expected": 10},
  "kpis": {"dishes_to_launch": 4, "late": 0, "total_pieces": 12, "avoided_waste_mad": 13},
  "dishes": [{"dish_id": 1, "name": "Crêpes", "stock": 6, "low": 6, "high": 10, "level": 9,
              "to_cook": 3, "status": "go", "launch_before": "09:42", "decision": null, "…": "…"}]
}
```

`status` : `go` (à lancer avant `launch_before`), `late` (lancer maintenant), `wait` (stock suffisant),
`unavailable` (modèle indisponible : le chef décide).

## Menu, modèle, bilan

| Méthode | Chemin | Rôles | Rôle |
|---|---|---|---|
| POST | `/services/{id}/dishes` | D | ajouter un plat |
| PATCH / DELETE | `/dishes/{id}` | D | modifier / retirer |
| GET | `/ml/services/{id}/summary` | C D | métriques de tous les plats du service |
| GET | `/ml/dishes/{id}/report` | C D | test sur données passées : coûts, MAE, couverture, importances, points |
| POST | `/ml/train` | D | `{service_id?}` réentraîne |
| POST | `/ml/import-csv` | D | fichier `multipart` (5 Mo max), voir le format ci-dessous |
| GET | `/reports/summary` | D | bilan 28 jours |
| GET | `/reports/export.csv` | D | export CSV (séparateur `;`) |

Format de l'import :

```text
service;plat;clients_attendus;jour;meteo;saison;ramadan;groupes;pieces
Petit-déjeuner;Crêpes;42;1;0;1;0;0,3;33
```

Chaque ligne fausse est rapportée (`errors[{line, message}]`) ; un plat est réentraîné à partir de 30 lignes.

## Démo (`DEMO_MODE=true` seulement, sinon 404)

| Méthode | Chemin | Rôles | Rôle |
|---|---|---|---|
| POST | `/service-days/{id}/replay` | A C D | lance ou met en pause « Rejouer le service » |
| POST | `/demo/reset` | D | remet les services du jour du site à l'état de démo |

## Temps réel

`GET /ws/service/{service_day_id}?token=<access_token>&est=<establishment_id>` : messages
`{"type": "refresh", "reason": "signal", "toast": "…"}` à chaque signal, effectif, décision, stock ou
réentraînement. Fermeture 1008 si le jeton est invalide ou si le service appartient à un autre site.
