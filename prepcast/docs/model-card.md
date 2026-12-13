# Fiche du modèle PrepCast

> **Historique simulé.** Les modèles livrés sont entraînés sur 180 jours générés par programme, pas sur
> des consommations réelles. C'est une preuve de concept (TRL 3) : les chiffres montrent que la méthode
> fonctionne sur des données plausibles, pas ce qu'elle rapportera dans un établissement donné.

## Usage prévu

Conseiller la cuisine, à la dernière fournée d'un service, sur la quantité à préparer pour chaque plat
actif. Le chef garde la décision : il valide ou corrige. Hors usage : prévoir à plusieurs jours, fixer
des achats, évaluer le personnel.

## Données

- **Simulées** (`app/ml/synthetic.py`), une série par (segment, service, plat), graine fixe. Portage
  exact du générateur de la plateforme de démonstration.
  - 180 jours ; jour de semaine = jour % 7 ; météo 62 % soleil, 23 % nuageux, 15 % pluie ;
  - saison basse (jours 0-59), moyenne (60-119), haute (120-179) ; Ramadan jours 95-123 ;
  - part de groupes U(0 ; 0,6) à l'hôtel, U(0 ; 0,3) ailleurs ; 3 à 60 clients attendus ;
  - taux réel = part du plat × effets (week-end ×1,06, météo selon le segment, saison ±4 %,
    Ramadan, groupes à l'hôtel) ; pièces = arrondi(clients × taux × exp(0,1 × N(0,1))).
- **Importées** : CSV de la direction ; remplacent le simulé pour un plat dès 30 lignes valides.
- **Aucune donnée personnelle** : des totaux par service, jamais de client identifiable.

## Variables (dans cet ordre)

`expected_clients`, `weekend`, `weather` (0 soleil, 1 nuageux, 2 pluie), `season` (0 à 2), `ramadan`,
`group_share`. Cible : pièces consommées **par client restant**.

## Modèle

Par plat, `HistGradientBoostingRegressor(loss="quantile")` de scikit-learn, `max_iter=200`,
`learning_rate=0.08`, `max_depth=3`, `min_samples_leaf=8`, `random_state=42` :

- quantile 0,10 → bas de la fourchette ; quantile 0,90 → haut ;
- quantile q* = Cr / (Cr + Cs) → niveau retenu (0,667 avec Cr = 6 DH, Cs = 3 DH) ;
- quantile 0,50 → uniquement pour la MAE du test.

Décision : fourchette = [⌊q10 × attendus⌋ ; ⌈q90 × attendus⌉], niveau = ⌈q* × attendus⌉ borné à la
fourchette, à préparer = niveau − stock. C'est la règle du vendeur de journaux : préparer jusqu'au point
où une pièce de plus coûte autant en restes qu'elle évite en ruptures.

## Évaluation (test sur données passées)

Découpage temporel : 80 % des jours pour l'entraînement, les 20 % les plus récents (36 jours) pour le
test. Référence : la **méthode du chef simulée**, ⌈taux moyen × 1,10 × attendus × (1 + écart)⌉, où
l'écart représente un signal non transmis (35 % des jours : +U(0 ; 0,6) ou −U(0 ; 0,4)).

Crêpes, Riad Hôtel Atlas, petit-déjeuner :

| Mesure | Modèle | Chef |
|---|---|---|
| Coût des écarts (Cs × restes + Cr × ruptures) | 351 DH | 420 DH (−16 %) |
| Erreur moyenne (MAE, pièces) | 2,5 | 2,8 |
| Couverture de la fourchette 10-90 % | 75 % | – |
| Restes / ruptures (pièces) | 57 / 30 | 94 / 23 |

La page Modèle IA donne ces mesures pour chaque plat, avec l'importance des variables (permutation sur
le modèle q*, perte « pinball »).

Scénario de démo vérifié par `tests/test_demo_scenario.py` : signal actif, 10 clients attendus →
crêpes 6 à 10, niveau 9, stock 6 → **3 pièces** ; signal annulé, 40 attendus → 27 à 36, niveau 34 →
**28 pièces**.

## Limites

- Données simulées : effets choisis à la main, bruit modéré ; la réalité sera plus irrégulière.
- Couverture mesurée (75 %) un peu sous la cible de 80 % : la fourchette est indicative.
- Petits effectifs (moins de 5 clients) : l'arrondi pèse lourd, le chef doit trancher.
- Un modèle par plat : pas de report entre plats (si les crêpes manquent, les clients prennent autre
  chose) ; pas de météo heure par heure.
- À réentraîner quand le menu, les portions ou la clientèle changent ; importer au moins 30 services
  réels par plat avant de se fier aux chiffres.
