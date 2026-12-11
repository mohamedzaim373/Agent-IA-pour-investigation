# Mémoire de PFE (LaTeX)

Ce dossier contient les sources LaTeX du mémoire « Conception et développement d'une plateforme
intelligente d'investigation et d'analyse automatisée des incidents de cybersécurité basée sur un
agent IA et une architecture RAG, intégrée à Wazuh SIEM », ainsi que le PDF compilé
(`rapport_academique.pdf`).

Le mémoire décrit l'état du dépôt sur la branche `claude/claude-code-identification-f35zxd`. Le
code source sert de référence ; les écarts constatés avec la documentation sont signalés dans le
texte (section 10.13).

## Compiler le PDF

Il faut une distribution TeX Live récente (2022 ou plus), avec `biber` et `latexmk`. Sous
Debian ou Ubuntu :

```bash
sudo apt install texlive-latex-extra texlive-lang-french texlive-pictures \
                 texlive-science texlive-bibtex-extra biber latexmk
```

Puis, dans ce dossier :

```bash
make            # équivaut à : latexmk -pdf rapport_academique.tex
make clean      # supprime les fichiers intermédiaires (le PDF est conservé)
```

La compilation complète (pdflatex, biber, puis pdflatex jusqu'à stabilisation) prend environ une
minute. Sur Overleaf, importez le dossier entier, choisissez le compilateur pdfLaTeX et Biber
comme outil de bibliographie.

À la fin de la compilation, biblatex peut afficher « Please rerun LaTeX » : c'est un effet connu de
l'option `defernumbers`, qui numérote les références dans l'ordre des rubriques de la
bibliographie. Le PDF produit ne contient aucune référence non résolue.

## Ce que l'étudiant doit compléter

Les champs à renseigner apparaissent en **rouge** dans le PDF sous la forme
`[INFORMATION À COMPLÉTER]`.

1. **`informations.tex`** : année universitaire, nom de l'étudiant, encadrants, organisme
   d'accueil, date de soutenance, jury. L'établissement (ENSA Béni Mellal) et la filière sont repris
   du README du dépôt ; l'université de rattachement est à vérifier.
2. **`chapters/00_pages_preliminaires.tex`** : dédicaces et remerciements (textes personnels laissés
   à l'étudiant).
3. **Chapitre 8** : caractéristiques matérielles du PC hôte et de la VM Wazuh, qui n'ont pas pu être
   relevées.

Deux autres marqueurs signalent les points non vérifiés : `[FONCTIONNALITÉ À CONFIRMER]` (en orange)
et `[RÉSULTAT À VALIDER]` (en violet). Ils ne doivent être retirés qu'après vérification.

## Organisation

| Élément | Contenu |
|---|---|
| `rapport_academique.tex` | document principal : ordre des parties et des chapitres |
| `preambule.tex` | paquets, couleurs, encadrés, styles TikZ et listings, bibliographie |
| `informations.tex` | champs de la page de garde |
| `templates/page_de_garde.tex` | mise en page de la page de garde |
| `chapters/00_pages_preliminaires.tex` | dédicaces, remerciements, résumé, abstract, listes, abréviations, table des matières |
| `chapters/01_introduction_generale.tex` | introduction générale |
| `chapters/02_etat_de_lart.tex` à `11_discussion_perspectives.tex` | chapitres 1 à 10 |
| `chapters/12_conclusion_generale.tex` | conclusion générale |
| `annexes/annexes.tex` | annexes A à I |
| `annexes/exemple_rapport_S1.md` | rapport d'investigation complet produit par l'agent (annexe E) |
| `figures/architecture/`, `uml/`, `rag/`, `workflow/` | diagrammes TikZ, inclus avec `\input` |
| `figures/screenshots/` | captures d'écran réelles de l'application (non retouchées) |
| `bibliography/references.bib` | références (biblatex, style IEEE), classées par mot-clé |
| `bibliography/bibliographie.tex` | impression de la bibliographie en 13 rubriques |

La correspondance entre les fichiers et les chapitres est la suivante : le fichier `0n` contient le
chapitre `n−1` (par exemple, `06_base_connaissances_rag.tex` contient le chapitre 5).

## Modifier le document

- **Texte** : modifiez le fichier du chapitre concerné. Les macros `\code{}` et `\fichier{}`
  composent les identifiants et les chemins ; les encadrés `encadre` et `attention` prennent leur
  titre sous la forme `\begin{attention}[title={…}]`.
- **Référence bibliographique** : ajoutez l'entrée dans `references.bib` avec **un seul** mot-clé de
  rubrique (`articles`, `ieeeacm`, `rag`, `agents`, `normes`, `wazuh`, `langgraph`, `qdrant`,
  `keycloak`, `mitre`, `nist`, `owasp` ou `autres`), puis citez-la avec `\autocite{clé}`.
- **Figure TikZ** : créez un fichier dans le sous-dossier de `figures/` et incluez-le dans un
  environnement `figure` avec `\input{figures/…}`.
- **Capture d'écran** : déposez l'image dans `figures/screenshots/` et utilisez la macro `\ecran`
  définie en tête du chapitre 7.

## Choix de format

Le mémoire a été demandé au format LaTeX. Les chapitres sont donc des fichiers `.tex` indépendants,
assemblés par `rapport_academique.tex`, et non des fichiers Markdown. Les diagrammes sont réalisés
en TikZ et compilés avec le document, ce qui les rend reproductibles sans outil externe.

## Règles suivies

- Aucune fonctionnalité, aucun résultat et aucune capture n'ont été inventés. Les résultats cités
  proviennent des fichiers d'évaluation du dépôt (`docs/rag_eval.json`, sorties de
  `evaluation.run_eval`) ou d'exécutions réalisées pendant la rédaction (pytest, Vitest, rapport S1).
- Aucun secret n'est reproduit : les variables sensibles de `.env` sont citées sans leur valeur.
- Les références bibliographiques sont des publications, normes et documentations réelles.
