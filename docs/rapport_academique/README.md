# Rapport de projet de fin de module (LaTeX)

Ce dossier contient les sources LaTeX du rapport « Conception et développement d'une plateforme
intelligente d'investigation et d'analyse automatisée des incidents de cybersécurité basée sur un
agent IA et une architecture RAG, intégrée à Wazuh SIEM », réalisé dans le cadre du module
d'intelligence artificielle appliquée à la cybersécurité, ainsi que le PDF compilé
(`rapport_academique.pdf`, 77 pages, cinq chapitres).

Le rapport décrit l'état du dépôt sur la branche `claude/claude-code-identification-f35zxd`. Le
code source sert de référence ; les écarts constatés avec la documentation sont signalés dans le
texte (section 5.3).

La version longue (192 pages, format mémoire de PFE, avec annexes A à I) reste disponible dans
l'historique Git, au commit `e059baa`.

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

Sur Overleaf, importez le dossier entier, choisissez le compilateur pdfLaTeX et Biber comme outil
de bibliographie.

À la fin de la compilation, biblatex peut encore afficher « Please rerun LaTeX » ; le PDF produit
ne contient aucune référence non résolue.

## Ce que l'étudiant doit compléter

Les champs à renseigner apparaissent en **rouge** dans le PDF sous la forme
`[INFORMATION À COMPLÉTER]`.

1. **`informations.tex`** : intitulé exact du module, année universitaire, nom de l'étudiant,
   enseignant responsable du module, et université de rattachement (l'établissement, ENSA Béni
   Mellal, et la filière sont repris du README du dépôt).
2. **`templates/page_de_garde.tex`** : logo de l'établissement (emplacement réservé).
3. **Chapitre 5** : caractéristiques matérielles du PC hôte et de la VM Wazuh, qui n'ont pas pu être
   relevées.

Deux autres marqueurs signalent les points non vérifiés : `[FONCTIONNALITÉ À CONFIRMER]` (en orange)
et `[RÉSULTAT À VALIDER]` (en violet). Ils ne doivent être retirés qu'après vérification.

## Organisation

| Élément | Contenu |
|---|---|
| `rapport_academique.tex` | document principal : ordre des chapitres |
| `preambule.tex` | paquets, couleurs, encadrés, styles TikZ et listings, bibliographie |
| `informations.tex` | champs de la page de garde |
| `templates/page_de_garde.tex` | mise en page de la page de garde |
| `chapters/00_pages_preliminaires.tex` | résumé, abstract, table des matières, liste des figures, abréviations |
| `chapters/01_introduction_generale.tex` | introduction générale |
| `chapters/02_etat_de_lart.tex` | chapitre 1 : état de l'art et fondements théoriques |
| `chapters/03_analyse_conception.tex` | chapitre 2 : analyse des besoins et conception |
| `chapters/04_realisation.tex` | chapitre 3 : chaîne automatique, agent et base de connaissances RAG |
| `chapters/05_securite_interface.tex` | chapitre 4 : sécurité, gouvernance et interface |
| `chapters/06_evaluation_discussion.tex` | chapitre 5 : expérimentation, évaluation et discussion |
| `chapters/07_conclusion_generale.tex` | conclusion générale |
| `chapters/annexe_deploiement.tex` | annexe A : installation et déploiement |
| `figures/architecture/`, `rag/`, `workflow/` | diagrammes TikZ, inclus avec `\input` |
| `figures/screenshots/` | captures d'écran réelles de l'application (non retouchées ; toutes ne sont pas utilisées dans la version courte) |
| `bibliography/references.bib` | références (biblatex, style IEEE) |
| `bibliography/bibliographie.tex` | impression de la bibliographie (références citées uniquement) |

## Modifier le document

- **Texte** : modifiez le fichier du chapitre concerné. Les macros `\code{}` et `\fichier{}`
  composent les identifiants et les chemins ; les encadrés `encadre` et `attention` prennent leur
  titre sous la forme `\begin{attention}[title={…}]`.
- **Référence bibliographique** : ajoutez l'entrée dans `references.bib`, puis citez-la avec
  `\autocite{clé}`. Seules les références citées apparaissent dans la bibliographie.
- **Figure TikZ** : créez un fichier dans le sous-dossier de `figures/` et incluez-le dans un
  environnement `figure` avec `\input{figures/…}`.
- **Capture d'écran** : déposez l'image dans `figures/screenshots/` et utilisez la macro `\ecran`
  définie en tête du chapitre 4 (`05_securite_interface.tex`).

## Règles suivies

- Aucune fonctionnalité, aucun résultat et aucune capture n'ont été inventés. Les résultats cités
  proviennent des fichiers d'évaluation du dépôt (`docs/rag_eval.json`, sorties de
  `evaluation.run_eval`) ou d'exécutions réalisées pendant la rédaction (pytest, Vitest).
- Aucun secret n'est reproduit : les variables sensibles de `.env` sont citées sans leur valeur.
- Les références bibliographiques sont des publications, normes et documentations réelles.
