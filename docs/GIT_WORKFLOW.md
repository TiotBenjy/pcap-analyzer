# Workflow git et agents parallèles

Pas de `gh`, pas de pull requests : tout est local avec `git` et `scripts/wt.sh`.
Le dépôt distant GitHub sert à la sauvegarde des branches et à la CI.

## Conventions

- Branche : `<type>/<nom-court>` avec `type` dans `feat fix perf refactor test docs chore ci`,
  nom en minuscules, chiffres et tirets (points admis pour un numéro de version). Exemple :
  `feat/dns`, `fix/pcapng-multi-shb`, `chore/release-0.2.0`.
- Worktree : **même nom que la branche**, sous `.worktrees/` (ignoré par git) :
  `.worktrees/feat/dns`.
- Commits : Conventional Commits en anglais, impératif, ≤ 72 caractères au titre, corps si utile.
  Petits commits cohérents ; pas de commit « wip » fusionné (squasher avec `git rebase -i` n'est pas
  disponible en non-interactif : utiliser `git commit --fixup` + `git rebase --autosquash` avec
  `GIT_SEQUENCE_EDITOR=true`).
- Le checkout racine reste sur `main`, sans modification non commitée.

## Commandes `scripts/wt.sh`

```
scripts/wt.sh new <branche> [base=main]   # crée la branche + .worktrees/<branche>
scripts/wt.sh list                        # worktrees, branche, avance/retard sur main, état propre
scripts/wt.sh sync <branche>              # rebase de la branche sur main (dans son worktree)
scripts/wt.sh check <branche>             # ./x.sh check dans le worktree
scripts/wt.sh push <branche>              # git push -u origin <branche> (si un remote existe)
scripts/wt.sh merge <branche> [--push] [--cleanup] [--no-check] [--shots]
                                          # sync + check + merge --no-ff dans main
                                          # --push : pousse main, et la branche (sans --cleanup)
                                          # --cleanup : supprime worktree + branche + target de
                                          #   build (avec --push : aussi la branche distante)
                                          # --shots : ./x.sh shots all all après le gate, avant
                                          #   la fusion (un échec l'arrête)
scripts/wt.sh rm <branche> [--delete-branch]  # supprime le worktree et son target de build
```

`new` et `merge --cleanup` lancent aussi `./x.sh clean --auto` : suppression des targets orphelins
du cache, silencieuse s'il n'y a rien à supprimer (`NETSIFT_NO_AUTO_CLEAN=1` la désactive). Un échec
de ce nettoyage n'est qu'un avertissement : il ne fait jamais échouer la commande ni la fusion.

`merge` est sérialisé par un verrou (`.git/wt-merge.lock`) : deux fusions ne peuvent pas se croiser.

`merge` ne lance pas les captures par défaut (décision P6.2, 2026-12-10) : elles ajoutent 10 à 15 min à
chaque fusion, alors que la plupart des branches ne touchent ni l'UI ni la démo. Pour une branche qui les
touche, `--shots` lance `./x.sh shots all all` sur la branche rebasée, après le gate et avant la fusion ;
c'est l'équivalent, au moment de la fusion, de la règle « Remote et CI » ci-dessous.

## Gate local (`./x.sh check`)

Un seul script, `scripts/ct/check.sh`, lancé dans le conteneur par `./x.sh check` et `./x.ps1 check` :
les vérifications de la CI (`ci.yml`), dans l'ordre, arrêt à la première erreur.

- `cargo deny check` bloque comme le job `deny` de la CI (avis de sécurité, crates retirées, licences,
  `[bans]`, sources), par `scripts/ct/deny.sh`, que la CI lance aussi. Avant la vérification, le script
  rafraîchit l'index crates.io du cache (`cargo update --dry-run`, sans écrire `Cargo.lock`) : cargo-deny
  lit les crates retirées dans ce cache sans le revalider, et une crate retirée depuis le dernier
  rafraîchissement passerait en local alors que la CI, partie d'un cache vide, échoue.
  Un avis ou une crate retirée se traite comme en CI : mise à jour (`./x.sh cargo update -p <crate>`), sinon
  `ignore` justifié dans `deny.toml`. Hors ligne, le gate **échoue** avec une explication plutôt que de
  passer sur une base d'avis périmée (un gate vert doit vouloir dire que la CI passe) ;
  `NETSIFT_DENY_OFFLINE=1 ./x.sh check` vérifie alors sur les caches locaux, avec un avertissement qui donne
  la date de la base d'avis : à relancer en ligne avant de fusionner.
- Chaque étape UI (installation, eslint, tsc, Vitest) est bornée à 10 min (`timeout`, qui arrête aussi
  les workers de Vitest) : un blocage échoue avec un message au lieu de tenir le gate indéfiniment.
  Sur une machine très chargée : `NETSIFT_UI_TIMEOUT=<secondes>`. Le job `ui` de la CI est borné à 20 min.
- Ni le gate ni la CI ne lancent les captures (`shots`) : voir `merge --shots` et « Remote et CI ».
- La CI passe `shellcheck` sur `x.sh`, `docker/entrypoint.sh` et tous les scripts de `scripts/` ; le gate
  non (shellcheck n'est pas dans l'image) : `shellcheck -x <script>` sur l'hôte avant de pousser un script.
  Les actions tierces de `ci.yml` et `release.yml` sont épinglées par SHA (version en commentaire).

## Déroulé d'une vague parallèle (orchestrateur = session principale)

1. Lire la vague dans `docs/ROADMAP.md`, vérifier que les dépendances sont fusionnées.
2. Pour chaque tâche : `scripts/wt.sh new <branche>`, puis lancer un agent `implementer`
   **en arrière-plan** avec : chemin du worktree, branche, identifiant de tâche, spec à lire,
   critères d'acceptation. Tous les agents d'une vague partent dans le même message.
3. Marquer `[~]` dans `ROADMAP.md` (commit `docs(roadmap): start wave X` sur `main`).
4. À chaque fin d'agent : lancer `reviewer` (et `ui-reviewer` si UI) sur la branche.
   Points bloquants -> renvoyer à l'implementer (SendMessage) ; sinon fusionner.
5. Fusions **une par une** : `scripts/wt.sh merge <branche> --cleanup` (le rebase + gate
   absorbe les conflits ; en cas de conflit, l'orchestrateur le résout dans le worktree).
6. Cocher `[x]` dans `ROADMAP.md`, commit sur `main`. Pousser avec `scripts/wt.sh merge --push`
   ou, pour le seul commit de roadmap, lors de la fusion suivante.

## Éviter les conflits entre agents parallèles

- Une tâche = un périmètre de fichiers clair (une crate, un module d'analyseur, un dossier de vue).
- Règle (ADR-035) : ajouter un onglet ou un protocole, c'est **ajouter des fichiers**, plus au plus
  **une ligne triée** dans une liste d'assemblage. Ce qu'un nouvel onglet ou protocole crée :
  - `ui/src/views/<dossier>/<id>.view.ts` (entrée : barre latérale avec son `order`, route, `timeRange`,
    module chargé à la demande) et `<id>.i18n.ts` (libellé, carte de l'Overview, chaînes de la vue, types
    d'identifiants émis, mots identiques en français), puis ses composants dans le même dossier ;
  - `ui/tests/visual/views/<vue>.spec.ts` (captures et secrets de la vue, `defineShots`) ;
  - `crates/netsift-cli/src/demo/<vue>.rs` (trafic de démonstration, `rank` supérieur aux autres) ;
  - `crates/netsift-engine/tests/ingest/<proto>.rs` (équivalence fichier unique / chunks / shards) ou un
    binaire `crates/netsift-engine/tests/<proto>.rs` ;
  - `fuzz/examples/gen_corpus/<proto>.rs` (graines) et, pour une cible, `fuzz/fuzz_targets/<cible>.rs` ;
  - `crates/netsift-store-core/migrations/NN00_<proto>.sql` (aucune liste à éditer : `build.rs` les découvre) et
    `crates/netsift-store-<groupe>/src/<proto>.rs` (tables, requêtes, `WriteRecord` de ses lignes, `FINALIZER`
    de son étape de fin d'import s'il en a une, ADR-036) ; une migration qui enrichit un module existant (nouvelle
    analyse, colonnes remplies par l'analyseur) porte une ligne `-- reanalyze: <code>` et son libellé
    `views.reanalyze.features.<code>` (`ui/src/i18n/reanalyze.ts`, en et fr) : les sessions importées avant elle le
    signalent (ADR-069) ; un changement d'analyseur sans migration incrémente `ANALYSIS_GENERATION`
    (`netsift_store::reanalysis`) ;
  - `docs/specs/<onglet>.md`, `docs/perf/<sujet>.md` pour ses mesures.
- Points d'assemblage restants, une ligne triée chacun (sauf mention) :
  - `ui/src/views/registry.ts` : `export * as <id> from './<dossier>/<id>.view';` ;
  - `crates/netsift-cli/src/demo/mod.rs` : `showcases!` ;
  - `crates/netsift-engine/tests/ingest/main.rs` : `mod <proto>;` (aucun pour un binaire à part) ;
  - `fuzz/examples/gen_corpus/main.rs` : `protocols!` ;
  - `fuzz/Cargo.toml` : un bloc `[[bin]]` par cible, trié ; `docs/FUZZING.md` : une ligne du tableau des cibles ;
  - `docs/PERFORMANCE.md` (index de `docs/perf/`) et `docs/specs/README.md` : une ligne ;
  - routes de l'API (ADR-033) : un onglet vit dans la crate de vues de son groupe
    (`crates/netsift-api-<groupe>/`) : son module, plus une ligne `mod` et une ligne `.merge` triées dans le
    `lib.rs` du groupe ; un nouveau groupe ajoute une ligne triée dans `build` de `crates/netsift-api/src/lib.rs` ;
  - analyseurs (ADR-034) : un protocole vit dans la crate de son groupe (`crates/netsift-analyze-<groupe>/`) :
    son module, plus une ligne triée dans chacune des listes du groupe (`pub mod` de `lib.rs`, variante de
    l'enum `<Groupe>Record` de `record.rs`, champ de `<Groupe>Config` s'il a des réglages, et appel du
    `for_import` de ses réglages dans celui du groupe si ses bornes sont partagées entre shards) ; puis une ligne triée dans `builtin()` de
    `crates/netsift-analyze/src/registry.rs` et une dans les réexports de `crates/netsift-analyze/src/lib.rs`,
    et côté moteur un `mod` et un bras triés dans la fonction de son groupe (`<groupe>_row`) de
    `crates/netsift-engine/src/translate.rs`. Un nouveau groupe ajoute une variante de `Record`, un champ
    d'`AnalyzerConfig` (et sa ligne dans `for_import`), sa dépendance dans `crates/netsift-analyze/Cargo.toml`
    (et la feature `fuzzing` s'il a des entrées de fuzz) et le `Cargo.toml` du workspace, une fonction
    `<groupe>_row` et son bras dans `to_store` ;
  - store (ADR-036) : `pub mod <proto>;` dans le `lib.rs` de `crates/netsift-store-<groupe>/` ; une ligne
    `pub use netsift_store_<groupe>::<proto>;` dans `crates/netsift-store/src/lib.rs` (une par module, ordre de
    rustfmt) ; une variante dans `store_records!` (`crates/netsift-store/src/records.rs`, zone triée des
    analyseurs) ; un nouveau groupe ajoute aussi sa dépendance dans les `Cargo.toml` ;
  - étapes de fin d'import (`crates/netsift-store/src/finalize.rs`, `SESSION_FINALIZERS`, ADR-014, ADR-036) :
    une ligne `crate::<proto>::FINALIZER` par analyseur, **dans l'ordre d'exécution** (après les étapes citées
    dans `after`, sinon à la fin), jamais triée alphabétiquement ;
  - `docs/DECISIONS.md` : un ADR à la fin, numéro réservé par l'orchestrateur.
- Résoudre un conflit sur un point d'assemblage : **garder les deux lignes**, chacune à sa place triée
  (à la fin pour les étapes de fin d'import), puis relancer le gate. Aucun autre arbitrage. Deux ADR ajoutés
  à la fin de `docs/DECISIONS.md` par deux branches : garder les deux, **dans l'ordre de leurs numéros**
  (réservés par l'orchestrateur), même si la branche du plus grand a fusionné la première.
- Numéros réservés : plages de migrations par centaine (`0001-0099` au cœur ; le propriétaire d'une plage
  est le nom de sa première migration `NN00_<nom>.sql`, les suivantes s'appellent `<nom>_<quoi>`, test
  `ranges_have_one_owner`), rangs de démo, ordre de la barre latérale (pas de dix) et numéros d'ADR : quand
  deux tâches parallèles en ont besoin, l'orchestrateur les attribue dans les consignes. Deux branches qui
  prennent la même plage échouent au gate de la seconde fusion, qui renumérote ; de même pour un `order` de
  la barre latérale ou un chemin déjà pris, une vue nommée comme une clé i18n hors vue (`session`,
  `settings`...) et un type d'identifiant ou une clé de détail déjà déclarés : l'assemblage lève une erreur
  (`navItems`, `collectTexts`, tests de `ui/src/views/registry.test.ts`). Un rang de démo égal n'échoue pas
  (départage par nom) mais ne fixe pas l'ordre voulu.
- Personne ne modifie `docs/ROADMAP.md` hors orchestrateur.
- Les types ts-rs générés sont regénérés après rebase (`./x.sh cargo test --workspace --lib export_bindings`).

## Conteneurs et parallélisme

Chaque worktree a son propre répertoire `target` dans le volume de cache (`/cache/target/<slug>`,
3 à 7 Go) ; le registre cargo et `sccache` sont partagés, donc les dépendances ne sont compilées
qu'une fois. x.sh écrit dans chaque target un marqueur `.origin` (chemin hôte, dernière
utilisation) : `wt.sh rm` / `merge --cleanup` suppriment le target du worktree retiré, et
`./x.sh clean` ceux dont le chemin a disparu (clones jetables, worktrees supprimés à la main).
`./x.sh dev` dans un worktree utilise des ports dérivés du nom si `NETSIFT_UI_PORT` n'est pas fixé
(voir skill `dev-env`). `./x.sh shots` n'expose aucun port et peut tourner en parallèle.

### Pièges connus

- `./x.sh -C <worktree> check` exécute le `x.sh` **de la racine** (celui qu'on appelle) sur le worktree monté :
  les scripts lancés dans le conteneur (`scripts/ct/*.sh`, dont le gate `check.sh`) sont ceux du worktree, mais
  pas `x.sh` lui-même. Une branche qui modifie `x.sh` (ou la façon dont il lance le gate) le teste avec
  `.worktrees/<branche>/x.sh check`.
- UI : passer `t` (fonction de traduction) en paramètre d'un helper peut faire échouer `tsc` (« Type instantiation
  is excessively deep », typage des clés i18n) ; passer plutôt les libellés déjà traduits.
- Le scratchpad d'une session est partagé par l'orchestrateur et tous ses agents : chaque agent préfixe ses
  fichiers par sa tâche (`<tâche>-check.log`, jamais `check.log`), sinon deux agents écrivent le même journal.

## Remote et CI

- `git remote add origin <url>` est fait par l'utilisateur. Sans remote, `push` est ignoré proprement.
- Le push d'une branche déclenche `ci.yml` ; le push d'un tag `vX.Y.Z` (par `scripts/release.sh`
  uniquement) déclenche `release.yml`. Pas de `gh` : suivi par `scripts/release-status.sh` (API
  publique GitHub) ou l'onglet Actions.
- La CI ne lance pas les captures visuelles (trop longues, décision de l'utilisateur du 2026-12-06), et
  le gate `./x.sh check` non plus. Avant de pousser `main` (`wt.sh merge --push`) une branche qui touche
  l'UI, la démo (`crates/netsift-cli/src/demo/`) ou les fixtures qu'elle utilise, lancer
  `./x.sh -C <worktree> shots all all` sur la branche rebasée (ou fusionner avec `--shots`) : la démo est
  partagée par les captures de toutes les vues, une branche peut donc casser celles d'une autre vue.

## Publier une version

Une version se publie **uniquement** par `scripts/release.sh X.Y.Z`, après accord explicite de
l'utilisateur pour ce numéro. Jamais de tag poussé à la main. Décision : ADR-011.

### Principe

- Version unique : `[workspace.package] version` de `Cargo.toml`. Tauri la lit (pas de `version`
  dans `tauri.conf.json`), l'API la renvoie (`/api/v1/health`, affichée dans Settings),
  `ui/package.json` et `ui/package-lock.json` en sont des copies synchronisées par le script.
  `scripts/check-version.sh [vX.Y.Z]` vérifie la concordance (gate `./x.sh check`, `ci.yml`,
  premier job de `release.yml` avec le tag).
- SemVer : `vX.Y.Z` donne une release, `vX.Y.Z-beta.1` (tout suffixe) une prerelease GitHub.
  **Limite des prereleases sous Linux** : Debian compare `0.2.0-beta.1` comme supérieur à `0.2.0`
  (le `.deb` de la beta ne sera pas remplacé par la version finale) et le `.rpm` garde le `-` dans
  sa version. Éviter les prereleases tant que ce n'est pas réglé (conversion `~` pour deb/rpm), ou
  accepter cette limite en connaissance de cause.
- Notes de release et `CHANGELOG.md` : générés par git-cliff (`cliff.toml`) à partir des messages
  Conventional Commits, groupés en Fonctionnalités, Corrections, Performances, Documentation,
  Build/CI, Tests, Autres. Les fusions `merge(...)`, `docs(roadmap)` et `chore(release)` sont exclues.
  Un message de commit soigné est donc une ligne de notes de version. Première version (aucun tag
  précédent, `v0.1.0`) : seuls les groupes Fonctionnalités et Performances sont détaillés, le reste de
  l'historique de développement est résumé en une phrase et les marqueurs de rupture (interfaces
  internes figées pendant le développement) ne sont pas affichés.
- Titre de release (facultatif, recommandé) : un résumé court, `scripts/release.sh X.Y.Z --title "…"`.
  Il est écrit dans le message du tag annoté (ligne 1 `NetSift vX.Y.Z`, ligne vide, ligne 3 le titre)
  et `release.yml` en fait le nom de la release GitHub : `NetSift vX.Y.Z — titre` (sans titre :
  `NetSift vX.Y.Z`). L'application affiche ce titre dans le bandeau de mise à jour et dans
  « Paramètres > À propos », à la place d'un extrait des notes, qui restent derrière « Notes de
  version » (ADR-028). Une ligne, 80 caractères au plus, sans caractère de contrôle, invisible
  (espace sans chasse, BOM...) ni de mise en forme bidirectionnelle ; écrit pour l'utilisateur (ce qui change pour lui), dans la langue des notes.
- Licences tierces : la liste embarquée (« À propos », `THIRD_PARTY_LICENSES` des bundles) est
  vérifiée par le gate ; elle est donc à jour sur `main` au moment de la release (`docs/LICENSES.md`).

### Déroulé (`scripts/release.sh X.Y.Z [--title "…"]`, sur l'hôte, depuis le checkout racine)

Préconditions vérifiées avant toute modification : titre valide s'il est donné ; checkout racine sur `main`, propre ;
`git fetch origin` fait et `main` égal à `origin/main` ; `X.Y.Z` SemVer, supérieur ou égal à la
version actuelle ; tag `vX.Y.Z` absent en local et sur `origin` ; branche `chore/release-X.Y.Z` absente.

`X.Y.Z` égal à la version actuelle publie la version déjà en place : c'est le cas de la première
release, `0.1.0` étant la version du workspace depuis le début. Aucun fichier de version n'est alors
modifié ; la branche de release ne contient que `CHANGELOG.md`.

1. `scripts/wt.sh new chore/release-X.Y.Z`.
2. Dans ce worktree, si la version change (`apply_version`) : version de `Cargo.toml`,
   `./x.sh cargo update --workspace` (Cargo.lock, crates internes seulement), `cargo metadata` sur
   `fuzz/Cargo.toml` (son `Cargo.lock` suit la version des crates `netsift-*`, vérifié en `--locked`
   par le gate), `./x.sh npm version X.Y.Z --no-git-tag-version`. Dans tous les cas :
   `scripts/check-version.sh vX.Y.Z`, puis `./x.sh cliff --tag vX.Y.Z --output CHANGELOG.md`.
   Commit `chore(release): vX.Y.Z` (ligne `Co-Authored-By` : variable `RELEASE_COAUTHOR`).
3. `scripts/wt.sh merge chore/release-X.Y.Z --push --cleanup` : rebase, **gate complet**, fusion
   `--no-ff` et push de `main`, puis suppression du worktree, de la branche locale et de la branche
   distante. C'est le seul chemin qui pousse `main`, comme pour toute branche.
4. Tag annoté `vX.Y.Z` sur le HEAD de `main` (le commit de fusion), message `NetSift vX.Y.Z`
   suivi du titre (`git tag -a --cleanup=whitespace vX.Y.Z -m "NetSift vX.Y.Z" -m "titre"`), puis
   `git push origin vX.Y.Z`. Ce push déclenche `release.yml`.
5. Affichage des URL (page Actions du workflow, page de la release) et de la commande de suivi.

Option `--dry-run` : préconditions, plan exact (version modifiée ou déjà en place, fichiers touchés,
`CHANGELOG.md` créé ou régénéré, fusion, tag, titre et nom de la release) et notes de la release (git-cliff). Aucune écriture dans le dépôt (seules les références distantes sont rafraîchies par le
fetch). Il n'y a pas de mode « sans push » : pour tester le script de bout en bout, utiliser un clone
jetable dont `origin` est un dépôt bare local. `scripts/tests/release.sh` (gate et `ci.yml`) teste
`apply_version` sur un dépôt temporaire : `Cargo.lock`, `fuzz/Cargo.lock` et le lockfile de l'UI
suivent la nouvelle version, et rien d'autre ne change ; il teste aussi la validation du titre, le
message du tag et le nom de la release relu comme dans `release.yml`.

En cas d'échec avant la fusion (étape 3), rien n'est poussé et le script supprime lui-même le worktree
et la branche de release. Après la fusion locale (échec du push de `main` ou du tag), il affiche les
commandes pour annuler la fusion locale ou pour terminer (tag, avec le titre donné). Rien n'est interactif (utilisable par
un agent).

Relance après un échec partiel : si `main` contient déjà la release (fusion
`merge(chore/release-X.Y.Z)` ou commit `chore(release): vX.Y.Z`), le script refuse de fusionner une
seconde fois et affiche les commandes de création et de push du tag (avec le titre passé à cette
relance) ; si le tag existe en local
seulement (aussi avec `--dry-run`), il affiche son commit, dit s'il est la fusion de la release sur `main` (sinon
un avertissement : autre commit, hors de `main`, release non fusionnée), demande de le vérifier
(`git show --stat vX.Y.Z`) et ne donne `git push origin vX.Y.Z` qu'ensuite, avec la commande pour le supprimer ;
s'il existe sur `origin`, la version est publiée et le script refuse. Dernier garde-fou : une branche de release sans aucun changement (`CHANGELOG.md`
identique) n'est jamais commitée. Suivi dans tous les cas : `scripts/release-status.sh vX.Y.Z --wait`.

### Ce que fait la CI (`release.yml`)

1. `version` : le tag désigne un commit de `main`, `scripts/check-version.sh vX.Y.Z` ; calcule
   « prerelease » (suffixe SemVer).
2. `create` : nom de la release lu dans le message du tag annoté (`scripts/ci/release-name.sh`,
   après `git fetch` de l'objet tag, qu'`actions/checkout` remplace par une référence légère) ;
   notes git-cliff de la plage tag précédent -> tag courant, plus les mentions d'installation
   (`.github/release-notes-footer.md`) ; crée la release **en brouillon**. Un titre absent ou
   invalide (tag créé à la main) donne le nom `NetSift vX.Y.Z` et un avertissement, jamais un échec.
3. `bundle` (en parallèle) : Linux x86_64 (`.AppImage`, `.deb`, `.rpm`, Ubuntu 22.04),
   Windows x86_64 (`-setup.exe` NSIS, `.msi`), macOS universel (`.dmg`, Apple Silicon + Intel).
   Noms produits par Tauri, avec version et architecture ; le job échoue si un nom ne contient pas
   la version. Artefacts du workflow conservés 14 jours.
4. `publish` : télécharge tous les bundles, calcule `SHA256SUMS.txt`, les joint au brouillon puis
   le publie (prerelease selon le tag, « latest » sinon). Si un bundle échoue, `publish` ne tourne
   pas : le brouillon reste sans fichiers.

Bundle en échec :

- échec passager (runner, réseau) : « Re-run failed jobs » relance le même commit ; `publish` termine
  la release ;
- échec qui demande une correction de code : relancer ne sert à rien (même commit). **Recommandé :**
  corriger sur une branche, fusionner, puis publier `X.Y.Z+1` avec `scripts/release.sh`, et supprimer
  le brouillon `vX.Y.Z` dans l'interface GitHub (le tag reste, sans release). Supprimer le tag distant
  pour réutiliser `X.Y.Z` réécrirait un historique publié : à éviter.

Changer le titre après coup (release publiée, ou publiée sans titre comme `v0.1.0` et `v0.1.1`) :
page de la release sur GitHub, « Edit release », champ du nom : `NetSift vX.Y.Z — nouveau titre`,
puis « Update release ». Rien d'autre ne change (fichiers, notes, tag) ; ne jamais recréer le tag.
L'application lit le nom à chaque vérification : elle affiche ce qui suit la version
(séparateur `—`, `–`, `-`, `:` ou `|`), le nom entier s'il ne commence pas par `NetSift vX.Y.Z`,
et rien pour le nom par défaut. Le message du tag garde l'ancien titre (ou aucun) : seul le nom de la
release compte pour l'application.

Lancement manuel (`workflow_dispatch`) sans tag : bundles en artefacts du workflow, aucune release.

Bundles **non signés** (aucun secret) : avertissement SmartScreen sous Windows, Gatekeeper sous
macOS (signature ad hoc, sans notarisation). Les notes de release expliquent comment passer outre.

### Suivi

```
scripts/release-status.sh vX.Y.Z           # état du run, des jobs, de la release et des fichiers
scripts/release-status.sh vX.Y.Z --wait    # interroge toutes les 60 s jusqu'à la fin (90 min max)
```

Code de sortie non nul si le run n'a pas réussi, si la release n'est pas publiée ou s'il manque un
fichier attendu (`.AppImage`, `.deb`, `.rpm`, `.exe`, `.msi`, `.dmg`, `SHA256SUMS.txt`). Une
prerelease n'a pas de `.msi` (WiX n'accepte que des versions numériques) : il n'est pas attendu.
