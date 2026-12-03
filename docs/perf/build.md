# Performance : temps de compilation

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Découpage de l'API en crates (P5.21, 2026-11-30, `refactor/api-split`)

Contexte : ADR-033. Avant le découpage, `netsift-api` (environ 28 000 lignes dont 12 000 de tests) était
une seule unité de compilation : toute modification d'une vue la recompilait en entier, tests compris.

Protocole, identique des deux côtés, dans le même worktree et le même dossier `target` (conteneur,
22 cœurs, Intel Core Ultra 7 155H, profil `dev`) :

- « avant » : `main` en 5a39f6b ; « après » : la branche rebasée sur ce `main` ;
- préchauffage : `cargo build -p netsift-api --lib` et la compilation des tests de la vue, non comptés ;
- modification d'une vue : ajout d'une fonction privée dans `arp.rs` (`crates/netsift-api/src/` avant,
  `crates/netsift-api-local/src/` après), différente à chaque passe, puis compilation incrémentale ;
- temps donné par cargo (`Finished … in`), sans le démarrage du conteneur (environ 1,5 s) ; deux passes,
  écart inférieur à 0,3 s ;
- gate : `./x.sh check` complet après la même modification (fmt, clippy, tests Rust, export des types,
  lint et tests UI, licences), durée murale.

| Mesure (après modification d'une vue) | Avant | Après | Gain |
|---|---|---|---|
| `cargo build -p netsift-api --lib` | 5,6 à 5,8 s | 1,8 s | x 3 |
| compilation des tests de la vue (`cargo test -p <crate> --lib --no-run`) | 9,1 à 9,4 s (`netsift-api`) | 1,9 à 2,0 s (`netsift-api-local`) | x 4,8 |
| `./x.sh check` | 274 s | 196 s | - 28 % |

- Le gain du gate est moindre que celui des compilations : il recompile toujours `netsift-api` et ses
  dépendants pour clippy et les tests, et une part fixe ne dépend pas de l'API (tests UI environ 70 s,
  tests Rust environ 25 s, licences).
- Rapports `cargo --timings` pris avant le découpage pendant la tâche (2026-11-23, non commités) :
  recompilation complète de la seule `netsift-api` 41,0 s avec une concurrence maximale de 1, soit un
  seul cœur occupé ; le découpage répartit ce travail sur 8 crates compilables en parallèle.
- Non mesuré : build propre complet du workspace (dominé par les dépendances tierces, mises en cache par
  sccache), recompilation après une modification du socle (`netsift-api-core`, qui recompile toutes les
  crates de vues).

## Découpage des analyseurs en crates (P5.23, 2026-12-02, `refactor/analyze-split`)

Contexte : ADR-034. Avant le découpage, `netsift-analyze` (environ 23 000 lignes dont 5 500 de tests) était
une seule unité de compilation : modifier un analyseur recompilait tous les autres, tests compris.

Protocole (même machine, conteneur, profil `dev`) :

- « avant » : worktree détaché sur `main` en e582d8a ; « après » : la branche rebasée sur e582d8a (rebasée ensuite
  sur 2b743b8 et au-delà, sans changement des crates compilées par ces mesures) ;
  chacun son dossier `target`, préchauffé (`cargo build -p netsift-engine --lib`, compilation des tests de
  la crate de l'analyseur, clippy et tests du workspace), non compté ;
- modification d'un analyseur : ajout d'une fonction privée dans `arp.rs` (`crates/netsift-analyze/src/`
  avant, `crates/netsift-analyze-local/src/` après), différente à chaque passe ;
- temps donnés par cargo (`Finished … in`), sans le démarrage du conteneur ; deux passes ;
- **machine chargée** : six agents travaillaient en parallèle dans le même conteneur (charge moyenne de 35
  à 100 sur 22 cœurs pendant les mesures). Les compilations incrémentales, courtes, restent comparables ;
  les durées murales longues ne le sont pas (voir plus bas).

| Mesure (après modification d'ARP) | Avant | Après | Gain |
|---|---|---|---|
| `cargo build -p netsift-engine --lib` | 4,9 à 8,0 s | 1,8 à 1,9 s | x 3 à 4 |
| compilation des tests de l'analyseur (`cargo test -p <crate> --lib --no-run`) | 5,1 à 5,3 s (`netsift-analyze`) | 1,1 à 1,3 s (`netsift-analyze-local`) | x 4,5 |
| `cargo clippy --workspace --all-targets --all-features` (durée murale) | 21,8 à 34,7 s | 10,9 à 11,8 s | x 2 à 3 |
| `cargo nextest run --workspace` (durée murale) | 63 à 86 s | 58 à 89 s | non mesurable |
| `./x.sh check` (durée murale) | 768 s (échec d'un test UI sous la charge) | 366 à 655 s | non mesurable |

- Les deux dernières lignes sont dominées par l'exécution des tests (Rust, puis UI : 450 s de Vitest
  pendant une passe « avant ») et suivent la charge de la machine, pas le découpage ; passes alternées
  avant / après pour clippy et nextest. Sur une machine au repos, le gain attendu du gate est celui de
  clippy et des compilations de tests, quelques dizaines de secondes, comme pour P5.21.
- Le test UI en échec dans la passe « avant » (`main`, hors de cette branche) attend un rendu dans un
  délai que la charge dépassait ; il passe dans la première passe « avant » et dans les passes « après ».
- Non mesuré : recompilation après une modification du socle (`netsift-analyze-core`, qui recompile tous
  les groupes), coût à l'exécution de `lift` (une conversion `From` et un appel indirect par
  enregistrement, ADR-034).

## Découpage du store en crates (P5.22, 2026-12-02, `refactor/store-split`)

Contexte : ADR-036. Avant le découpage, `netsift-store` (environ 32 000 lignes dont 9 000 de tests) était une
seule unité de compilation, dont dépendaient `netsift-api-core` et donc toutes les crates de vues : modifier
une requête d'un onglet recompilait tout le store et toute l'API. Après : `netsift-store-core` (5 100 lignes),
un store par groupe (`local` 3 500, `web` 4 800, `files` 2 500, `messaging` 6 000, `traffic` 9 400 lignes, tests
compris) et l'assemblage `netsift-store` (460 lignes).

Protocole, repris de P5.21 (même script, adapté) :

- « avant » : `main` en 2b743b8, dans un worktree détaché jetable ; « après » : la branche, commit
  `refactor(store): split netsift-store into a core…`, même `main` à la documentation de la roadmap près ;
  chaque worktree a son dossier `target`, préchauffé (non compté) ;
- modification d'une requête : ajout d'une fonction privée dans `arp.rs` (`crates/netsift-store/src/` avant,
  `crates/netsift-store-local/src/` après), différente à chaque passe, puis compilation incrémentale ;
- temps donné par cargo (`Finished … in`), six passes par côté (trois tours de deux, alternés entre avant et
  après) ; gain calculé sur les moyennes ;
- gate : `./x.sh check` complet après la même modification, dossiers `target` et `node_modules` chauds,
  avant puis après, durée murale ;
- conditions : conteneur partagé avec cinq autres agents (charge moyenne de 23 à 57 sur 22 cœurs) : les
  durées absolues sont bien plus longues que celles de P5.21 et ne s'y comparent pas ; seul l'écart entre
  avant et après, mesurés à la suite, a un sens. Un tour « après » pris pendant un pic de charge
  (démarrage du conteneur 10 s au lieu de 2,5 s, toutes les durées multipliées par 3 à 4) est écarté.

| Mesure (après modification d'une requête d'ARP) | Avant | Après | Gain |
|---|---|---|---|
| crates recompilées par `cargo build -p netsift-api --lib` | 10 (`store`, `api-core`, `api-online`, les 5 crates de vues, `engine`, `api`) | 6 (`store-local`, `store`, `engine`, `api-local`, `api-files`, `api`) | - 4 |
| `cargo build -p netsift-api --lib` | 4,4 à 7,2 s | 2,7 à 5,1 s (3,1 s hors première passe) | x 1,6 |
| compilation des tests de la crate du store (`cargo test -p <crate> --lib --no-run`) | 2,7 à 3,3 s (`netsift-store`) | 0,9 à 1,5 s (`netsift-store-local`) | x 2,7 |
| compilation des tests de la vue (`cargo test -p netsift-api-local --lib --no-run`) | 5,0 à 6,1 s (une passe à 11,5 s) | 3,3 à 3,9 s | x 1,5 |
| `./x.sh check` | 492 s | 337 s | - 32 % |

- La lib de l'API gagne moins que les tests du store : `netsift-engine` (traduction des enregistrements) et
  `netsift-api-files` (miniatures, ADR-033) dépendent de tout le store par l'assemblage et sont recompilées
  à chaque modification d'un groupe ; ce qui disparaît, c'est la recompilation de `netsift-api-core`, de
  `netsift-api-online` et des quatre autres crates de vues.
- Le gain du gate vient surtout de clippy et des tests Rust : moins de crates à revérifier et à relier.
  La part fixe (tests UI, licences, `fuzz/`) ne change pas et pèse plus sous charge.
- Non mesuré : modification du socle (`netsift-store-core`, qui recompile tout comme avant) ou d'une
  migration (fichier du socle, même effet), et build propre complet du workspace.
