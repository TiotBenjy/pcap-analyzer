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
