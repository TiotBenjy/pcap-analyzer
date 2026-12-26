# Versions testées

Versions épinglées et **réellement testées ensemble** (install + typecheck strict + build de
production) le 2026-11-07. Utiliser celles-ci en phase 0 plutôt que « la dernière » au hasard ;
monter de version ensuite délibérément, en revérifiant `./x.sh check`.

## Toolchain (image Docker)

| Outil | Version | Notes |
|---|---|---|
| Rust | 1.99.1 | `rust-toolchain.toml` + `docker/Dockerfile` |
| Node | 22.14.0 | npm **fourni** 10.9.x conservé (ne pas faire `npm i -g npm@latest` : npm 12 exige Node ≥ 22.22.2) |
| Playwright | 1.66.1 | navigateur Chromium installé dans l'image |
| cargo-nextest | 0.9.151 | via cargo-binstall |
| sccache | 0.19.0 | |
| cargo-deny | 0.20.2 | |
| tauri-cli | 2.13.1 | même version mineure que la crate `tauri` et `@tauri-apps/api` (vérifié par Tauri au build) |
| cargo-xwin | dernière (best-effort) | build Windows local expérimental uniquement |

## Publication des versions (P4.6, relevé le 2026-11-08)

| Outil | Version | Notes |
|---|---|---|
| git-cliff | 2.14.2 | local : `./x.sh cliff` (compilé une fois dans le volume de cache, `scripts/ct/cliff.sh`) ; CI : input `version` de l'action. Suivi : l'installer dans `docker/Dockerfile` (binstall) |
| cargo-about | 0.9.3 | licences tierces (`./x.sh licenses`, `scripts/ct/licenses.sh`, `about.toml`) : compilé une fois dans le volume de cache (feature `cli`) ; CI : binaire précompilé par `taiki-e/install-action`, à défaut compilé par le même script |
| orhun/git-cliff-action | v4.9.1 (`a9a95522b26fe6403f7bb24031f21fb573d0f5ff`) | notes de release, épinglée par SHA |
| softprops/action-gh-release | v3.0.4 (`8a0cd651e5b2365bd640854a3fa5dfc70e4875f3`) | brouillon, fichiers, publication ; épinglée par SHA |
| dtolnay/rust-toolchain | master du 2026-10-16 (`683b588c487a69d01f6c6ddf40f036ff682cc2c8`) | épinglée par SHA |
| taiki-e/install-action | v2.90.2 (`3a3daafd3b7f23b8f65d9f5ba2db203fb59b79e2`) | installe tauri-cli ; épinglée par SHA |
| actions/checkout | v7 | runtime Node 24 ; `persist-credentials: false` |
| actions/setup-node | v7 | runtime Node 24 ; `package-manager-cache: false` (aucun cache en release) |
| actions/upload-artifact | v7 | runtime Node 24 |
| actions/download-artifact | v8 | `pattern` + `merge-multiple` (pas d'`artifact-ids` unique) ; une empreinte en désaccord fait échouer le run |
| Runner macOS | `macos-15` | build universel aarch64 + x86_64 (`macos-13` Intel retiré) |

`release.yml` n'utilise que des actions en runtime Node 24 ou composites (aucun avertissement
« Node.js 20 is deprecated »). Pas de `Swatinem/rust-cache` ni de cache npm dans les builds de
release : un binaire publié ne dépend jamais d'un cache. Les bundles sont construits par
`cargo tauri build` directement (pas de `tauri-apps/tauri-action`, voir ADR-011).

## UI — combinaison validée (install + tsc --noEmit + vite build OK)

```
react            19.3.1
react-dom        19.3.1
vite              7.3.8         # 2026-12-19 : GHSA-p4f5-76q4-ffq7 (RCE du serveur de dev exposé) ; reste en 7.x
@vitejs/plugin-react 5.2.0
typescript        5.9.3
tailwindcss       4.3.5         # Tailwind 4 : config via @tailwindcss/vite + @theme dans le CSS
@tailwindcss/vite 4.3.5
echarts           6.1.0         # import modulaire + SVGRenderer ; 6.1.0 : XSS GHSA-fgmj-fm8m-jvvx
                                # (zrender 6.1.0) ; patch Vite frozenPrototype toujours requis
sigma             3.0.3
graphology        0.26.0
@tanstack/react-query   5.108.10
@tanstack/react-table   8.21.3
@tanstack/react-virtual 3.15.4
lucide-react      0.544.0
@types/react      19.3.4
@types/react-dom  19.3.0
```

Ajoutées en P0.3 (shell UI), épinglées exactement (`ui/.npmrc` : `save-exact=true`) et validées
par `./x.sh check` (lint + typecheck strict + tests) et `vite build` :

```
@tanstack/react-router       1.172.1    # routes code-based, historique hash (Vite, statique, Tauri)
i18next                      27.2.17
react-i18next                18.0.5
@fontsource-variable/inter   5.3.2
@fontsource/jetbrains-mono   5.3.1
vitest                       5.1.2      # pairs : vite ^6.4 || ^7 || ^8
jsdom                        29.1.1
@testing-library/react       16.3.3
@testing-library/user-event  14.6.15
@testing-library/jest-dom    7.0.1
@playwright/test             1.66.1     # = PLAYWRIGHT_VERSION du Dockerfile
eslint                       10.17.0    # config plate (eslint/config defineConfig)
@eslint/js                   10.0.1
typescript-eslint            8.77.0     # strict + stylistic, sans type-checking (rapide)
eslint-plugin-react-hooks    7.1.1      # configs.flat['recommended-latest']
eslint-plugin-react-refresh  0.5.8
globals                      17.15.1
@types/node                  22.20.8    # aligné sur Node 22
```

Plus d'`overrides` dans `ui/package.json` : celui de `minimatch` (11.0.10, avis GHSA jusqu'à 11.0.7) a été
retiré en P7.9, eslint 10.17.0 et typescript-eslint 8.76.0 demandant `^11` (`package-lock.json` garde 11.0.10).

`npm audit` doit rester à 0 vulnérabilité (`./x.sh npm audit`).

Restant à ajouter en phase 2/3 selon les specs (prendre une version compatible) :
`@tauri-apps/api` (2.x), `d3-chord` + `@types/d3-chord`, `flag-icons`, `world-atlas` (cartes).

## Faits constatés au test

- Tailwind 4 s'active par le plugin Vite `@tailwindcss/vite` + `@import "tailwindcss";` et `@theme`
  dans le CSS (plus de `tailwind.config.js` obligatoire). Les utilitaires issus de tokens (`text-accent`
  depuis `--color-accent`) sont bien générés.
- Le bundle initial echarts + sigma dépasse 500 Kio -> **code-splitting obligatoire** (import dynamique
  des vues et des graphes), conformément à `docs/UI_GUIDELINES.md`. Prévu dès le shell UI (P0.3).
- `echarts/core` + enregistrement explicite (`echarts.use([...])`) réduit le poids vs import global.

## Rust — à épingler lors de l'écriture du workspace (P0.2)

Versions relevées sur crates.io le 2026-11-07 (reprendre `./x.sh cargo add <crate>` qui prendra la
dernière compatible, puis figer dans les `Cargo.toml`) :
`tauri` 2.12, `tauri-build` 2.7, `tauri-plugin-dialog` 2.8, `tauri-plugin-opener` 2.7,
`pcap-file` 2.0, `etherparse` 0.21, `tls-parser` 0.12, `x509-parser` 0.18, `rusqlite` 0.41 (bundled),
`axum` 0.8, `maxminddb` 0.32, `httparse` 1.10, `simple-dns` 0.13, `hickory-proto` 0.26, `ts-rs` 12.0,
`tokio` 1.54, `flate2` 1.1, `snmp-parser` 0.11, `ldap-parser` 0.5, `nom` 8.0, `thiserror` 2.0,
`anyhow` 1.0, `tracing` 0.1, `clap` 4.6, `notify` 8.2, `rayon` 1.12, `crossbeam-channel` 0.5, `image`.

## Mise à jour du 2026-12-26 (avant la 1.0.0)

Mises à jour compatibles seulement (aucune montée de majeure) : `cargo update` du workspace et de
`fuzz/`, dépendances UI dans leur majeure. Tauri passe en 2.13 : crates `tauri` 2.13, `tauri-build` 2.8,
`tauri-plugin-dialog` 2.9, avec `@tauri-apps/api` 2.13.0, `@tauri-apps/plugin-dialog` 2.9.0 et
`tauri-cli` 2.13.1 (même version mineure côté crate et côté npm, sinon `cargo tauri build` échoue).
rustls 0.23.48 déprécie le fournisseur `ring` (pas d'échange de clés post-quantique) : il reste celui
d'ADR-015 (`#[expect(deprecated)]` dans `netsift-api-online/src/outbound.rs`).

Majeures disponibles, laissées de côté : Rust `pcap-file` 3, `rusqlite` 0.44, `maxminddb` 0.34,
`lz4_flex` 1, `tower-http` 0.7, `getrandom` 0.4 (desktop) ; UI `vite` 8, `typescript` 7,
`@vitejs/plugin-react` 6, `@tanstack/react-table` 9, `@testing-library/jest-dom` 8, `sigma` 4,
`lucide-react` 1, `@fontsource*` 6, `@types/node` 26 (Node 22 dans l'image).
