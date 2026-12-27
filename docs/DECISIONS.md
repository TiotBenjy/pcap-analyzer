# Décisions d'architecture (ADR)

Format : contexte, décision, conséquences. Ajouter en fin de fichier, ne jamais réécrire une ADR
acceptée : la remplacer par une nouvelle qui la référence.

## ADR-001 — Application de bureau Tauri 2 + API HTTP locale

- Contexte : vraie application Linux/Windows, mais l'utilisateur veut aussi voir l'interface
  pendant le développement sans toolchain sur sa machine.
- Décision : frontend web unique (React) ; backend Rust exposé en HTTP (axum) ; en desktop,
  Tauri démarre l'API sur `127.0.0.1:<port aléatoire>` avec un jeton et affiche l'UI ;
  en dev, le même backend et Vite tournent dans le conteneur et l'UI s'ouvre dans le navigateur.
- Conséquences : un seul chemin de code pour les deux modes, API testable avec curl, SSE pour
  la progression. Le port local est protégé par jeton et non exposé hors loopback.
  Alternative écartée : IPC Tauri (pas de streaming simple, pas de mode navigateur).

## ADR-002 — Parsing 100 % Rust, sans libpcap / Npcap / tshark

- Contexte : build Windows en CI et local sans dépendance système ; entrées hostiles.
- Décision : `pcap-file` pour les formats, `etherparse` pour L2-L4, crates rusticata et parseurs maison
  au-dessus. Aucune capture live dans l'application.
- Conséquences : binaire autonome ; chaque protocole est à implémenter (pas de dissecteurs Wireshark) ;
  fuzzing indispensable. Aucun code GPL porté.

## ADR-003 — SQLite par session + blobs sur disque

- Contexte : sessions de plusieurs gigaoctets, usage solo, requêtes paginées et agrégées.
- Décision : un fichier SQLite (WAL) par session, writer unique par lots ; objets extraits stockés
  hors base, adressés par SHA-256.
- Conséquences : mémoire bornée, sessions portables (un dossier), requêtes rapides avec index.
  DuckDB écarté (taille du binaire, cross-compilation Windows plus complexe).

## ADR-004 — Toolchain exclusivement conteneurisée

- Contexte : pas de Rust ni de Node sur la machine de l'utilisateur.
- Décision : image `docker/Dockerfile` (Ubuntu 22.04, Rust épinglé, Node LTS, dépendances Tauri,
  Chromium Playwright) pilotée par `./x.sh`, compatible Docker et Podman. Un hook Claude Code bloque
  l'usage direct des toolchains sur l'hôte. Binaires Windows produits par la CI (`windows-latest`) ;
  cross-compilation locale expérimentale via `cargo-xwin` (`./x.sh desktop-win`).
- Conséquences : premier build de l'image long (~10 min), ensuite caches partagés (volume `netsift-cache`).

## ADR-005 — Interface en anglais par défaut, i18n fr dès le départ

- Contexte : vocabulaire réseau majoritairement anglais, utilisateur francophone.
- Décision : toutes les chaînes passent par un dictionnaire `en` / `fr` ; la langue suit l'OS,
  modifiable dans les réglages.

## ADR-006 — Intégration desktop : API embarquée, CSP et lints

- Contexte : P0.5. L'UI desktop doit joindre l'API locale sans exposer le jeton, sous une CSP stricte,
  et le crate Tauri doit compiler dans le gate du workspace sans build préalable de l'UI.
- Décision :
  - L'API est liée de façon synchrone sur `127.0.0.1:0` avant l'ouverture de la fenêtre ; jeton de
    256 bits (`getrandom`) ; l'UI obtient `{ base_url, token }` par la commande `get_api_endpoint`
    (import dynamique de `@tauri-apps/api`, absent du bundle web). CORS limité aux origines de la
    webview (`tauri://localhost`, `http://tauri.localhost`). Arrêt propre de l'API à `RunEvent::Exit`.
  - CSP : celle d'ARCHITECTURE, complétée de `style-src 'self' 'unsafe-inline'` (le rendu SVG
    d'ECharts pose des attributs `style`), `script-src 'self'`, `object-src 'none'`, `base-uri 'none'`,
    `form-action 'none'`, `frame-ancestors 'none'` et `ipc:` pour le pont Tauri ; aucune ressource
    distante. `dangerousDisableAssetCspModification: ["style-src"]` évite que les nonces injectés par
    Tauri n'annulent `'unsafe-inline'`. Le thème initial est appliqué par un script externe
    (`public/theme-init.js`), jamais inline ; Vite n'intègre aucun asset en `data:` (`assetsInlineLimit: 0`).
  - Le crate desktop n'hérite pas des lints du workspace : `unsafe_code = "deny"` au lieu de `forbid`
    (code généré par Tauri), pedantic conservé.
  - `build.rs` crée une page de remplacement `ui/dist/index.html` si l'UI n'est pas construite, pour que
    `cargo clippy/nextest --workspace` compile ; les bundles passent toujours par `cargo tauri build`,
    dont `beforeBuildCommand` construit la vraie UI.
- Conséquences : un seul chemin de code API pour dev, shots et desktop ; le jeton ne quitte jamais le
  processus (pas d'URL, pas de log) ; à revoir si une vue doit afficher des contenus distants (refusé).

## ADR-007 — Table de flux : chevauchements, expiration et fin de capture déterministes

- Contexte : P1.6. Les captures sont hostiles (chevauchements forgés, fragments incohérents) et
  P1.7 exige les mêmes tables quels que soient le découpage en chunks et le nombre de shards.
- Décision :
  - Chevauchements IP et TCP : **le premier arrivé gagne**. Un fragment ou un segment ultérieur
    ne fait que combler les trous ; les octets déjà reçus ou livrés ne sont jamais réécrits.
    Les fragments incohérents (longueurs de fin contradictoires, données au-delà de la fin,
    fragment non final de taille non multiple de 8, datagramme > 65 535 octets) font rejeter
    tout le datagramme. Un datagramme incomplet n'est jamais signalé.
  - Expiration **décidée à la recherche du flux**, à partir du seul flux : un paquet arrivant
    plus d'un timeout après le dernier paquet de son flux clôt celui-ci (`Timeout`, `last_ts` =
    dernier paquet) et ouvre un nouveau flux. Le balayage périodique ne fait que libérer la
    mémoire, avec une marge de 5 s, et produit le même `FlowCtx`. Même règle pour les fragments.
  - `FlowTable::finish_at(end_ts)` : à la fin, l'engine passe le dernier horodatage **global** ;
    les flux inactifs depuis plus que leur timeout finissent en `Timeout`, les autres en
    `EndOfCapture`.
  - Bornes mémoire comptées avec un surcoût fixe par morceau tamponné (64 octets) ; un segment
    tronqué par le snaplen saute immédiatement sa fin perdue (gap).
- Conséquences : l'ensemble des flux et des flux réassemblés ne dépend ni des chunks ni du
  nombre de shards, sauf l'éviction LRU (`max_flows`, par table) et des reculs d'horloge
  supérieurs à 5 s. `max_flows` et `max_defrag_bytes` sont des bornes par table : l'engine
  divise ses bornes globales par le nombre de shards.

## ADR-008 — Conventions JSON de l'API et contrat des sessions

- Contexte : vague 2.A, backend (P2.1) et vue Captures (P2.3) développés en parallèle ; les horodatages
  en nanosecondes (~1,7e18) et les identifiants de flux sur 63 bits dépassent la précision exacte des
  nombres JavaScript (2^53).
- Décision :
  - le contrat des routes sessions/import/SSE/fs est figé dans `netsift-api/src/contract.rs` (types
    ts-rs exportés vers `ui/src/api/types/`), modifiable seulement d'un commun accord ;
  - horodatages JSON en **microsecondes** (`*_us`, exacts jusqu'en 2255) ; la base garde les nanosecondes ;
  - identifiants pouvant dépasser 2^53 (flux, lignes) transmis en **chaînes** ; sessions en ULID ;
  - compteurs (octets, paquets) en nombres ; `TS_RS_LARGE_INT = "number"` pour que ts-rs n'émette pas
    de `bigint` (que `JSON.parse` ne produit jamais) ;
  - champs en `snake_case`, énumérations en chaînes minuscules, événements SSE étiquetés par `type` ;
  - progression lue par `fetch` en flux (pas `EventSource`, qui ne peut pas envoyer `Authorization`).
- Conséquences : aucune perte de précision côté UI ; conversions ns <-> µs aux frontières de l'API ;
  un champ ajouté au contrat se fait en ajout rétrocompatible (optionnel côté client).

## ADR-009 — Catégories d'adresses et GeoIP pendant l'import

- Contexte : P2.2 ; `hosts.category` et `hosts.country` alimentent filtres, légendes et cartes de
  plusieurs onglets (Overview, Hosts, réseau, carte du monde), développés plus tard en parallèle.
- Décision :
  - classification pure dans `netsift-geo` (`AddressCategory`), sans base, d'après les registres IANA
    des adresses à usage spécial ; libellés stables en minuscules stockés tels quels en base :
    `private`, `public`, `broadcast`, `multicast`, `link_local`, `loopback`, `cgnat`, `unspecified`,
    `reserved`. L'UI les associe à sa légende (`private` = « LAN », `link_local` = « Link-local ») ;
  - seul `255.255.255.255` est `broadcast` : le broadcast dirigé d'un sous-réseau est indécidable sans
    masque et garde la catégorie de sa plage ; les IPv4 mappées en IPv6 sont classées comme leur IPv4 ;
  - pays (ISO alpha-2) calculé **pendant l'import** par l'analyseur `core`, uniquement pour les adresses
    `public`, à partir d'un `Arc<GeoDb>` partagé par les shards (cache LRU borné) ; une session garde
    donc les pays de la base présente lors de son import ;
  - base absente ou invalide : pays inconnu, un avertissement par processus, l'import n'échoue jamais ;
    emplacement par défaut `<data_dir>/geoip/dbip-country-lite.mmdb`, surchargeable par
    `IngestOptions::geoip_path` ;
  - les tests construisent leurs bases mmdb avec un petit writer écrit d'après la spécification
    publique du format (feature `test-util` de `netsift-geo`), sans données sous licence.
- Conséquences : requêtes de filtrage par catégorie/pays en SQL pur (colonnes indexées) ; changer de base
  GeoIP n'affecte que les imports suivants ; ajouter une catégorie est un changement de contrat (UI, API).

## ADR-010 — Routes liées à une session

- Contexte : toutes les vues d'analyse (Overview, Sources, puis DNS, HTTP, ...) affichent une session ;
  l'URL doit être partageable et le retour arrière fiable, sans état global implicite.
- Décision :
  - les vues d'analyse vivent sous `/sessions/$sessionId/<vue>`, enfants code-splittés d'une route
    parente (`SessionLayout`) ; `/captures` et `/settings` restent hors session ;
  - la dernière session ouverte est mémorisée (identifiant ULID seul, clé `netsift.session.last`) ;
    la sidebar résout les entrées `scope: 'session'` vers la session de l'URL, sinon la dernière,
    et les désactive s'il n'y en a aucune ;
  - les chemins hérités (`/overview`, `/dns`, ...) redirigent vers la dernière session, sinon vers
    `/captures` ; une session inconnue (404) affiche un état « introuvable » et est oubliée.
- Conséquences (une dizaine de vues ajoutées en parallèle en phase 3) : chaque vue ajoute **une ligne**
  triée par chemin dans `NAV_ITEMS` (`scope: 'session'`, `src/app/nav.ts`) et **une ligne** triée dans le
  registre `SESSION_VIEWS` (`chemin -> import()` paresseux, `src/app/router.ts`) ; une entrée de
  navigation sans vue enregistrée reçoit le module d'attente partagé. La vue lit l'identifiant via
  `getRouteApi('/sessions/$sessionId')` ; ses filtres sont des paramètres de recherche sous ce chemin.
  Depuis ADR-035, `NAV_ITEMS` et les routes sont construits depuis le manifeste de chaque vue.

## ADR-011 — Publication des versions : version unique, notes git-cliff, release en trois temps

- Contexte : P4.6 ; publier des releases GitHub complètes (Linux, Windows, macOS) dont la version est
  exactement celle de l'application, avec des notes tirées de l'historique, sans `gh` et sans secret,
  depuis une procédure qu'un agent peut exécuter seul sans enfreindre « `main` n'est poussé que par
  `wt.sh merge --push` ».
- Décision :
  - **version unique** : `[workspace.package] version` de `Cargo.toml` ; les crates en héritent
    (`version.workspace = true`), Tauri la lit (aucune `version` dans `tauri.conf.json`), l'API la
    renvoie ; `ui/package.json` et `ui/package-lock.json` sont des copies synchronisées.
    `scripts/check-version.sh [vX.Y.Z]` vérifie tout (y compris `Cargo.lock` et le tag) dans le gate,
    `ci.yml` et en premier dans `release.yml` ; un suffixe SemVer donne une prerelease ;
  - **notes et CHANGELOG** générés par git-cliff (`cliff.toml`, groupes en français, fusions,
    `docs(roadmap)` et `chore(release)` exclus) : même version (2.14.2) en local (`./x.sh cliff`,
    installé dans le volume de cache, pas dans l'image) et en CI (`orhun/git-cliff-action`) ;
  - **procédure** `scripts/release.sh X.Y.Z` : branche `chore/release-X.Y.Z` (versions, lockfiles,
    CHANGELOG, commit), fusion par `wt.sh merge --push` (gate complet, seul chemin qui pousse `main`),
    puis tag annoté sur le commit de fusion et push du tag, seul déclencheur de `release.yml`.
    Non interactive, sans mode « sans push » (tests : clone jetable avec un remote bare local),
    nettoyage automatique en cas d'échec avant la fusion ; suivi sans jeton par
    `scripts/release-status.sh` (API publique GitHub) ;
  - **publication en trois temps** : `create` (brouillon + notes), `bundle` (artefacts du workflow),
    `publish` (tous les fichiers + `SHA256SUMS.txt` joints au brouillon, puis publication). Les
    bundles passent par les artefacts plutôt que d'être téléversés un par un : la release ne reçoit
    ses fichiers qu'une fois tous les bundles réussis. Build direct par `cargo tauri build` (pas
    `tauri-action`, qui ajoute des archives `.app.tar.gz` aux noms sans architecture) ;
    actions tierces épinglées par SHA (`softprops/action-gh-release`, `git-cliff-action`,
    `dtolnay/rust-toolchain`, `taiki-e/install-action`), `persist-credentials: false` ;
    `permissions: contents: write` sur `create` et `publish` seulement ; **aucun cache** (Rust ni
    npm) dans les builds de release : un binaire publié ne dépend jamais d'un cache ;
  - **bundle en échec** : un échec passager se relance (« Re-run failed jobs ») ; un échec qui
    demande une correction de code se règle en publiant `X.Y.Z+1` (le brouillon `vX.Y.Z` est
    supprimé, le tag reste) plutôt qu'en supprimant et réécrivant le tag publié ;
  - **bundles** : Linux `.AppImage`, `.deb`, `.rpm` (Ubuntu 22.04, glibc 2.35), Windows NSIS et MSI
    (pas de MSI pour une prerelease : WiX exige une version numérique ; deb et rpm ordonnent mal
    `X.Y.Z-pre`, donc prereleases déconseillées pour l'instant), macOS **universel** `.dmg`
    (un seul job sur `macos-15` : les runners Intel `macos-13` sont retirés), macOS 11 minimum ;
  - **pas de signature** (aucun certificat ni secret) : signature ad hoc macOS (`signingIdentity: "-"`)
    pour que l'app se lance sur Apple Silicon, sans notarisation ; avertissements SmartScreen et
    Gatekeeper documentés dans les notes de release.
- Conséquences : un numéro de version ne se modifie qu'à un endroit et ne peut pas diverger du tag ;
  la qualité des notes dépend des messages de commit ; une release en échec reste un brouillon sans
  fichiers ; signer plus tard (Windows Authenticode, Apple Developer ID + notarisation) demandera des
  secrets de dépôt et une nouvelle ADR ; la base GeoIP sera ajoutée aux bundles par P2.5.

## ADR-012 — Cycle de vie de l'application desktop

- Contexte : P2.5. L'application desktop doit démarrer sans console (release Windows), ne jamais perdre
  silencieusement un import à la fermeture, embarquer la base GeoIP et n'accorder à la webview que le
  strict nécessaire. Complète l'ADR-006 sans la remplacer.
- Décision :
  - instance unique (`tauri-plugin-single-instance`, premier plugin) : un second lancement met la fenêtre
    existante au premier plan et quitte pendant `build`, avant `setup`. Il n'appelle donc jamais
    `recover_interrupted` sur les imports de la première instance. Le verrou est tenu jusqu'à la fin du
    handler `RunEvent::Exit`, donc pendant l'arrêt de l'API ;
  - démarrage dans `setup`, dans cet ordre : répertoire de données (`dirs::data_local_dir()/NetSift`,
    avec `exports/`), `recover_interrupted`, résolution de la base GeoIP, démarrage de l'API, puis création
    de la fenêtre (`create: false`). Toute erreur s'affiche dans un dialogue natif (texte en/fr selon la
    locale de l'environnement), puis l'application quitte avec le code 1 ;
  - fermeture : si `ServerMonitor::running_imports() > 0`, la sortie est suspendue et un dialogue natif
    demande confirmation. Deux chemins partagent le même `CloseGate` et le même dialogue : la fermeture de
    la fenêtre (`CloseRequested`) et `RunEvent::ExitRequested` (Cmd+Q sous macOS, qui ne passe pas par la
    fenêtre). « Quitter » appelle `exit(0)`, dont la demande de sortie trouve le gate confirmé. La langue des dialogues est celle de l'UI, transmise par la
    commande `set_ui_language`. Le dialogue est natif et non dans l'UI, pour qu'une webview figée
    n'empêche jamais de quitter ;
  - arrêt à `RunEvent::Exit` : signal d'arrêt de l'API, puis attente bornée par `STOP_LIMIT`
    (`SHUTDOWN_GRACE` + `IMPORT_GRACE` + `RANGE_GRACE` + 2 s, soit 16 s ; depuis P7.9, le téléchargement de mise à jour a sa
    propre borne `DOWNLOAD_GRACE`, 5 s, attendue en même temps que `IMPORT_GRACE`). Les imports annulés passent `incomplete`. Au-delà
    du délai, le processus quitte et la session restée `importing` est récupérée au démarrage suivant (vérifié
    en P7.4 et gardé : la marquer `incomplete` à la sortie écrirait dans le catalogue pendant que le writer de
    l'import écrit encore la session, et la fin d'un ajout interrompu, `append::end`, demande la session
    fermée ; `recover_interrupted` fait les deux avant que l'API serve, au lancement suivant). Les
    constructions de bases de plages en cours ou en file sont interrompues par le même signal (ADR-030) ;
  - lancement pendant l'arrêt (P7.4) : dès que la fermeture est décidée (fenêtre fermée sans confirmation à
    demander, « Quitter » confirmé, demande de sortie acceptée), l'instance écrit le fichier vide
    `<données>/desktop-stopping`, et le supprime une fois l'API arrêtée. Un lancement qui trouve ce fichier attend sa disparition
    (au plus `STOP_LIMIT` + 5 s, puis 0,5 s pour la fin du processus) avant le plugin d'instance unique, qui
    sinon passerait la main à une instance sans fenêtre et quitterait sans rien montrer ; un fichier plus
    vieux que `STOP_LIMIT` + 30 s (instance tuée pendant l'arrêt) est ignoré et supprimé ;
  - catalogue endommagé (P7.4) : si `recover_interrupted` échoue parce que `catalog.db` n'est pas un
    catalogue lisible (`SQLITE_CORRUPT`, `SQLITE_NOTADB`, autre base : `catalog_repair::is_damaged`), un dialogue
    natif propose « Reconstruire la liste » ou « Quitter ». La reconstruction (`netsift_api::rebuild_catalog`)
    construit d'abord un catalogue neuf dans `<données>/catalog.rebuild/` en y inscrivant chaque dossier
    `sessions/<id>/` sous son identifiant, d'après le `meta` de sa
    base, lue seulement : nom par défaut de l'import (étiquette du groupe, sinon nom de la source), source,
    état ; une session sans fin d'import enregistrée ou avec un ajout en cours revient `importing` et
    `recover_interrupted` la marque `incomplete` juste après. Perdus : noms donnés par l'utilisateur, sources
    des ajouts, texte de l'état. Un dossier dont la base est illisible est laissé tel quel et journalisé.
    Ensuite seulement, le catalogue endommagé et ses `-wal` / `-shm` (ceux-ci d'abord) sont renommés en
    `catalog.db.damaged-<secondes>` (jamais supprimés) et le neuf prend sa place : une reconstruction qui échoue
    laisse le catalogue endommagé en place, jamais un catalogue partiel pris pour sain ; une reconstruction
    arrêtée entre les deux renommages est terminée à l'ouverture suivante du catalogue (`Catalog::open` met en
    place `catalog.rebuild/catalog.db` s'il est sain et que `catalog.db` manque). Une
    erreur d'E/S (droits, disque plein) n'est pas proposée à la reconstruction ;
  - GeoIP : la copie de `<données>/geoip/` est prioritaire (mise à jour sans réinstaller), sinon la base du
    bundle (`bundle.resources` -> `geoip/`). `release.yml` la télécharge (`scripts/ci/geoip.sh`, mois
    courant ou précédent) et échoue sans base valide : une release ne part jamais sans base. L'état est exposé par `GET /server-info` (`geoip.status`
    `available|missing|invalid`, `built_at_us`), qui est authentifié et décrit déjà la configuration du
    serveur. `/health` reste une sonde de vivacité sans E/S et sans authentification. Le fichier n'est
    rouvert que si sa taille, sa date, son inode ou l'empreinte de ses extrémités change (ADR-015) ;
  - capabilities : `dialog:allow-open` et `opener:allow-open-path`, ce dernier limité à
    `$LOCALDATA/NetSift/exports`. `core:default` est retiré : l'UI n'appelle que ses propres commandes ;
  - `allow_any_path: true`, car les chemins viennent du dialogue natif. `max_imports` vaut 1 jusqu'à
    4 cœurs, sinon `DEFAULT_MAX_IMPORTS` ;
  - `freezePrototype` est conservé (tauri 2 ne gèle que `Object.prototype`, avant tout script). ECharts
    6.0/6.1 ne le supporte pas tel quel : à l'évaluation de son module, `mockMethods` de
    `lib/core/Scheduler.js` affecte `target.constructor` sur un `{}` (piège de l'« override mistake »),
    ce qui empêchait tout graphique de se charger dans l'AppImage (« Attempted to assign to readonly
    property. » sous WebKitGTK, correctif du 2026-11-08). Le plugin Vite `ui/vite-plugins/frozenPrototype.ts`
    remplace cette affectation par `Object.defineProperty` au build, et fait échouer le build si le code
    d'ECharts change. L'ancien test Vitest `freezePrototype.test.ts` est supprimé : il importait ECharts
    avant de geler (son runner ne supporte pas un prototype gelé), n'a donc pas vu ce défaut, et gelait
    le prototype d'un worker partagé. La référence est le test de fumée desktop (`ui/tests/desktop`),
    lancé par `./x.sh shots` sur la build de production sous WebKit (le moteur de WebKitGTK) et
    Chromium, avec le prototype gelé avant tout script et un faux pont Tauri ; il échoue sur toute
    erreur de page ou de console. Désactiver `freezePrototype` reste le dernier recours
    si une dépendance ne peut pas être corrigée : c'est une défense en profondeur, pas une exigence
    fonctionnelle.
- Conséquences : une fonctionnalité qui a besoin d'une nouvelle API Tauri côté JS ajoute la permission
  ciblée dans `capabilities/default.json`. Un export doit écrire sous `<données>/exports` pour pouvoir être
  ouvert. sigma et graphology ne sont pas encore vérifiés avec le prototype gelé : la vue du graphe
  réseau doit être ajoutée au test de fumée desktop.
- Vérifications manuelles (sur un bundle installé, à chaque release ou changement de `apps/desktop`) :
  1. Premier lancement : la fenêtre s'ouvre et `<données>/exports` est créé.
  2. Import d'un dossier puis d'un fichier unique par le dialogue système : progression, puis Overview.
  3. Fermeture pendant un import : « Continuer l'import » garde la fenêtre, « Quitter » ferme. Au
     lancement suivant, la session est `incomplete`.
  4. Même essai avec l'UI en français : dialogue en français.
  5. « Paramètres > À propos » : état GeoIP correct, avec et sans base.
  6. Aucune erreur CSP ou de permission dans la console de la webview ; `get_api_endpoint` et
     `set_ui_language` répondent sans `core:default`.
  7. Répertoire de données non inscriptible : dialogue d'erreur explicite, puis sortie.
  8. Double clic sur le bouton de fermeture pendant un import : un seul dialogue.
  9. macOS : Cmd+Q pendant un import affiche le même dialogue.
  10. Second lancement : la fenêtre existante revient au premier plan, aucune seconde fenêtre.
  11. Windows : aucune console ne s'ouvre.

## ADR-013 — Mise à niveau des sessions anciennes à l'ouverture

- Contexte : chaque analyseur de la phase 3 ajoute une migration de session (0100 DNS, 0200 HTTP, ...).
  L'ouverture en lecture seule exigeait un schéma à jour : une session importée avant une nouvelle
  migration renvoyait `SchemaOutdated`, traduit en erreur 500 opaque sur toutes les vues (Overview et
  `GET /sessions/{id}` compris), et la liste affichait 0 paquet.
- Décision :
  - l'API ouvre les sessions `ready` et `incomplete` par `Session::open_finished` : vérification en
    lecture seule (`write_needed`, aujourd'hui « schéma en retard »), puis, si une écriture est
    nécessaire, connexion en écriture (sans création de fichier) qui applique les migrations, puis
    réouverture en lecture seule. Les étapes de fin d'import en attente (ADR-014) font aussi partie de
    `write_needed` et s'exécutent dans `upgrade()`, après les migrations, sur la même connexion ; seule
    une migration en attente rend la session illisible. Chaque migration reste une transaction
    `BEGIN IMMEDIATE` qui vérifie d'abord qu'elle n'est pas déjà appliquée : deux ouvertures simultanées
    sont sérialisées et la migration n'est jamais appliquée deux fois ;
  - une session `importing` ou `failed` n'est jamais écrite par une lecture (ouverture en lecture seule
    stricte ; un schéma en retard y donne un 409 `conflict`) ;
  - les tables créées par une migration appliquée à une base qui avait déjà un schéma sont notées dans la
    méta `schema.tables_added_after_import`, dans la transaction de la migration
    (`migrate::migrate_with`). Les tables fantômes des tables virtuelles (FTS5 `*_data`, `*_idx`,
    `*_content`, `*_docsize`, `*_config`) ne sont pas notées. `traffic::count_rows` renvoie `None` pour ces tables comme pour une table
    absente : l'Overview omet le module, que l'UI affiche « non analysé » (`notRun`) et non « vide ».
    La règle porte sur les tables et non sur la méta `import.analyzers`, car un module ne correspond pas
    toujours à un seul analyseur (`openPorts` -> `ports`, `httpHeaders` -> `http`). Un import (mode
    `Import`, session vide) efface cette méta. Une future migration qui remplit elle-même une table
    (`INSERT ... SELECT` depuis des tables existantes) doit la retirer de cette méta dans son SQL, sinon
    le module apparaîtrait à tort « non analysé » ;
  - une session plus récente que l'application (`SchemaTooNew`) est refusée par un 409
    `urn:netsift:problem:session-too-new` ; l'échec de la mise à niveau (disque en lecture seule, fichier
    corrompu, migration en erreur) donne une 500 `urn:netsift:problem:session-upgrade-failed`, sans
    détail (chemins et SQL vont au journal). Le verrou d'écriture est attendu 30 s
    (`UPGRADE_BUSY_TIMEOUT`) ; au-delà, 503 `urn:netsift:problem:session-busy` avec `Retry-After` ;
  - un serveur en lecture seule (`--read-only`, « Disable every mutating route ») ne met **pas** à niveau :
    sans retour en arrière possible, une simple lecture rendrait la session illisible par la version
    précédente. Il renvoie un 409 `urn:netsift:problem:session-upgrade-needed`. Seules les captures
    (`./x.sh shots`, session de démo créée par la version courante) utilisent ce mode ; le desktop et
    `./x.sh dev` ne l'utilisent pas ;
  - l'UI traduit ces types (`errors.sessionTooNew`, `errors.sessionUpgradeFailed`,
    `errors.sessionUpgradeNeeded`, `errors.sessionBusy`) ;
  - complément P7.2 : la liste et le détail d'une session `ready` ou `incomplete` qu'on ne peut pas lire portent
    le type du problème dans `SessionSummary.problem` (au lieu de zéros silencieux, les chiffres propagent leurs
    erreurs) ; l'UI affiche un badge « Illisible » dans Captures et, sur chaque onglet, le message traduit au
    lieu d'appeler ses routes (`isViewable`) ; le flux d'événements d'une telle session se termine par
    `failed`. Les statistiques de Connections et Open Ports portent `analyzed` (règle des tables ci-dessus),
    pour un état « non analysé » au lieu d'une vue vide.
- Conséquences : une session ancienne s'ouvre avec les nouveaux onglets présentés comme non exécutés ;
  il faut la réimporter pour les remplir. Une migration qui ajoute une colonne à une table existante
  laisse cette colonne vide (valeur par défaut) pour les lignes déjà importées : les vues doivent le
  tolérer. Une migration appliquée ne peut pas être annulée : une session mise à niveau ne s'ouvre plus
  avec la version précédente de l'application (`session-too-new`).

## ADR-014 — Étapes de fin d'import des analyseurs (`SESSION_FINALIZERS`)

- Contexte : P3.1 (DNS). Les shards sont routés par paire d'IP ; la réponse à une requête envoyée à une
  adresse de groupe (NBNS en broadcast, LLMNR, mDNS) vient d'un autre hôte, donc souvent d'un autre shard,
  parfois de plusieurs hôtes. Aucun shard ne peut apparier seul sans que le résultat dépende du nombre de
  shards. D'autres analyseurs auront le même besoin (tables dérivées, index de recherche).
- Décision :
  - registre `netsift_store::finalize::SESSION_FINALIZERS` de
    `Finalizer { id, version, after, fills, reads, run }`,
    **dans l'ordre d'exécution** : une étape figure après celles qu'elle cite dans `after` (vérifié par
    un test) ; entre étapes indépendantes, on ajoute à la fin. L'ordre n'est jamais alphabétique ;
  - le writer exécute les étapes une fois le dernier enregistrement écrit, sur sa connexion, chacune dans
    sa transaction avec la mise à jour de son marqueur `meta.finalizers` (`id:version` séparés par des
    virgules) ; une étape est idempotente et ne dépend pas de l'ordre d'arrivée des lignes ;
  - `run_finalizers(conn)` (publique, idempotente) n'exécute que les étapes absentes du marqueur ; elle
    sert à l'ouverture d'une session dont le marqueur est incomplet : import interrompu (arrêt brutal,
    `STOP_LIMIT` dépassé, session passée `incomplete` par `recover_interrupted`), étape en échec, ou
    nouvelle `version` d'une étape livrée par une mise à jour ;
  - ouverture (ADR-013) : `write_needed` signale aussi un marqueur incomplet, si bien que le chemin rapide
    en lecture seule passe par `upgrade()`, qui appelle `run_finalizers` après les migrations, sur la même
    connexion en écriture ; une étape en échec n'y est pas une erreur de mise à niveau (la session reste
    lisible, l'étape est retentée à l'ouverture suivante). Un serveur `read_only` n'écrit jamais : les
    étapes restent en attente et la session s'ouvre sans erreur, alors qu'une migration en attente y
    donne `upgrade-needed` ;
  - une étape remplit des tables (`fills`) à partir d'autres (`reads`) : sur une session mise à niveau
    après son import, les tables remplies sortent de `meta.schema.tables_added_after_import`, sauf si
    une table lue y figure encore (son analyseur n'a pas tourné : il n'y a rien à dériver) ;
  - une étape en échec **ne fait pas échouer l'import** : elle est annulée (rollback), signalée dans
    `WriterStats::finalize` et dans les journaux, son marqueur reste absent et l'ouverture suivante la
    retente ; les étapes qui la citent dans `after` sont reportées. Les données brutes de l'analyseur
    restent intactes : marquer toute la session `failed` (et la rendre illisible) pour une table dérivée
    serait disproportionné ;
  - DNS : l'analyseur n'apparie jamais dans un shard une requête envoyée à un groupe ; il l'émet
    `pending` (rcode `timeout` si une réponse est attendue, `NULL` sinon) et émet ses réponses seules.
    L'étape `dns` les apparie (réponse la plus ancienne dans la fenêtre `meta.dns.pair_window_ns`, lots de
    10 000 requêtes), construit `dns_pairs`, reconstruit `dns_fts` et complète `hosts.names` pour les hôtes
    déjà vus (sans évincer les noms d'autres sources).
- Conséquences :
  - coût : SQL ensembliste sur les tables de l'analyseur (DNS : linéaire en transactions, plus une
    recherche indexée par requête de groupe) ; pendant ces étapes, le writer publie l'étape en cours et le
    nombre d'étapes faites (`FinalizeWatch`), et l'import est dans une phase dédiée, `Phase::Finalizing`
    (P4.8) : l'événement SSE `progress` porte `phase = finalizing`, `step`, `steps_done` et `steps_total`,
    publié à chaque intervalle de progression et toujours une fois à la fin des étapes (même brèves) ;
    l'assistant d'import et l'indicateur de l'en-tête les affichent. Les étapes rejouées à l'ouverture
    d'une session (ADR-013) ne publient rien (aucun import en cours) ;
  - tant que le marqueur est incomplet, les vues de l'analyseur peuvent montrer des requêtes de groupe
    non appariées ; les tests d'acceptation comparent 1, 3 et 7 shards, fichier unique et chunks.

## ADR-015 — Mise à jour de la base GeoIP depuis l'application : seule sortie réseau

- Contexte : G1. La base DB-IP Country Lite est publiée chaque mois ; celle du bundle vieillit avec la
  version installée. L'utilisateur veut la remplacer depuis « Paramètres > À propos », par téléchargement
  ou par un fichier, alors que l'application s'interdit tout appel réseau sortant.
- Décision :
  - **seule exception** à « aucun appel réseau sortant » : `POST /api/v1/geoip/download`, déclenché
    uniquement par un clic de l'utilisateur, jamais au démarrage, jamais en tâche de fond, sans
    réessai automatique. Aucun autre code de l'application ne contacte un hôte extérieur ;
  - la requête part de l'API Rust (`reqwest` 0.13, déjà présent dans l'arbre via Tauri, TLS rustls
    + `ring`, certificats vérifiés par `rustls-platform-verifier` avec le magasin du système, sans
    OpenSSL). La webview n'accède jamais au réseau : CSP et capabilities Tauri inchangées ;
  - cible fixe `https://download.db-ip.com/free/dbip-country-lite-AAAA-MM.mmdb.gz` (mois courant UTC,
    puis le précédent sur 404, comme `scripts/ci/geoip.sh`) ; HTTPS seulement, au plus 3 redirections
    et seulement vers la même origine, délais de connexion (15 s), de lecture (30 s) et total (300 s) ;
    `User-Agent: NetSift/<version>`, ni cookie, ni identifiant, ni autre donnée ; proxy des variables
    d'environnement respecté ;
  - tailles bornées pendant la lecture : 32 Mio compressés (`MAX_COMPRESSED_BYTES`), 64 Mio décompressés
    (`MAX_DB_BYTES`, la base fait environ 10 Mio) ;
  - import d'un fichier `.mmdb` ou `.mmdb.gz` (`POST /api/v1/geoip/import { path }`) : dialogue natif en
    desktop (chemin quelconque), racines autorisées en mode dev web, comme l'import de captures ;
  - validation avant remplacement (`netsift_geo::install`) : la base s'ouvre, son `database_type`
    désigne une base pays, des recherches de contrôle (8.8.8.8, 1.1.1.1, 9.9.9.9, 2001:4860:4860::8888)
    répondent sans erreur et au moins une donne un pays ; puis écriture dans un fichier temporaire de
    `<données>/geoip/`, `fsync`, renommage atomique vers `dbip-country-lite.mmdb`. Un échec laisse
    l'ancienne base intacte ;
  - la copie utilisateur `<données>/geoip/dbip-country-lite.mmdb` est lue en premier, la base du bundle
    (`ApiConfig::geoip_fallback_path` en desktop) sert de repli et n'est jamais écrite ;
  - rechargement à chaud : l'API garde la base chargée (`Arc<GeoDb>`) et la remplace après une
    installation ; chaque import reçoit au démarrage la base du moment (`AnalyzerConfig::geo`) et la
    garde jusqu'à sa fin. Un fichier remplacé hors de l'application est détecté par taille, date de
    modification, inode (Unix) et, depuis P7.4, une empreinte bornée de son contenu (64 Kio au début et à la fin,
    où sont les métadonnées d'une base MaxMind) : sous Windows (pas d'inode en `std` stable) comme pour un
    fichier réécrit sur place, un remplacement de même taille et de même date est vu. Une coupure en cours de
    corps d'un téléchargement échoue comme un autre échec de transfert (`geoip-download-failed`, ancienne
    base intacte, aucun fichier temporaire) ;
  - une seule mise à jour à la fois (409 `geoip-update-running`), routes refusées en `--read-only`,
    erreurs `problem+json` sans chemin ni détail interne (`geoip-download-failed`, `geoip-invalid`,
    `geoip-too-large`), progression par `GET /api/v1/geoip/update`.
- Conséquences :
  - les pays des sessions déjà importées ne changent pas (ADR-009) : l'UI invite à réimporter ;
  - l'hôte contacté (download.db-ip.com) est affiché à côté du bouton ; le test du téléchargement réel
    reste manuel, les tests automatiques utilisent un serveur HTTP local ;
  - `deny.toml` admet `CDLA-Permissive-2.0` pour la seule crate `webpki-root-certs` (données, tirée
    par `rustls-platform-verifier` pour wasm32 uniquement, absente de nos binaires).

## ADR-016 — Objets extraits : sélection, budget, miniatures et affichage

- Contexte : P3.6 (Pictures). Les corps HTTP sont des entrées hostiles et peuvent contenir des secrets
  (formulaires, jetons) ; P3.2 ne les écrivait jamais sur disque (`store_bodies = false`). La vue doit
  montrer des images sans que la webview ne charge jamais un contenu extrait.
- Décision :
  - sélection (`netsift_analyze::http::objects::selected`, documentée dans `HttpConfig::store_bodies`,
    activé par défaut) : seuls les corps de **réponse** lus et décodés en entier (pas de `206`), dont le
    **contenu** est une image par signature (PNG, JPEG, GIF, WebP, BMP, ICO, SVG ; le `Content-Type` annoncé
    est ignoré), entre `object_min_bytes` (32 o) et `object_max_bytes` (16 Mio), sont confiés à `put_blob`.
    Pages, scripts, formulaires, téléversements et corps de requête n'arrivent jamais sur disque ;
  - rétention en mémoire (`HttpConfig::max_retained_bytes`, par shard) : seule une réponse qui peut
    devenir un objet est gardée au-delà de son aperçu (`Retain::Image`, au plus `object_max_bytes`).
    Requêtes, réponses `206` et corps annoncés plus grands que `object_max_bytes` ne gardent que
    l'aperçu (`preview_bytes`, au moins 512 o). Dès que 512 octets sont décodés, un corps sans signature
    d'image retombe à l'aperçu et rend le reste au budget ; un corps qui ne peut plus être gardé en entier
    (budget, taille, trou, décodage arrêté) rend aussitôt ce qui dépasse l'aperçu. Un gros téléchargement
    ne prive donc plus les images servies en parallèle sur le même shard (test e2e sur 1 et 4 shards) ;
  - budget de session : `IngestOptions::max_blob_bytes` (1 Gio) partagé par tous les shards
    (`AtomicU64`), qui ne débite que les fichiers nouveaux (contenu déjà présent gratuit) et seulement
    les objets (`RecordSink::put_object`, méthode par défaut ajoutée au trait, qui délègue à
    `put_blob`) ; les certificats TLS, déjà bornés par leur analyseur, passent par `put_blob` et ne sont
    pas débités. Au-delà, `put_object` renvoie `None` : la transaction garde ses métadonnées. Seule
    exception à l'indépendance vis-à-vis du nombre de shards : quand le budget est atteint, les objets
    retenus dépendent de l'ordre d'arrivée ;
  - table `objects` (migration 0700) : une ligne par SHA-256, dérivée de `http_transactions` par l'étape
    de fin d'import `objects` (ADR-014) ; première apparition = plus petit `(heure de réponse, flow_id,
    seq)`, nombre d'occurrences et dernière heure agrégés ; `id` suit l'ordre d'apparition (clé de
    pagination). Upsert qui conserve les colonnes de miniature. Vue SQL `pictures` (images) comptée par
    l'Overview ; une session importée avant P3.6 la montre « non analysée » ;
  - miniatures (`netsift_engine::thumbs`) : crate `image` avec les seuls codecs purs Rust nécessaires,
    format pris de la signature, `Limits` (16 384 px par côté, 64 Mio d'allocation) vérifiées sur
    l'en-tête avant toute allocation (bombe de dimensions ou de décompression), entrée ≤ 16 Mio, panique
    d'un codec rattrapée (`catch_unwind`). Générées **après** le writer et ses étapes de fin d'import, hors
    des shards (le décodage coûte bien plus que l'analyse), par lots de 256 (keyset sur `id`), sur
    2 threads (certains décodeurs, comme le JPEG progressif, gardent des tampons non comptés), arrêtées
    par l'annulation et après 60 s ; PNG ≤ 320 px dans `thumbs/<aa>/<sha256>.png`, état `ready`/`failed`
    et dimensions dans `objects`. Ce qui reste `pending` (import annulé, délai) est rendu à la demande
    par l'API (au plus 2 décodages simultanés), puis enregistré (fichier, état, dimensions) sauf sur un
    serveur en lecture seule. Le SVG n'est jamais rastérisé (`none`) ;
  - API : `GET /sessions/{id}/objects` (+ `/stats` ; extrémités client et serveur en DTO `Endpoint`), `.../objects/{sha256}/thumb` et `/preview`
    (PNG ré-encodés par nous, 320 et 1 600 px, `image/png` + `nosniff`), `.../objects/{sha256}` en pièce
    jointe toujours typée `application/octet-stream`, `CSP: sandbox`, `nosniff`, `no-store`, nom de
    fichier assaini et extension du type détecté, taille du blob vérifiée (409 sinon) ;
  - UI : les PNG sont lus par `fetch` (jeton en en-tête) puis affichés en URL `data:image/png`, autorisée
    par `img-src` (ADR-006). Une balise `<img src="http://127.0.0.1:…">` exigerait le jeton dans l'URL,
    ce qu'ADR-006 exclut ; `blob:` n'est pas dans la CSP. L'original n'est jamais affiché, seulement
    téléchargé.
- Conséquences : les images apparaissent à la fin de l'import (étape de fin d'import puis miniatures,
  pendant la phase `finishing`) ; une session très riche en images allonge cette phase d'au plus 60 s.
  La mémoire des corps reste bornée par `max_retained_bytes` par shard (un budget global est un suivi de
  P4.2) ; hors images, un corps n'y occupe que son aperçu.

## ADR-017 — Rôles de serveurs dérivés à la lecture (vue SQL `server_evidence`)

- Contexte : P3.8 (Servers). Un rôle d'infrastructure (DNS, DHCP, LDAP, NTP, Kerberos, SMB, HTTP) se
  prouve surtout par des données que d'autres analyseurs stockent déjà (`dns_messages`, `open_ports`,
  `flows`, `smb_sessions`, `smb_announces`, `http_transactions`, `hosts.names`). Seuls DHCP, NTP et
  Kerberos n'avaient aucune table. Matérialiser une table de rôles par une étape de fin d'import
  (ADR-014) aurait dupliqué ces données et obligé à rejouer l'étape à chaque nouvelle source de preuve.
- Décision :
  - l'analyseur `servers` n'enregistre que ce qui manque : `dhcp_messages` (un message par ligne),
    `ntp_responses` et `kerberos_replies` (repliées par serveur, client et type, upserts commutatifs) ;
  - les rôles ne sont **jamais stockés** : la vue `server_evidence (role, ip, kind, count, clients,
    first_ts, last_ts, example)` les dérive à la lecture, une ligne par serveur, rôle et type de preuve
    (`dns_response`, `open_port`, `dns_srv`, `dhcp_offer|ack|nak`, `ntp_response`,
    `kdc_as_rep|tgs_rep|error`, `smb_session`, `browser_server`, `browser_dc`, `http_response`). La vue
    `server_roles` (une ligne par rôle et serveur) alimente le compteur de l'Overview, lu à chaque
    résumé : elle reprend les mêmes sources et conditions en simples `SELECT DISTINCT` (`UNION`), sans
    agrégat ni exemple, et un test vérifie qu'elle donne les mêmes paires que `server_evidence` ;
  - l'API borne les serveurs **par rôle** en SQL (`row_number() OVER (PARTITION BY role ...)`), après
    le filtre de catégorie : un balayage HTTP de milliers de répondeurs ne masque jamais DHCP ou
    Kerberos. Un serveur absent de `hosts` (sans catégorie stockée) passe le filtre SQL et l'API le
    filtre d'après son adresse ;
  - DHCP relayé : quand les deux étapes d'une réponse sont capturées (serveur vers relais, puis relais
    vers client, émise depuis `giaddr`), l'étape du relais n'est pas comptée ;
  - LDAP n'a pas de parseur ici : port 389/636/3268/3269 vu ouvert, ou cible d'un SRV `_ldap._tcp` /
    `_gc._tcp` dont le nom a été appris par un hôte (`hosts.names`, rempli par l'étape `dns`) ;
  - seule étape de fin d'import : `servers` (après `dns`, pour que le remplissage de `hosts.names`
    reste déterministe quand un hôte atteint la limite de noms), qui apparie le nom d'hôte DHCP (option 12, souvent dans un
    DISCOVER/REQUEST diffusé) à l'adresse de l'ACK de la même transaction (xid, MAC) et complète
    `hosts.names` des hôtes déjà vus, comme l'étape `dns` ;
  - la migration 0800 ajoute deux index couvrants sur des tables d'autres analyseurs
    (`dns_messages_responder`, `http_transactions_server` partiel) pour que la vue reste indexée ;
  - session mise à niveau (ADR-013) : `server_evidence` figure dans `meta.schema.tables_added_after_import`,
    l'API répond `analyzed: false` sans rien lister (pas de demi-résultat DNS/SMB) et l'Overview affiche
    le module « non analysé ».
- Conséquences :
  - une nouvelle preuve est une branche `UNION ALL` de plus dans une nouvelle migration (la vue est
    recréée), sans réimport si ses données existent déjà ;
  - coût : chaque lecture de la vue Servers évalue `server_evidence` une fois (agrégats indexés, une
    sous-requête corrélée par serveur pour les exemples), le résumé d'Overview n'évalue que
    `server_roles`. **Mesure sur une session de 10 M paquets à faire en P4.2** ;
  - les index `dns_messages_responder` et `http_transactions_server` appartiennent à 0800 : une future
    migration DNS ou HTTP qui recrée sa table (`CREATE TABLE ... AS`, copie puis renommage) doit les
    recréer. Sur une session ancienne mise à niveau à l'ouverture (ADR-013), la migration 0800
    construit l'index de `dns_messages` (lecture complète de la table, quelques secondes sur des
    millions de transactions) pendant la première ouverture ;
  - les tables lues par la vue ne peuvent plus être renommées sans recréer la vue (SQLite réécrit les vues
    lors d'un `ALTER TABLE ... RENAME`) ; une migration qui supprime une de ces tables doit aussi supprimer
    ou recréer la vue.

- Mise à jour P4.2 (ADR-023) : la vue dérivait les rôles à chaque lecture (1,1 s pour la vue Servers,
  250 ms pour les rôles du graphe et 320 ms de chaque résumé de session sur 8,9 M paquets). Depuis la
  migration 0801, les deux vues gardent leur SQL sous les noms `server_evidence_source` et
  `server_roles_source`, et l'étape de fin d'import `servers` (version 2) les copie dans des tables qui
  portent les anciens noms : les lectures sont inchangées, une source de preuve ajoutée plus tard
  demande une nouvelle version de l'étape.

## ADR-018 — Graphe Network : graphe borné, replié en fin d'import, disposition en Web Worker

- Contexte : P3.9. Une session peut compter des milliers d'hôtes ; sigma.js (WebGL) reste fluide jusqu'à
  quelques milliers de nœuds, mais le graphe devient illisible bien avant (défaut principal de la
  référence) ; la disposition ForceAtlas2 bloque le fil principal si elle y tourne ; la CSP desktop
  (`script-src 'self'`, ADR-006) et le prototype gelé de Tauri contraignent les dépendances. Une
  première version repliait le graphe à la lecture depuis `conversations` (trois à quatre parcours par
  requête) : environ 1 s par requête à 50 000 conversations et 17 s à 500 000, mesurés en revue
  (SQLite 3.50, cache chaud), loin de la cible de 300 ms. Même le seul cumul des octets par adresse
  coûte environ 1 s à 500 000 conversations.
- Décision :
  - **matérialisation en fin d'import** : l'étape `network` (`SESSION_FINALIZERS`, ADR-014) replie
    `conversations`, `hosts` et `host_traffic` dans les tables de `0900_network.sql`. Les arêtes y sont repliées par (nœud client, nœud serveur, groupes de protocoles en masque de bits,
    catégories des deux extrémités, IPv6) : une requête lit quelques milliers de lignes (table
    `network_edges`, index pour le reste) et finit le repli en mémoire. Résultat déterministe (égalités
    départagées par l'adresse), idempotent, indépendant de l'ordre d'arrivée ; une session mise à niveau
    rejoue l'étape à l'ouverture (ADR-013) ;
  - **mémoire de l'étape bornée quel que soit le nombre d'hôtes** : un scan ou un flood à sources
    usurpées peut amener des millions d'adresses, et un import tourne avec `temp_store = MEMORY` (un tri
    ou un `GROUP BY` SQLite garderait alors toutes les lignes en mémoire). L'état par hôte vit donc dans
    `network_hosts`, sur disque, et aucune instruction ne trie ni ne groupe une table d'hôtes ou de
    conversations : (1) lecture de `conversations` dans l'ordre de stockage, octets et groupes cumulés
    par adresse dans la table de travail `network_ends` (un upsert par extrémité), puis fusion avec
    `hosts`, les deux lus dans l'ordre des adresses par index, un hôte à la fois en mémoire, inséré dans
    l'ordre de la clé primaire ; (2) une passe dans l'ordre des rangs (index `network_hosts_bytes`) à état constant
    (compteur par groupe et par pays), qui ne met à jour que les hôtes relus par le graphe (hôtes à clé,
    30 premiers de chaque pays) ; (3) une passe sur `conversations`, extrémités trouvées par clé
    primaire, repli dans des tables de hachage indexées par clés de nœud (hôtes à clé, pays, « autres »,
    hôtes dépliables) ; (4) comptage des hôtes par clé de nœud sur un simple parcours. Tests : identité
    avec une implémentation de référence en mémoire sur une session aléatoire pleine d'égalités,
    idempotence, indépendance à l'ordre d'arrivée, plans de requête sans tri, tailles des tables en
    mémoire identiques à 1 000 et 10 000 adresses usurpées. Coût : un passage par SQLite par extrémité
    et par hôte, plus lent que l'agrégation en mémoire de la première version (3,8 s à 500 000
    conversations, mesurés sur une base en mémoire), mais le pic de mémoire de l'étape reste de
    quelques Mio à 650 000 hôtes ;
  - **hôtes à clé** : un hôte garde son adresse comme clé s'il est parmi les 150 plus volumineux, ou
    parmi les 150 plus volumineux ayant l'un des groupes de protocoles. Les N premiers hôtes ayant du
    trafic qui passe un filtre protocole sont donc toujours à clé (un hôte dans les N premiers d'un
    filtre l'est aussi dans chacun de ses groupes). Les autres hôtes publics géolocalisés sont repliés
    par pays, le reste dans « autres » ;
  - **bornes** : en mode hôtes, les `limit` premiers hôtes (40 par défaut, 10 à 150) qui passent les
    filtres, classés par octets toutes conversations confondues, ont leur nœud, les autres hôtes publics
    forment un nœud par pays (15 au plus, les plus gros), le reste un nœud « autres ». Un pays déplié
    (`expand`) ajoute ses 30 plus gros hôtes (table `network_expand`, leur trafic retiré du nœud pays).
    En mode pays : un nœud par pays, plus « LAN et local » et « pays inconnu ». Au plus 400 arêtes non
    orientées, les plus volumineuses ; les orphelins (hôtes sans trafic retenu par le filtre protocole)
    sont comptés, et 30 au plus sont listés sur demande ;
  - **filtre protocole** : une conversation est retenue si elle porte une étiquette d'un des groupes
    choisis (DNS, HTTP, HTTPS = `tls`, SSH, FTP, Telnet, RDP, SMB = `smb` + `netbios`, TCP, UDP,
    Autres) ; ses octets comptent en entier, `conversations` ne les ventilant pas par protocole (l'UI
    le signale). Le filtre de catégorie garde les arêtes dont les deux extrémités passent ;
  - **disposition** : ForceAtlas2 de `graphology-layout-forceatlas2`, itérations fixes (150 à 600 selon
    la taille), départ déterministe (cercle par rang), puis figée. Elle tourne dans un worker module
    servi par l'origine de l'application (`new Worker(new URL('./layout.worker.ts', import.meta.url))`),
    pas dans le worker `blob:` fourni par la bibliothèque, que `script-src 'self'` refuse ; repli sur le
    fil principal si le worker manque, échoue ou ne répond pas en 5 s (graphe borné, quelques dizaines
    de ms) ;
  - **repli sans WebGL** : la vue teste un contexte WebGL ; sans lui (webview sans accélération), et
    sous 768 px, elle liste les liens classés par octets au lieu d'un canevas vide ;
  - sigma reste en 3.0.2 (`docs/STACK_VERSIONS.md`) ; la 4.0, publiée fin octobre 2026, change d'API et
    fera l'objet d'une montée de version dédiée. Les nœuds sont des disques colorés par catégorie
    d'adresse : la forme par catégorie (`NodeShape` de la palette) demande des programmes WebGL
    sigma dédiés, reportés. L'export PNG/SVG de la spec est reporté.
- Mesures (test `network::tests::timings`, build release, base sur disque avec les réglages d'un import
  (WAL, cache de 64 Mio, `temp_store = MEMORY`), session synthétique : 500 hôtes LAN, 20 pays,
  7 combinaisons de protocoles, 40 % d'adresses publiques distinctes) :

  | Conversations | Hôtes | Étape de fin d'import | Pic mémoire de l'étape | Graphe par défaut | HTTPS | Dépliage + orphelins | Pays | Détail d'hôte |
  |---|---|---|---|---|---|---|---|---|
  | 50 000 | 17 000 | 0,4 s | + 4 Mio | 21 ms | 6 ms | 21 ms | 2 ms | 1 ms |
  | 500 000 | 162 000 | 5,7 s | + 4 Mio | 35 ms | 9 ms | 30 ms | 2 ms | 7 ms |
  | 2 000 000 | 648 000 | 33 s | + 3 Mio | 32 ms | 11 ms | 35 ms | 3 ms | 37 ms |

  À 2 000 000 conversations, l'étape se partage entre les hôtes (17 s), le repli (14 s) et les rangs
  (2 s) : les lectures par clé débordent du cache de pages.

  Avant : environ 1 s (50 000) et 17 s (500 000) par requête par défaut.
- Conséquences : les requêtes du graphe ne dépendent plus du nombre de conversations mais du nombre de
  clés repliées (`network_edges` : environ 21 000 lignes à 500 000 conversations) ; l'import paie
  l'étape une fois, dans sa phase `finishing` (environ 11 µs par conversation à 500 000, 16 µs à
  2 000 000). Les nombres d'hôtes par
  nœud ne tiennent pas compte du filtre de catégorie au-delà des deux extrémités d'une arête (un hôte
  dont toutes les conversations sont écartées par ce filtre n'est ni dessiné ni orphelin) ; les
  étiquettes de protocole d'un nœud pays dont on a déplié des hôtes peuvent garder celles de ces hôtes.
  Une requête abandonnée par l'UI n'interrompt pas son calcul côté serveur (borné à quelques dizaines
  de ms). Les rôles serveur d'un hôte (`roles`, ADR-017) sont lus à la requête dans la vue
  `server_roles`, pour les seuls hôtes dessinés (au plus 210) ou détaillés ; leur coût sur une grosse
  session est à mesurer avec celui de la vue (P4.2). Ils s'affichent en badges dans le panneau de
  détail ; la forme « serveur » du nœud reste reportée avec les formes par catégorie.

## ADR-019 — Identifiants : table `credentials` repliée par empreinte, secrets servis à la demande

- Contexte : P3.7 (Credentials). Depuis P3.5, `Record::Credential` est un contrat commun à tous les
  émetteurs, abandonné par le moteur faute de table. Les secrets en clair (FTP, SMTP, HTTP Basic, SNMP...)
  et le matériel récupérable hors ligne (NetNTLM, CRAM-MD5) sont les données les plus sensibles de
  l'application ; certains se répètent à chaque paquet (community SNMP d'un poller, en-tête Basic de
  chaque requête).
- Décision :
  - **émetteurs** : `smb` (NTLMSSP, P3.5), `http` (`Authorization` / `Proxy-Authorization` Basic,
    NTLM / Negotiate apparié au CHALLENGE du `WWW-Authenticate` précédent de la connexion, formulaires
    `application/x-www-form-urlencoded` et chaînes de requête ayant un champ de mot de passe) et le nouvel
    analyseur `credentials` (FTP `USER`/`PASS`, SMTP `AUTH`, POP3 `USER`/`PASS`/`APOP`/`AUTH`, IMAP
    `LOGIN`/`AUTHENTICATE` avec SASL PLAIN, LOGIN et CRAM-MD5, LDAP simple bind via `ldap-parser`, SNMP
    v1/v2c via `snmp-parser`). Reconnaissance par port connu (les deux extrémités sont essayées pour une
    connexion prise en cours de route). Une identification attend la réponse du serveur à la commande
    qui l'a complétée pour noter `result = accepted | rejected` (sinon émise sans résultat en fin de
    flux). Au plus 128 identifiants par flux, communities SNMP comprises (compteur par flux UDP) ;
    lignes (4 Kio), messages BER (4 Kio, au-delà ils sont sautés sans être mis en mémoire) et liaisons
    LDAP en attente (8) bornés. Un défi CRAM-MD5 qui n'est pas du base64 valide ne donne pas de ligne
    hashcat ; une réponse CRAM-MD5 sans séparateur ne donne pas de compte ;
  - **stockage** : migration 0600, table `credentials` `WITHOUT ROWID`, clé `fingerprint` = SHA-256
    (calculé par le moteur, champs préfixés par leur longueur) du protocole, du type, des IP client et
    serveur, du port serveur, de l'identité (compte, domaine), du secret et de la ligne hashcat. Les
    observations identiques sont **repliées** : `seen_count` additif, `first_ts`/`last_ts` min/max, et le
    flux, le port client, la station et les détails de l'observation la plus ancienne (départage par
    identifiant de flux puis détails), upsert commutatif donc indépendant des shards et du découpage. Les
    détails non secrets sont un tableau JSON de paires `[clé, valeur]`. Aucune étape de fin d'import ;
  - **identifiant public** : l'empreinte dérive du secret sans clé (un dictionnaire retrouverait une
    community ou un mot de passe faible à partir d'elle) : elle ne sort jamais de la base (ni API, ni
    curseur de pagination, ni `Debug`). Une entrée est désignée par `id`, 16 octets aléatoires en hexa
    (`randomblob`) fixés par la première insertion et jamais modifiés : liste, URL de détail, `ids=` de
    l'export et curseur keyset (`first_ts, id`). Alternative écartée : un HMAC de l'empreinte avec une clé
    aléatoire par session dans `meta`, déterministe mais qui oblige à distribuer la clé aux shards, pour
    un gain nul (l'identifiant n'a pas à être stable d'un import à l'autre) ;
  - **API** : la liste (keyset `first_ts, id`, filtres `protocol`, `state`, `mode` en clauses
    statiques indexées), les statistiques et les chemins agrégés client -> protocole -> serveur (top N
    + « autres ») ne lisent **jamais** les colonnes `secret` et `hashcat_line`. Le secret d'une entrée
    est servi par `GET /credentials/{id}` (dépliage d'une carte) ; l'export par
    `GET /credentials/export?format=csv|hashcat` (sélection `ids=`, 500 au plus, ou filtres), jamais
    tronqué : au-delà de 10 000 entrées correspondantes il est refusé (400) et l'UI le dit dans la
    confirmation au lieu de proposer l'export,
    en pièce jointe `no-store` + `CSP: sandbox`. Un fichier hashcat ne contient qu'un mode (`mode=`
    obligatoire), une ligne par entrée. En CSV, une cellule commençant par `=`, `+`, `-`, `@`, tabulation
    ou retour chariot reçoit une apostrophe initiale (pas d'évaluation de formule dans un tableur) : la
    valeur exacte reste disponible dans le détail et l'export hashcat. Routes en `GET` : elles marchent
    sur un serveur `--read-only` ;
  - **journaux** : `Credential`, `CredentialRow` et `CredentialSecret` ont un `Debug` manuel qui masque
    secret, ligne hashcat et empreinte ; l'état interne des analyseurs (tampons de lignes et BER, flux en
    cours, community SNMP) n'affiche que des longueurs et compteurs. Aucune route ni aucun analyseur ne
    journalise un identifiant. Un test d'intégration
    (`netsift-engine/tests/credentials_logs.rs`) capture tout `tracing` (niveau TRACE) pendant un import
    de tous les émetteurs et y cherche chaque secret stocké ;
  - **UI** : `SecretValue` masqué par défaut ; l'export demande une confirmation et laisse un bandeau
    « contient des données sensibles » tant que la vue est ouverte.
- Conséquences :
  - une entrée regroupe des observations de plusieurs flux : son `flow_id` et ses détails (verdict du
    serveur, version SNMP, type de PDU) sont ceux de la première. Un second essai avec le même secret
    refusé puis accepté reste une seule entrée avec le verdict du premier ;
  - un SNMP `SetRequest` n'est pas distingué d'un `GetRequest` à communauté égale (même entrée, PDU de la
    première observation) ;
  - les formulaires JSON, HTTP Digest, Kerberos (AS-REQ pré-authentifié, mode 7500/18200), SASL NTLM / GSS
    dans LDAP et SMTP, Telnet et les poignées de main Wi-Fi ne sont pas encore émis ; `handshakes` vaut 0 ;
  - sessions mises à niveau (ADR-013) : la table créée à l'ouverture est vide, l'Overview affiche le module
    « non analysé » et `GET /credentials/stats` répond `analyzed: false`.

## ADR-020 — Fuzzing : crate `fuzz/` hors workspace, feature `fuzzing`, outils épinglés dans le cache

- Contexte : P4.1. Les captures sont des entrées hostiles ; chaque parseur et chaque analyseur doit être
  fuzzé (cargo-fuzz, libFuzzer), ce qui exige une nightly et des drapeaux d'instrumentation, alors que le
  workspace est épinglé sur la stable 1.99.1. Beaucoup de parseurs sont privés à leur module (NTLMSSP,
  PDU SMB, datagrammes NetBIOS, communautés SNMP, identifiants HTTP). L'image de dev n'a pas de nightly,
  son `RUSTUP_HOME` n'est pas inscriptible par l'utilisateur du conteneur et le conteneur est éphémère.
- Décision :
  - **crate `fuzz/` hors workspace** (`exclude` du `Cargo.toml` racine, son propre `[workspace]` et son
    `Cargo.lock`) : 17 cibles au niveau de l'API la plus basse et pure possible, plus des cibles qui
    pilotent les analyseurs par leur interface publique `Analyzer`, comme le moteur (`on_stream` direct
    ou table de flux alimentée par des trames forgées), et une cible de bout en bout sans SQLite. Il
    dépend de `analyze`, `capture`, `engine`, `geo` ; `fixtures` en dépendance de développement pour le
    générateur de graines (`examples/gen_corpus.rs`, depuis ADR-035 `examples/gen_corpus/`), qui reproduit les formats d'entrée des cibles :
    aucun corpus binaire n'est commité. `./x.sh check` n'est pas concerné ;
  - **feature `fuzzing` comme seule porte** vers les parseurs privés : `netsift_analyze::fuzz`, module
    `#[doc(hidden)]` compilé seulement avec la feature (et en test), qui enveloppe chaque parseur
    (`ntlmssp`, `smb`, `snmp`, `http_auth`) sans rien renvoyer d'interne ; les modules concernés passent
    `pub(crate)`. Jamais activée par l'application ; compilée par le clippy du gate (`--all-features`),
    donc maintenue. Une nouvelle cible sur un parseur privé ajoute une fonction à ce module plutôt que
    d'élargir l'API publique ;
  - **outils épinglés dans le cache** : `scripts/ct/fuzz.sh` fixe `NIGHTLY` et `CARGO_FUZZ_VERSION`
    (source unique, lue aussi par la CI), installés une fois dans `/cache/tools` (un `RUSTUP_HOME` à part,
    la stable de l'image n'est pas touchée), builds instrumentés dans `<target du worktree>/fuzz`, sans
    sccache ; `--target x86_64-unknown-linux-gnu` forcé (le cargo-fuzz précompilé est musl). Campagnes par
    `./x.sh fuzz all <durée>` : un processus par cible, cœurs - 2 à la fois, bilan dans `.artifacts/fuzz/` ;
  - **CI facultative** : job `fuzz` de `ci.yml`, sur `main` et à la demande seulement (60 s par cible,
    même script hors conteneur via `scripts/ci/fuzz.sh`) ; il ne ralentit pas la validation des branches.
- Conséquences :
  - un crash se corrige dans le parseur (commit `fix(<scope>)` séparé) avec un test unitaire de
    régression sur l'entrée minimisée (`./x.sh fuzz tmin`) ; le corpus vivant reste local ;
  - changer de nightly ou de cargo-fuzz se fait dans `scripts/ct/fuzz.sh` seulement ; une nightly trop
    ancienne pour l'édition ou les fonctions utilisées par le workspace casse les cibles, pas le gate ;
  - le gate (`./x.sh check`, job Rust de la CI) vérifie `fuzz/` sur la stable : format, `cargo check
    --locked --all-targets` et tests de sa bibliothèque (pas de clippy) ; `fuzz/Cargo.lock`, commité,
    suit la version des crates `netsift-*` (mis à jour par `scripts/release.sh`). À formater avec
    `./x.sh cargo fmt --manifest-path fuzz/Cargo.toml`. Procédure et résultats : `docs/FUZZING.md` ;
  - le job `fuzz` de la CI rend `main` rouge si une cible plante en 60 s : assumé, comme un test cassé.

## ADR-021 — Save PCAP : export pcapng par job en arrière-plan, sources vérifiées

- Contexte : P4.3. L'utilisateur veut récupérer les paquets d'une session, d'une plage horaire ou d'un
  flux dans un pcapng. Les captures ne sont jamais copiées (seuls leurs chemins et empreintes sont en
  base) ; une session peut peser plusieurs Gio et un export durer des minutes ; le desktop ne peut
  ouvrir que `<données>/exports` (ADR-012) ; la webview desktop ne peut pas télécharger une URL qui
  exige le jeton en en-tête.
- Décision :
  - **writer maison** `netsift_capture::writer::PcapNgWriter`, écrit d'après la spécification pcapng
    (pas de code porté) : SHB petit-boutiste, un IDB par couple (linktype, snaplen) émis juste avant
    son premier paquet, `if_tsresol = 9`, EPB avec longueur d'origine. `pcap-file` n'est pas une
    dépendance du dépôt (les lecteurs sont déjà écrits à la main, ADR de P1.1) et n'apporte rien pour
    trois types de blocs ; l'aller-retour est vérifié avec nos lecteurs ;
  - **relecture par le lecteur de l'import** : le moteur reconstruit le `ChunkGroup` à partir de la
    table `chunks`, dans l'ordre des identifiants, sans `ChunkGroup::new` (qui retrierait) ; les chunks
    hors de la demande (`[first_ts, last_ts]` disjoint) et les doublons y figurent comme membres
    `Skipped`, donc jamais ouverts, et l'ordre de sortie est celui de `ChunkSetSource` (fusion k-voies,
    égalités par chunk puis position). `ChunkSetSource` rend chaque fichier dans l'ordre du fichier :
    la lecture ne s'arrête au premier paquet postérieur à la fin, et un flux n'est borné en bas par
    son `first_ts` (heure de son premier paquet *lu*, pas la plus petite), que si l'import a lu la
    session dans l'ordre des horodatages (`read_in_time_order` : aucune anomalie `out_of_order`,
    `timestamp_backwards` ou `merge_fanout_limit`, liste d'anomalies non tronquée par
    `limit_reached`, statistiques de fin d'import présentes). Sinon, aucun arrêt anticipé, et un flux
    est choisi par sa fenêtre de chunks (sans borne basse) et son 5-tuple. `max_backstep_ns` n'est
    pas utilisé comme marge : il ne mesure que le recul observé à la sortie de la fusion ;
  - **erreurs de lecture** : les anomalies `read_error` et `skipped_record` rencontrées pendant la
    relecture (fichier inchangé mais corrompu, que l'import a lu de la même façon) sont comptées dans
    `ExportReport::read_errors` et `ExportJob.read_errors`, affichées dans l'UI et par la CLI : un
    export incomplet ne passe pas pour complet ;
  - **flux d'une conversation** : `GET /sessions/{id}/connections/{conversation}/flows`, servi par
    l'index `flows_conversation (src_ip, dst_ip, first_ts)` de la migration 0401 (appliquée à
    l'ouverture des sessions existantes, ADR-013) : pagination keyset sans tri temporaire ;
  - **sources vérifiées deux fois** par `chunkset::probe_file` (même sonde que l'inventaire) : avant la
    lecture (taille, date de modification, empreinte des 64 premiers Kio, en-tête lisible), d'où une
    erreur problem+json synchrone (409 `export-source-missing` ou `export-source-modified`, détail
    limité au nom du fichier), puis après la lecture, avant de publier le fichier : une source remplacée
    pendant l'export fait échouer le job. Seuls les chunks relus sont vérifiés ;
  - **job en arrière-plan interrogé par polling** : `POST /sessions/{id}/exports/pcap` planifie et
    vérifie dans `spawn_blocking`, répond 202 avec le job, puis un thread dédié écrit le fichier (le
    runtime async n'est jamais bloqué). L'UI interroge `GET /sessions/{id}/exports` toutes les 500 ms
    tant qu'un job tourne ; `POST /exports/{job}/cancel` arrête la lecture (jeton vérifié à chaque
    paquet). Le SSE de l'import a été écarté : il sert un flux d'anomalies et d'événements, alors qu'un
    export n'a qu'un état court à relire, que le polling donne avec un cache TanStack Query ordinaire et
    qui survit à la fermeture du dialogue. Au plus 2 exports simultanés (409 `too-many-exports`) ; les
    jobs vivent en mémoire (32 terminés gardés), les fichiers restent ;
  - **fichier** : `<données>/exports/netsift-<session>-<portée>-<job>.pcapng`, nom généré par le serveur
    à partir de l'ULID de session, de la portée et des 8 derniers caractères de l'ULID du job (aucun
    champ du client, champs inconnus ignorés), écrit en `<nom>.part` (`create_new`), `fsync`, renommé,
    jamais écrasé. Le `.part` est supprimé à l'erreur et à l'annulation (garde `Drop`) ; les orphelins
    (arrêt brutal) au démarrage d'un serveur non `--read-only`. L'arrêt de l'API annule les exports et
    les attend avec les imports (`STOP_LIMIT`) ; la fermeture du desktop ne demande pas de confirmation
    pour un export (rien n'est perdu que l'on ne puisse relancer) ;
  - **livraison** : desktop, « Ouvrir le dossier » par la commande `plugin:opener|open_path` sur le
    dossier des exports (permission existante `opener:allow-open-path`, aucune capability ajoutée) ;
    web, lien same-origin `GET /exports/{job}/file` que le navigateur télécharge lui-même (le proxy Vite
    ajoute le jeton), servi en flux par blocs de 256 Kio, `application/octet-stream`, `attachment`,
    `CSP: sandbox`, `nosniff`, `no-store` ;
  - **flux** : retrouvé par sa ligne `flows` (5-tuple, premier et dernier horodatage), jamais en
    recalculant un identifiant ; les deux sens, même décodage que la table de flux. Fragments IP : le
    premier fragment est reconnu par ses ports, les suivants par (source, destination, identification),
    avec 30 s de marge avant le début du flux (la table date un datagramme par son dernier fragment) ;
  - serveur `--read-only` : la route `POST` est refusée comme toute mutation ; la CLI
    `netsift export pcap` appelle le même code moteur et refuse, comme l'API, une session `importing`
    ou `failed`. Le nom du fichier et le `flow_id` du job viennent de l'identifiant analysé (`+5` ou
    des zéros en tête ne passent jamais dans le nom).
- Conséquences :
  - limites : deux flux successifs de même 5-tuple dont les fenêtres se recouvrent (port réutilisé
    aussitôt, horodatages identiques) ne se distinguent pas, l'export de l'un contient l'autre ; un
    fragment arrivé avant son premier fragment n'est pas inclus ; sur une session lue hors de l'ordre
    des horodatages, l'export d'un flux peut contenir un flux antérieur de même 5-tuple présent dans
    les chunks relus, et l'export relit tous les chunks jusqu'à la fin demandée ; le snaplen d'une
    interface autre que la première d'un chunk pcapng n'est pas connu (écrit 0) ;
  - une session mono-fichier relit le fichier depuis le début même pour un flux tardif (pas d'index
    d'offsets) ; seul le découpage en chunks évite de relire ce qui précède ;
  - les fichiers d'export s'accumulent dans `exports/` (aucune purge automatique, en mode web
    compris) ; `ExportJob.folder` et `path` exposent des chemins absolus de la machine, sans risque
    hors de l'API locale authentifiée.

## ADR-022 — Identifiant de flux = index de trame global de son premier paquet

- Contexte : P4.7, trouvé par la revue de P4.1. `FlowId::derive(clé, premier_ts)` (FNV-1a 63 bits de
  la clé orientée et de l'horodatage du premier paquet) donnait le même identifiant à deux instances
  successives d'un même 5-tuple ayant le même premier horodatage : connexion fermée puis nouveau SYN,
  éviction LRU puis reprise, capture à horodatages constants ou forgée. Sans erreur visible, `flows`
  fusionnait les compteurs par maximum, `http_transactions` rejetait le second flux
  (`UNIQUE (flow_id, seq)`), `tls_sessions` l'ignorait (`DO NOTHING`) et `smb_sessions` fusionnait les
  sessions. Ajouter l'index de trame au hachage aurait laissé des collisions 63 bits, rares mais
  provocables par une entrée hostile (FNV n'est pas résistant aux collisions), donc un traitement de
  repli à concevoir.
- Décision :
  - **l'identifiant d'un flux est l'index de trame global de la trame qui l'a créé**
    (`FlowId::from_first_frame`, `PacketCtx::frame` de son premier paquet ; pour un flux ouvert par un
    datagramme IP réassemblé, la trame du fragment qui l'a complété), sans hachage. Le lecteur du
    moteur numérote les trames une seule fois, dans l'ordre de lecture et avant la répartition en
    shards ; une trame crée au plus un flux (`FlowTable::handle` n'appelle `create` qu'une fois). Deux
    instances distinctes ont donc toujours des identifiants distincts et **aucune collision n'est
    possible** : il n'y a ni détection au writer ni identifiant de repli à prévoir. Contrat de
    `FlowTable::process` : un index de trame distinct par appel (le moteur, les tests et `fuzz/` le
    respectent) ;
  - **déterminisme** : l'index est celui du flux de paquets délivré par `ChunkSetSource`, après
    l'exclusion des chunks en double (jamais lus) et la fusion k-voies des chunks qui se chevauchent
    (ordre `(ts, chunk, offset)`). Il ne dépend pas du nombre de shards. Il est identique entre un
    fichier unique et le même trafic découpé en chunks dès que les deux délivrent les paquets dans le
    même ordre, ce qui est déjà la condition pour que l'analyse soit la même (réassemblage TCP,
    appariements) : découpage séquentiel, chunks qui se chevauchent sans égalité d'horodatage entre
    fichiers, chunks d'horodatage constant (départage par numéro de chunk) ;
  - **pas de migration** : les sessions déjà importées gardent leurs identifiants hachés ; aucun code
    ne recalcule un `FlowId` depuis la base (les tables le stockent, l'API le lit). Les deux schémas
    d'identifiants coexistent sans conflit puisqu'un identifiant n'est comparé qu'à l'intérieur d'une
    session.
- Conséquences :
  - les identifiants deviennent petits et suivent l'ordre de création des flux (insertions plus
    locales dans l'index de `flows`) ; le tri par `flow_id` utilisé pour départager (objets, identifiants)
    reste déterministe ;
  - l'identifiant change si l'ordre délivré change : import d'un sous-ensemble des chunks, horodatages
    égaux entre chunks qui se chevauchent rangés autrement que dans le fichier unique, dépassement de
    `ReadOptions::max_open` (paquets délivrés hors ordre). L'ancien schéma résistait à ces
    réordonnancements entre flux mais pas aux collisions ; l'identifiant n'a pas à être stable d'un
    import à l'autre ;
  - un identifiant ne doit jamais être réutilisé dans une session : les clauses `ON CONFLICT` de
    `flows` (maximum des compteurs) et de `tls_sessions` (`DO NOTHING`) ne servent qu'aux rejeux et à
    la commutativité entre shards, et fusionneraient ou ignoreraient sans erreur un second flux. En
    particulier, l'ajout de chunks à une session existante (phase 5, `docs/CHUNKED_CAPTURES.md`) devra
    reprendre le compteur de trames au nombre de paquets déjà importés au lieu de repartir de 0 ;
  - tests : dérivation (`netsift-flow/src/api.rs`), table de flux (réouverture et éviction à horodatage
    constant, 1 à 7 tables, propriété « jamais deux fois le même identifiant » sur du trafic hostile,
    `netsift-flow/tests/identity.rs`) et bout en bout HTTP, TLS, SMB et éviction, fichier unique,
    chunks qui se chevauchent avec un doublon, 1 à 7 shards (`netsift-engine/tests/flow_identity.rs`).

## ADR-023 — Index et agrégats construits en fin d'import

- Contexte : P4.2. Le banc de 5 Go de trafic mixte synthétique (`./x.sh bench`, `docs/PERFORMANCE.md`)
  importait à 9,2 Mo/s sur 4 cœurs (578 s), le writer SQLite occupé à 94 % et les shards à 5 %, et
  18 requêtes de vue sur 76 dépassaient 300 ms sur la session obtenue (8,9 M paquets). Le writer
  passait l'essentiel de son temps à entretenir, ligne à ligne et dans le désordre, les index
  secondaires (dix sur `flows`) et les deux index trigram HTTP, puis à réécrire leurs pages à chaque
  commit ; les vues lisaient des agrégats recalculés à chaque requête (série temporelle d'une semaine,
  rôles de serveurs, totaux).
- Décision :
  - **index secondaires différés** (`netsift_store::deferred`) : une session ouverte en mode `Import`
    supprime tous ses index non uniques après avoir noté leur définition dans `meta`
    (`import.deferred_indexes`) ; la première étape de fin d'import, `indexes`, les recrée (un tri
    chacun) avant les étapes qui les lisent (`dns`, `servers`, `objects`, `network` la citent dans
    `after`). Les index uniques et ceux des clés primaires et contraintes `UNIQUE` restent : les
    upserts en ont besoin. Seules des instructions `CREATE INDEX` sont exécutées depuis `meta` ;
  - **index de recherche HTTP en fin d'import** (0201) : plus de déclencheurs ; l'étape `http`
    reconstruit `http_transactions_fts` et `http_headers_fts`. Le `SAVEPOINT` du writer autour de
    chaque transaction HTTP forçait FTS5 à écrire puis fusionner un segment par transaction ;
  - **agrégats matérialisés** : `timeseries_minute` et `timeseries_hour` plus les totaux dans `meta`
    (0002, étape `timeseries` ; `resample` lit la table la plus grossière dont la largeur divise celle
    du pas, repli sur la table à la seconde tant que l'étape n'a pas tourné) ; rôles de serveurs
    (0801, ADR-017 mis à jour). P4.8 ajoute, sur le même modèle : rang de chaque serveur dans son rôle
    (`server_ranks`, 0802, étape `servers` version 3 ; vue Servers sans filtre de catégorie), conversations
    par paire de catégories de leurs extrémités (`conversation_categories`, 0402, étape `connections`) et
    ports ouverts par hôte avec sa catégorie (`open_port_hosts`, 0402, étape `ports`). Les comptes par
    catégorie servent aussi à choisir le plan du filtre de catégorie de Connections : sondage de `hosts`
    par clé primaire dans l'ordre de tri quand les catégories couvrent beaucoup de conversations, recherche
    par index des conversations de leurs hôtes sinon (la page la plus coûteuse de chaque plan reste sous
    1 ms sur le banc, contre 0,7 à 2,7 s avec le mauvais) ;
  - **filtres actifs seulement** (`query::Conditions`) : une condition `?n IS NULL OR col = ?n` est
    évaluée ligne à ligne et SQLite ne peut pas utiliser l'index d'un filtre peut-être inactif ; les
    listes HTTP, DNS, Connections et Open Ports ne composent plus que les fragments constants des
    filtres actifs (jamais de saisie dans le texte SQL), chacun vérifié contre l'ancien SQL ;
  - **réglages d'import** : cache de pages de 256 Mio, point de contrôle du WAL tous les 128 Mio,
    transactions de 200 000 lignes ou 1 s ; les étapes de fin d'import trient avec des fichiers
    temporaires (`temp_store = FILE`) et 4 threads ;
  - **bornes mémoire globales** : rétention de corps HTTP (128 Mio), décodeurs (256, dont 8 brotli) et
    tampons TCP hors ordre de toutes les connexions (256 Mio, `FlowConfig::max_buffered_bytes`, au
    moins `max_stream_buffer` par shard pour qu'un flux puisse toujours utiliser sa propre borne) sont
    partagés entre les shards par le moteur, comme `max_flows` : le total ne croît plus avec le nombre
    de cœurs, le résultat ne dépend du nombre de shards que lorsqu'une borne est atteinte. Deux formes dans
    `netsift_analyze_core::bounds` : une part fixe par shard (`shard_share`) ou un compteur atomique commun
    (`SharedBudget`, recréé à chaque import par le `for_import` du groupe, rendu par `Lease` à la fin de ce
    qu'il borne). Le compteur commun sert quand le trafic se concentre dans un shard (tous les flux d'une
    paire d'adresses y vont) : budgets de 128 Mio des données FTP et SMB, sessions et flux de données FTP suivis
    (4 096 et 1 024), transcriptions Telnet en cours (64 Mio, P7.4 : auparavant 32 Mio par shard) ;
  - les analyseurs `core`, `connections` et `ports` vident leurs agrégats toutes les heures de temps
    paquet (au lieu de chaque minute) ; la mémoire reste bornée par `max_pending`.
- Conséquences :
  - import de 5 Go sur 4 cœurs en 95 s au lieu de 578 (56 Mo/s au total, 104 Mo/s pendant la lecture),
    mémoire résidente de 375 Mio (440 Mio sur 20 shards, cache de pages compris) ; la phase
    `finishing` dure environ 44 s, dont 19 s d'index (depuis P4.8, une phase `finalizing` publie l'étape en
    cours, ADR-014) ; 4 requêtes de vue sur 76 dépassent encore 300 ms (18 avant), suivis dans
    `docs/PERFORMANCE.md` ;
  - une session dont l'import s'arrête avant ses étapes (ou dont une étape échoue) reste sans index
    secondaires jusqu'à sa prochaine ouverture en écriture ; un serveur `--read-only` ne la répare
    pas. Ses vues restent justes, plus lentes : aucune requête ne nomme un index différé
    (`INDEXED BY` seulement sur les index uniques et ceux des tables remplies par une étape, qui ne
    sont jamais différés) ; tant que l'étape correspondante n'est pas marquée
    (`finalize::step_done`), la série temporelle et ses totaux lisent la table à la seconde, les rôles
    de serveurs les vues `*_source` (vue Servers, compteur du résumé, rôles du graphe ; les tables de
    rôles d'une étape `servers` de version antérieure restent lues, `finalize::step_done_since`), le rang des
    serveurs, les comptes par catégorie et les ports par hôte sont recalculés à la lecture, et les
    recherches HTTP et DNS passent par `LIKE` au lieu des index trigram. Un test d'API compare une
    session finalisée et la même sans ses étapes, servie en lecture seule. Restent comme avant P4.2,
    propres aux étapes d'ADR-014 et d'ADR-018 : appariement DNS (`dns_pairs`), graphe Network et
    objets, vides ou incomplets tant que leur étape n'a pas tourné ;
  - une définition d'index notée par une ancienne version est recréée telle quelle ; si une migration
    ultérieure a supprimé sa table ou sa colonne, elle est ignorée avec un avertissement (une migration
    supprime un index par `DROP INDEX IF EXISTS`, `schema.rs`) ;
  - après l'échec d'une étape à l'ouverture, les ouvertures suivantes de la session dans le même
    processus ne la retentent pas avant 10 minutes (`STEP_RETRY_DELAY`) : l'étape `indexes` d'une
    grosse session coûte une vingtaine de secondes ;
  - la mémoire ne dépend pas du nombre de cœurs, mais deux imports simultanés (`max_imports` vaut 2)
    ont chacun leur cache de 256 Mio ; en fin d'import, la construction des index écrit dans le WAL
    environ la taille des index (plusieurs centaines de Mo sur 5 Go) et ses tris passent par des
    fichiers temporaires ;
  - les tables matérialisées doublent une partie des données (minutes, heures, rôles) et chaque nouvelle
    source de preuve ou nouvel agrégat demande une nouvelle version de son étape, rejouée à
    l'ouverture des sessions existantes ;
  - garde-fous dans la CI : plans de requête sans `SCAN` ni `TEMP B-TREE` pour les lectures corrigées,
    équivalence ancien et nouveau calcul (séries, filtres, rôles), instruction de l'upsert d'hôtes
    jamais préparée de nouveau ; les mesures restent hors du gate (`./x.sh bench`).

## ADR-024 — Licences tierces : liste générée et commitée, vérifiée par le gate

- Contexte : P4.5. Les bundles redistribuent environ 440 crates Rust et 40 paquets npm sous MIT,
  Apache-2.0, BSD, ISC, MPL-2.0, Unicode, OFL... ; la plupart exigent que leur texte de licence (et
  pour Apache-2.0 les fichiers `NOTICE`) accompagne la distribution. L'application est hors ligne et
  ne peut rien télécharger pour les afficher.
- Décision :
  - **liste générée, commitée** : `ui/src/views/settings/licenses/third-party-licenses.json` (UI) et
    `THIRD_PARTY_LICENSES` (racine, cité par `NOTICE`, livré dans les bundles), produits par
    `./x.sh licenses` ; le gate et le job `licenses` de `ci.yml` régénèrent avec `--check` et échouent
    sur toute différence. Commiter plutôt que générer au build : le build de l'UI (dev, shots, Tauri)
    ne dépend ni de cargo-about ni du registre cargo, et chaque changement de licence apparaît dans un
    diff relu ;
  - **Rust** : `cargo-about` 0.9.3 (MIT OR Apache-2.0), épinglé dans `scripts/ct/licenses.sh`, compilé
    dans le cache comme git-cliff ; périmètre = binaire desktop, quatre cibles des bundles, sans
    dépendances de dev ni de build ; `--frozen` (registre local uniquement) ;
  - **npm** : script maison (`ui/scripts/third-party-licenses.ts`, Node avec suppression des types,
    sans dépendance) sur les entrées de production de `package-lock.json` et les fichiers de
    `node_modules` ; la liste d'acceptation est celle d'`about.toml` plus `0BSD`, `Unlicense`, `OFL-1.1` ;
  - **UI** : dialogue chargé à la demande (chunk séparé de ~420 Ko, ~50 Ko compressé), regroupement par
    licence reproduite, recherche, textes affichés en nœuds texte (aucun HTML injecté) ;
  - **licence du projet** : Apache-2.0 seule (décision de l'utilisateur), `LICENSE` officiel et
    `NOTICE` à la racine ;
  - **MPL-2.0** : pour chaque paquet embarqué sous MPL-2.0, `THIRD_PARTY_LICENSES` donne l'adresse
    de son code source à la version embarquée (MPL-2.0, section 3.2) ;
  - **bundles** : `LICENSE`, `NOTICE` et `THIRD_PARTY_LICENSES` en ressources Tauri
    (`licenses/`), vérifiés par un test du crate desktop ; pas de page de licence à accepter dans les
    installateurs (`licenseFile` non défini : les licences permissives ne demandent pas d'acceptation).
- Conséquences : toute mise à jour de dépendance demande `./x.sh licenses` et un commit des deux
  fichiers (le gate le signale) ; le gate fait un `cargo fetch` (réseau) et environ 25 s de
  cargo-about ; une nouvelle version de `ring` exige de relire et réépingler sa clarification dans
  `about.toml` ; la liste npm est un sur-ensemble de ce que Vite garde après tree-shaking.

## ADR-025 — Sorties réseau sur option : vérifications DB-IP et releases GitHub

- Contexte : P4.11, socle de P4.9 (proposer la base GeoIP au démarrage) et P4.10 (nouvelle version
  depuis les releases GitHub), demandées par l'utilisateur le 2026-11-15. L'application s'interdit
  tout appel réseau sortant ; ADR-015 n'admet que le téléchargement de la base GeoIP sur clic. Les
  deux fonctionnalités ont besoin de requêtes de plus, dont certaines au démarrage. ADR-015 reste
  valable tel quel pour le téléchargement de la base ; cette ADR ajoute deux exceptions, et seulement
  celles-ci.
- Décision :
  - **exception DB-IP** : au démarrage, une requête (`HEAD`) vers `download.db-ip.com` vérifie si une
    base plus récente est publiée, **uniquement si l'utilisateur a activé** « Rechercher une nouvelle
    base GeoIP au démarrage » (désactivé par défaut). Le téléchargement reste celui d'ADR-015, sur clic ;
  - **exception releases GitHub du dépôt** : la dernière release publiée est lue sur `api.github.com`
    (JSON borné) au démarrage si l'utilisateur a activé « Rechercher les mises à jour au démarrage »
    (désactivé par défaut), ou sur clic du bouton « Rechercher une mise à jour ». Le téléchargement
    d'un artefact (et de `SHA256SUMS.txt`) se fait **seulement sur clic**, vers le chemin choisi par
    l'utilisateur dans le dialogue natif d'enregistrement, depuis `github.com` et l'hôte de stockage
    des assets vers lequel il redirige (`release-assets.githubusercontent.com`,
    `objects.githubusercontent.com`) ; jamais d'installation automatique (ADR-011) ;
  - **points communs** :
    - requêtes faites par l'API Rust, jamais par la webview : CSP (ADR-006) et capabilities inchangées ;
    - un seul client, `netsift-api/src/outbound.rs` (utilisé aussi par ADR-015) : HTTPS seulement sur
      le port par défaut, noms d'hôte seulement (jamais d'IP littérale), sans identifiants dans l'URL,
      hôtes en **liste blanche passée par l'appelant** (comparaison exacte, un point final est refusé)
      et revérifiée à chaque redirection (au plus 3), délais de connexion, de lecture et total réglables
      par l'appelant (`Policy::with_*`), taille maximale par requête vérifiée pendant la lecture ;
      téléchargement vers un fichier temporaire propre à chaque téléchargement
      (`<nom>.<pid>-<n>.part`, créé en exclusif, jamais à travers un lien, jamais un fichier existant),
      SHA-256 calculé à la volée et vérifié avant le renommage atomique vers la cible, fichier temporaire
      supprimé sur erreur ou annulation : deux téléchargements simultanés vers la même cible donnent
      l'un des deux fichiers, entier et vérifié ; mode HTTP local réservé aux tests (absent des builds) ;
    - **aucune donnée utilisateur envoyée** : `User-Agent: NetSift/<version>`, ni cookie, ni
      identifiant, ni information sur les captures ; jamais de corps de réponse dans les logs ni dans
      les erreurs ;
    - **échecs silencieux au démarrage** : un échec réseau ne produit aucun bandeau d'erreur, au plus
      une ligne de log ; une action sur clic rapporte son échec ;
  - **réglages côté serveur** : `<données>/settings.json` (`online.geoip_check`, `online.update_check`,
    `dismissed_notices`, liste du moins récemment masqué au plus récent, 32 entrées au plus, la plus
    ancienne oubliée au-delà), lu au démarrage de l'API, valeurs par défaut sûres (tout désactivé), fichier
    absent ou invalide = valeurs par défaut avec un avertissement, écriture atomique ; routes
    `GET /settings`, `PUT /settings` (champs absents inchangés), `PUT /settings/notices/{id}`, refusées
    en `--read-only`. Le serveur décide seul des vérifications au démarrage (`online::STARTUP_CHECKS`,
    jamais sur un serveur en lecture seule) : desktop et mode web dev se comportent pareil. Chaque
    fonctionnalité garde son état dans `AppState::online` (un emplacement par type, `online.get::<T>()`)
    et expose ses erreurs par `ApiError::Feature { status, kind, title }` (`OutboundError::into_problem`),
    sans toucher au code commun. Thème et
    langue restent dans le stockage de la webview ;
  - **bandeaux** : les résultats s'affichent dans des bandeaux discrets sous l'en-tête (au plus deux
    à la fois), masquables jusqu'à ce que leur clé change (mois de la base, version proposée) ;
    le masquage est enregistré dans `settings.json`.
- Conséquences :
  - l'application reste entièrement hors ligne tant que l'utilisateur n'active rien et ne clique sur
    rien ; les hôtes contactés sont affichés à côté de chaque réglage ;
  - ajouter un hôte ou une requête exige une nouvelle ADR ; une fonctionnalité en ligne s'enregistre par
    une ligne dans `online::STARTUP_CHECKS` (Rust), `NOTICE_PROVIDERS` (bandeau) et `ONLINE_EXTENSIONS`
    (Paramètres > En ligne), et son propre dictionnaire i18n ;
  - les tests utilisent un serveur HTTP local ; les requêtes réelles vers DB-IP et GitHub restent
    vérifiées à la main.

## ADR-026 — Vérification DB-IP au démarrage : précisions

- Contexte : P4.9 (proposer la base GeoIP au démarrage) met en œuvre l'exception DB-IP d'ADR-025, qui
  reste valable ; cette ADR précise quand la requête part et comment la fraîcheur de la base est jugée.
  ADR-015 (téléchargement sur clic) est inchangée.
- Décision :
  - **fraîcheur, sans réseau** (`GET /geoip/status`, `netsift-api/src/geoip/freshness.rs`) : le mois de la
    base utilisée (copie utilisateur, sinon bundle) est comparé au mois courant UTC. Ce mois est celui du
    fichier DB-IP téléchargé par l'application, enregistré à côté de la copie utilisateur
    (`<données>/geoip/dbip-country-lite.month` : mois et `build_epoch` du fichier, écriture atomique) et
    pris en compte tant que le `build_epoch` de la base installée est le même ; sinon (bundle, fichier
    importé ou remplacé à la main) le mois UTC du `build_epoch` des métadonnées mmdb. Raison : un fichier
    publié pour un mois peut avoir été généré le dernier jour du mois précédent ; sans cet enregistrement,
    le bandeau reviendrait chaque mois après une mise à jour. Base absente ou illisible : « Télécharger » ;
    mois antérieur : « Mettre à jour » ;
  - **quand la requête part** : au démarrage seulement, si « Rechercher une nouvelle base GeoIP au
    démarrage » est activé (désactivé par défaut), jamais sur un serveur `--read-only`, et seulement si la
    base n'est pas du mois courant. Au plus **deux** `HEAD` : le fichier du mois courant, puis, sur 404,
    celui du mois précédent (les mois que tente le téléchargement d'ADR-015). Si rien de plus récent que la
    base n'est publié, aucun bandeau ;
  - **échecs silencieux** : réseau, statut inattendu ou redirection refusée donnent une ligne de log
    (`info`, sans URL ni corps de réponse) et le bandeau suit la vérification locale ; jamais de bandeau
    d'erreur. Pendant la vérification, l'UI attend son résultat (interrogation bornée à environ une minute) ;
  - **rien en lecture seule** : aucun bandeau ni requête sur un serveur `--read-only` ;
  - **téléchargement sans base plus récente** (début de mois, fichier du mois pas encore publié) : si, après
    un téléchargement, la base reste antérieure au mois courant, le serveur masque le bandeau jusqu'au mois
    suivant (`dismissed_notices`, clé `YYYY-MM`) et l'UI l'indique (« Aucune base plus récente n'est encore
    publiée »).
- Conséquences :
  - le bandeau ne revient ni chaque mois après une mise à jour ni après un téléchargement sans nouveauté ;
  - une base du bundle générée la veille du mois de sa publication était vue comme du mois précédent tant
    qu'elle n'avait pas été téléchargée par l'application. Complément P7.9 : `scripts/ci/geoip.sh` (et
    `./x.sh geoip` en dev, copié par `./x.sh desktop`) écrit le même enregistrement à côté de la base du
    bundle (`resources/geoip/dbip-country-lite.month`, mois DB-IP et `build_epoch` lu dans les métadonnées
    mmdb par `scripts/lib/geoip.sh`) ; la fraîcheur lit l'enregistrement de la base utilisée, celui du bundle
    pour la base du bundle, avec la même règle (même `build_epoch`, jamais un mois antérieur à sa génération) ;
  - les tests utilisent un serveur HTTP local ; la réponse réelle de DB-IP au `HEAD` reste vérifiée à la main
    (un refus du `HEAD` compterait comme un échec, donc silencieux).

## ADR-027 — Vérification et téléchargement des mises à jour (releases GitHub)

- Contexte : P4.10, demandée par l'utilisateur le 2026-11-15 ; met en œuvre l'exception « releases GitHub
  du dépôt » d'ADR-025 (inchangée), avec le client sortant partagé et ses règles (HTTPS, liste blanche
  revérifiée à chaque redirection, délais et tailles bornés, `User-Agent` générique, aucune donnée
  utilisateur). Bundles non signés (ADR-011) : pas de plugin updater ni d'installation automatique.
- Décision :
  - **vérification** (`netsift-api/src/updates.rs`) : `GET https://api.github.com/repos/<dépôt>/releases/latest`,
    dépôt fixé au build (`[workspace.package] repository`), `Accept: application/vnd.github+json`, JSON
    borné à 1 Mio ; au démarrage si `online.update_check` est activé (échec silencieux, une ligne de log),
    ou sur clic de « Rechercher une mise à jour » (`POST /updates/check`, échec rapporté). Brouillons,
    prereleases (drapeau ou suffixe SemVer) et versions égales ou plus anciennes (précédence SemVer,
    métadonnées de build ignorées) = « à jour » ; 404 (aucune release) = « à jour ». Notes en texte brut
    (caractères de contrôle et bidirectionnels retirés, 8 000 caractères au plus), jamais rendues en HTML
    ou Markdown. Résultat gardé en mémoire (`GET /updates`) pour le bandeau, masquable par version ;
  - **URL lues dans le JSON** : analysées (`Url`), schéma, hôte et port de la release attendue, chemin
    comparé segment par segment après normalisation (propriétaire et dépôt sans tenir compte de la casse),
    refusées avec `..`, `.` ou leurs formes encodées, une requête ou un fragment ; les assets sous
    `https://github.com/<dépôt>/releases/download/`, la page sous `.../releases/` ;
  - **installateurs proposés** : ceux du système et de l'architecture en cours, le format installé en
    premier. Ce format vient du type de bundle que Tauri inscrit dans le binaire
    (`tauri::utils::platform::bundle_type()`, variable `APPIMAGE` en repli), passé à l'API par
    `Server::with_install_format` ; inconnu (build de dev) : AppImage, NSIS ou dmg d'abord, et l'UI
    laisse choisir le format ;
  - **téléchargement, desktop seulement** (`allow_any_path`) : le dialogue natif d'enregistrement s'ouvre
    d'abord dans le dossier Téléchargements avec le nom exact de l'asset (capabilities `dialog:allow-save`
    et `core:path:allow-resolve-directory`, toujours sans `core:default`) ; annulation = aucune requête.
    `POST /updates/download { asset, path }` n'accepte qu'un nom d'installateur de la dernière release
    vérifiée (jamais une URL) et un chemin absolu, sans `..`, dont le dossier existe et qui n'est pas un
    dossier. L'API lit `SHA256SUMS.txt` de la même release (64 Kio au plus, formats `hash  nom` et
    `hash *nom`), puis télécharge vers le chemin choisi (`.part` puis renommage, empreinte vérifiée avant ;
    absente ou différente = erreur et aucun fichier), taille bornée par celle annoncée dans le JSON plus
    1 Mio (2 Gio au plus), délai total d'une heure. Un téléchargement à la fois, progression par
    `GET /updates/download`, tâche attendue (bornée) à l'arrêt du serveur pour que le `.part` soit supprimé ;
    l'utilisateur installe lui-même le fichier. Mode web dev : lien vers la page de la release ;
  - **hôtes** : `api.github.com` (vérification) ; `github.com` et l'hôte de stockage des assets vers lequel
    il redirige, `release-assets.githubusercontent.com` et `objects.githubusercontent.com`
    (`DOWNLOAD_HOSTS`). Les URL signées de ce stockage n'apparaissent jamais dans les logs
    (erreurs reqwest sans URL) ;
  - **noms de fichiers temporaires** : un `.part` laissé par un plantage avec le même PID est sauté
    (16 noms au plus), jamais ouvert ni supprimé.
- Conséquences :
  - la liste des hôtes de stockage suit GitHub : s'il en change, elle (et cette ADR) doit être mise à
    jour ; seul un téléchargement réel depuis une release publiée la vérifie, comme la détection du format
    installé dans un vrai bundle et les noms d'assets de Tauri (`_amd64`, `.x86_64`, `_x64-setup.exe`,
    `_x64_en-US.msi`, `_universal.dmg`) ;
  - les tests utilisent un serveur HTTP local.

## ADR-028 — Titre de release : message du tag, nom de la release, bandeau de mise à jour

- Contexte : retour de l'utilisateur sur le bandeau de mise à jour d'ADR-027 (0.1.0 voyant 0.1.1) :
  l'extrait de deux lignes des notes git-cliff (entrées de commit, lien de comparaison, mentions
  d'installation) n'apprend rien. Il veut un titre de release, affiché à la place de cet extrait.
  ADR-027 reste valable pour tout le reste (vérification, notes en texte brut dans le dialogue,
  téléchargement).
- Décision :
  - **source** : `scripts/release.sh X.Y.Z --title "…"` ; le titre est le corps du message du tag
    annoté (`NetSift vX.Y.Z`, ligne vide, titre ; `--cleanup=whitespace` pour garder un `#` initial).
    Une ligne d'UTF-8, 80 caractères au plus, sans caractère de contrôle (C0, DEL, C1, séparateurs
    U+2028-U+2029), invisible (U+180E, U+200B, U+2060-U+2064, U+FEFF) ni de mise en forme
    bidirectionnelle (dont U+061C) ; refusé avant toute action. Le tag est déjà le document signé de la
    version : pas de fichier en plus dans le dépôt, et le titre ne peut pas diverger du tag poussé ;
  - **nom de la release** : `release.yml` (job `create`) récupère l'objet tag (`git fetch --force`,
    actions/checkout ne laisse qu'une référence légère pour un événement de tag) et nomme la release
    `NetSift vX.Y.Z — titre`, `NetSift vX.Y.Z` sans titre (`scripts/ci/release-name.sh`, testé par
    `scripts/tests/release.sh`). Titre invalide ou tag léger : nom par défaut et avertissement,
    jamais d'échec de la publication (objet tag non récupéré ou script en échec compris) ;
  - **application** : `UpdateRelease` expose `name` (texte brut, une ligne, 120 caractères au plus ;
    ces caractères y sont retirés, comme dans les notes) et `title` : ce qui suit la version
    dans `NetSift vX.Y.Z <séparateur> titre`, le nom entier s'il a été écrit à la main sans ce
    préfixe, rien pour le nom par défaut ou le seul tag. L'application lit le nom de la release, pas
    le tag : un titre corrigé dans l'interface GitHub (« Edit release ») s'affiche à la vérification
    suivante, y compris pour les releases publiées avant cette ADR. Le bandeau montre la version puis
    le titre, sans extrait des notes ; « Paramètres > À propos » montre aussi le titre ; les notes
    complètes restent dans le dialogue « Notes de version ». Texte brut partout, jamais de HTML.
- Conséquences : une release sans titre affiche seulement la version ; le titre fait partie de la
  publication (à choisir avec l'accord de l'utilisateur, comme le numéro de version). Le message du
  tag n'est jamais modifié après coup (tag publié) : seul le nom de la release peut l'être.

## ADR-029 — Captures compressées zstd et LZ4 : décodeurs purs Rust, bornés

- Contexte : P5.7. Les captures archivées sont souvent compressées en zstd (`zstd`, tcpdump `-z zstd`)
  ou LZ4 (`lz4`), en plus de gzip (lu par `flate2` depuis P1.1). Le projet parse 100 % en Rust, sans
  bibliothèque C, et les fichiers sont des entrées hostiles.
- Décision :
  - **détection** par magic number (gzip `1f 8b`, zstd `28 b5 2f fd`, LZ4 frame `04 22 4d 18`), après
    d'éventuelles trames ignorables en tête (`pzstd`, 1 Mio au plus), jamais par l'extension ; même
    chemin que gzip (`reader::from_reader`) pour l'import, les jeux de chunks et l'export « Save PCAP ».
    Compression imbriquée refusée ;
  - **zstd** : `ruzstd` (MIT, pur Rust), un `FrameDecoder` neuf par trame (fenêtre allouée au fil des
    données, pas réservée d'après l'en-tête), fenêtre bornée à 32 Mio (`MAX_ZSTD_WINDOW`, tous les
    niveaux de l'outil jusqu'à `--ultra -20`), trames concaténées et ignorables, somme de contrôle de
    contenu vérifiée, dictionnaires refusés. La liaison C (`zstd`) n'est pas retenue : décoder une
    entrée hostile avec du code C contredit le parti pris du projet, et le débit mesuré suffit
    largement (lecture complète d'un pcapng synthétique de 66 Mo en mémoire, build release : environ
    730 Mo/s en zstd et en LZ4 contre 160 Mo/s en gzip et 680 Mo/s sans compression, pour une cible
    d'ingestion de 80 Mo/s) ;
  - **LZ4** : couche frame écrite ici (spécification publique du format frame : en-tête, sommes de
    contrôle xxHash32 d'en-tête, de bloc et de contenu, taille de contenu) et décompression des blocs
    par `lz4_flex` (MIT, pur Rust, mode `safe-decode`) ; `lz4_flex::frame::FrameDecoder` n'est pas
    utilisé car il prend une fin de fichier entre deux blocs pour une fin propre, ce qui masquerait un
    fichier coupé. Blocs au plus de la taille déclarée (4 Mio), historique de 64 Kio en mode chaîné ;
    ancien format (`lz4 -l`) et dictionnaires non pris en charge ;
  - **erreurs** : flux coupé -> `UnexpectedEof` -> `TruncatedTail`, comme gzip ; flux corrompu ->
    `Malformed` (« corrupt zstd stream: … ») ; hors bornes -> `Malformed` (« unsupported … ») avec la
    raison, y compris à l'ouverture (chunk « illisible » plutôt que « non reconnu »).
- Conséquences : `CaptureInfo::compressed` reste un booléen (pas de migration ; l'onglet Sources
  déduit le suffixe affiché du nom de fichier). `ruzstd` ne rend la dernière fenêtre d'une trame qu'à
  sa fin et LZ4 un bloc entier : un fichier coupé perd au plus une fenêtre (zstd) ou un bloc (LZ4)
  avant la coupure. Mémoire au pire par lecteur ouvert : 32 Mio (zstd) ou 8 Mio (LZ4), multipliée par
  le nombre de chunks ouverts en fusion k-voies (64 au plus) dans un cas pathologique.

## ADR-030 — Filtre temporel global : paramètres, sémantique et coût

- Contexte : P5.2. La plage choisie dans l'Overview doit restreindre toutes les vues ; environ 45
  routes de données par session, des tables d'enregistrements horodatés et des tables repliées ou
  précalculées en fin d'import (ADR-014, ADR-023). Mesures du banc de 8,9 M paquets : `docs/specs/time-filter.md`.
- Décision :
  - **paramètres** `from_us` / `to_us` (microsecondes, bornes incluses, ensemble ou pas du tout : une
    borne seule est refusée depuis P7.2, comme dans l'UI), lus et
    validés par un extracteur unique de l'API, convertis en `[F, T)` en nanosecondes (`TimeRange` du
    store) ; 400 problem+json pour une plage inversée, hors bornes ou d'une seule borne ; une plage disjointe donne des
    résultats vides ; une plage qui couvre la session est abandonnée (tables précalculées) ;
  - **sémantique** : enregistrement ponctuel dans `[F, T)` par sa colonne horodatée ; élément replié
    (flux, conversation, identifiant, annonce, port ouvert) retenu s'il chevauche la plage, compté en
    entier ; les statistiques, totaux et compteurs d'une vue suivent la plage de sa liste ; détails par
    identifiant, fichiers, chunks et anomalies non filtrés ;
  - **convention transverse** : toute nouvelle route de données d'une session accepte la plage ou dit
    dans sa spec pourquoi elle ne l'accepte pas ; toute vue s'inscrit dans `ui/src/app/timeFilterViews.ts` (depuis ADR-035 : `timeRange: true` dans son manifeste)
    ou ignore la plage, ce que la pastille d'en-tête signale ;
  - **coût** : un agrégat filtrable est servi par un index couvrant terminé par la colonne horodatée, la
    plage écrite `+ts` dans les agrégats (choix de l'index couvrant sans `INDEXED BY`), plan des pages
    choisi à la sélectivité ; flux actifs en deux branches (index `(first_ts, last_ts)` et index partiel
    des flux de plus d'une heure) ; les vues agrégées (Connections, Open Ports, Servers, Network)
    matérialisent leurs tables par plage dans une base annexe (LRU) : la première requête d'une plage
      large attend la construction et peut dépasser 300 ms (pas de réponse 202 ; état de chargement de
    l'UI), les suivantes non ;
  - **UI** : la plage vit dans l'URL de la session (`from_us`, `to_us`), conservée entre les onglets de
    cette session (`retainSearchParams`), jamais reportée sur une autre session (garde du layout de
    session), et entre dans la clé de requête de chaque route filtrée.
- Conséquences : environ 5 s d'index et +6 % de taille de session sur le banc (aussi à la première
  ouverture d'une session existante) ; les compteurs repliés (`seen_count`, octets d'un flux long)
  restent ceux de la session, avec la mention « session entière » dans l'en-tête de leur colonne sous
  plage ; la règle des 300 ms d'`ARCHITECTURE.md` reçoit une exception pour la première requête d'une vue
  agrégée sous plage.
- Notes d'implémentation (P5.2b, `docs/specs/time-filter.md`) : la « base annexe » est un **fichier SQLite par
  plage** (`sessions/<id>/ranges/<début>_<fin>_<empreinte>.db`, 4 par session, les moins récemment utilisés
  supprimés) plutôt qu'un `ranges.db` commun : publication par renommage, éviction par suppression, aucune
  écriture dans un fichier lu. Il porte les tables dérivées sous les noms et le schéma de la session et
  s'ouvre en `main`, la session attachée en lecture seule : les requêtes des vues sont inchangées. Une seule
  construction par plage (requêtes concurrentes en attente), 2 au plus en même temps, interrompue quand plus
  aucune requête ne l'attend ; empreinte (migrations, étapes, statistiques, version) dans le nom pour qu'une
  session migrée n'en relise jamais une ancienne ; serveur `--read-only` : dossier temporaire du processus.
  Conversations, trafic par hôte et clients des ports agrégés en Rust en une lecture des flux actifs (le
  `GROUP BY` SQL coûtait 8 s à 6 jours ; mémoire bornée par passes, catégories et ports lus par clé
  primaire). Les compteurs de modules des vues agrégées sont servis par une route à part,
  `GET /sessions/{id}/modules`, qui attend la base ; `/summary` ne l'attend jamais (compteurs `pending`) et
  garde ses temps de P5.2a à chaque zoom. Depuis P7.4, une borne globale (2 Gio par défaut, configurable) limite
  la taille totale des bases de toutes les sessions (les moins récemment utilisées et non lues d'abord, la base
  qui vient d'être construite toujours gardée), et l'arrêt du serveur interrompt les constructions en cours ou en
  file puis attend leur fin avant de supprimer le dossier temporaire d'un serveur `--read-only`. Un test compare, sur des sessions importées, la base d'une plage
  couvrante et la session table par table. Suivi : construire les tables du graphe seulement à la première
  requête Network (non retenu en l'état : le fichier publié est immuable). Mesures : `docs/perf/time-filter.md`,
  « Filtre temporel (P5.2b) ».

## ADR-031 — Constructeurs des adresses MAC : listes publiques de l'IEEE, table générée et commitée

- Contexte : P5.4 (onglet Ethernet). Le constructeur d'une carte réseau se lit dans le préfixe de son
  adresse MAC, attribué par l'IEEE Registration Authority. La base la plus diffusée (`manuf` de Wireshark)
  est sous GPL, et l'application ne fait aucun appel réseau hors des exceptions de `CLAUDE.md`.
- Décision :
  - **source** : les listes publiques de l'IEEE, seules : MA-L (24 bits), MA-M (28 bits), MA-S (36 bits) et
    l'ancien registre IAB (36 bits), en CSV sur `standards-oui.ieee.org`. Le paquet Debian `ieee-data`
    (`debian/copyright`) consigne que l'IEEE ne revendique aucun droit d'auteur sur ces listes, n'en
    restreint pas la diffusion et recommande seulement de les obtenir chez lui et de les mettre à jour
    régulièrement ; la page de conditions du site de l'IEEE, inaccessible à un client automatisé lors de
    l'analyse, est **à vérifier par un humain avant la prochaine release**. Ce sont des faits (préfixe,
    organisation), sans création protégeable ; la source est citée dans `THIRD_PARTY_LICENSES`, avec la
    référence à Debian plutôt qu'une déclaration prêtée à l'IEEE ;
  - **contenu** : préfixe et nom de l'organisation seulement, jamais l'adresse postale (environ 59 000
    entrées, 1,8 Mo), dans `crates/netsift-analyze-local/data/ieee-oui.tsv`, généré par `scripts/gen-ieee-oui.py`
    (Python, bibliothèque standard, comme la table IANA des services) et **commité** : build hors ligne et
    reproductible, diff lisible à chaque mise à jour, aucun téléchargement en CI (le serveur de l'IEEE
    refuse certains clients automatisés). Mise à jour manuelle, par exemple avant une release
    (`crates/netsift-analyze-local/data/README.md`) ;
  - **embarquement** : `include_str!` dans le module `netsift_analyze::oui`, analysé au premier usage en
    trois vecteurs triés, recherche du préfixe le plus long (MA-S, puis MA-M, puis MA-L : un bloc MA-L
    « IEEE Registration Authority » subdivisé nomme le titulaire MA-M ou MA-S) ;
  - **classes** d'après les bits de l'adresse seuls (IEEE 802) : groupe (bit I/G) et diffusion, adresse
    administrée localement (bit U/L, jamais attribuée : machines virtuelles, adresses aléatoires des
    téléphones et portables), sans constructeur ; une adresse de groupe universelle est attribuée au
    titulaire du préfixe sans le bit I/G (`01:80:c2` -> IEEE 802.1) ; groupes connus nommés à part
    (multicast IPv4 `01:00:5e`, IPv6 `33:33`, adresses réservées 802.1 `01:80:c2:00:00:0x`) ;
  - **moment** : le constructeur est résolu par l'analyseur à l'import et stocké avec l'adresse
    (`eth_macs.vendor`), comme les pays (ADR-009) : tri, filtre et regroupement en SQL. Une session garde
    les constructeurs de la table de son import.
- Conséquences : +1,8 Mo dans le binaire et environ 0,1 s d'analyse de la table au premier import (build
  release) ; une table périmée laisse des préfixes récents sans constructeur (affichés « inconnu ») jusqu'à
  sa régénération ; les autres vues (ARP, Hosts) peuvent réutiliser `netsift_analyze::oui`.

## ADR-032 — FTP : canal de données associé au contrôle dans le shard de la paire d'adresses

- Contexte : P5.8 (onglet FTP, `docs/specs/ftp.md`). Les fichiers d'une session FTP passent par une autre
  connexion TCP que le contrôle (port 21), annoncée par `PORT` / `EPRT` (actif) ou par les réponses `227` /
  `229` (passif, RFC 959, RFC 2428). Les analyseurs sont instanciés par shard sans état partagé, et le
  résultat doit être le même quel que soit le nombre de shards et le découpage en chunks. Deux pistes
  étaient proposées : (a) le thread décodeur repère les annonces sur le port 21 et route le flux de données
  attendu vers le shard du contrôle, comme tout l'ARP vers le shard 0 (P5.3) ; (b) les flux candidats sont
  stockés comme objets orphelins puis appariés en fin d'import par (adresse, port, temps).
- Décision :
  - **ni (a) ni (b)** : le routage existant suffit pour le cas courant. `shard_hash`
    (`netsift-flow/src/api.rs`, interface figée) hache le protocole et la **paire d'adresses non ordonnée,
    ports ignorés** (pour les fragments IP) : le contrôle et un flux de données qui relient les deux mêmes
    adresses sont toujours sur le même shard, vus dans l'ordre de capture. L'analyseur `ftp` associe donc
    le canal au contrôle dans son propre état, sans changer le moteur. Un test de l'analyseur vérifie que
    `shard_hash` ignore les ports (garde-fou si le routage change un jour) ;
  - **association** : un flux TCP est le canal attendu s'il relie **les deux mêmes adresses que le
    contrôle** (seule garantie qu'ils soient sur le même shard, quel que soit le nombre de shards) et si son
    port répondant est le port annoncé ; l'adresse annoncée n'intervient pas (elle peut être interne, NAT).
    Il doit avoir été créé après la commande qui a demandé le canal (`PASV`, `EPSV`, `PORT`, `EPRT`), ce que
    donne son identifiant (index de trame de son premier paquet, ADR-022), et dans les 60 s (temps paquet)
    qui suivent l'annonce ; la première correspondance consomme l'attente, ordre de recherche déterministe
    (ordre des annonces). Une attente non consommée tombe à la réponse définitive du transfert ou à
    l'annonce suivante, qui abandonne aussi un canal ouvert d'avance et jamais réclamé ;
  - (a) écarté : l'analyse des réponses par paquet dans le décodeur ne voit pas un `227` coupé entre deux
    segments ni retransmis (pas de réassemblage dans le décodeur), alourdit le thread unique du pipeline et
    modifie une interface figée, pour un gain limité aux cas ci-dessous. (b) écarté : sans connaître les
    annonces, chaque flux TCP est un candidat, et garder le contenu de tous les flux jusqu'à la fin de
    l'import n'est pas borné ;
  - **contenu** : tenu en mémoire pendant le transfert dans un budget de 128 Mio partagé par les shards
    (compteur atomique de la configuration de l'analyseur, recréé par le moteur à chaque import, comme le
    budget des blobs), puis stocké par `put_object` (64 Mio au plus par fichier) si le transfert est
    complet. Un budget partagé plutôt que divisé par shard (`max_retained_bytes` d'HTTP) : un fichier de
    64 Mio reste extractible quel que soit le nombre de cœurs.
- Conséquences et limites :
  - **FXP** (transfert entre deux serveurs), **serveur multi-adresses** dont la réponse `227` désigne une
    autre adresse que celle du contrôle, et **hôte tiers** qui se connecte au port annoncé : le flux relie
    une autre paire et n'est jamais associé, même s'il tombe par hasard sur le shard du contrôle (sinon le
    résultat dépendrait du nombre de shards, et un tiers pourrait faire attribuer son contenu au transfert) ;
    le transfert garde sa commande, son chemin et son statut, sans taille ni contenu (« canal de données non
    vu »). Le test d'équivalence 1/4/7 shards contient un hôte tiers et un transfert FXP ;
  - **NAT** : vu d'un côté du NAT, le contrôle et les données relient les mêmes adresses ; un `227` qui
    annonce l'adresse interne du serveur est associé, puisque seule la paire compte ;
  - **segmentation du `227`** : sans effet, l'analyseur lit le flux réassemblé. Un `227` retenu par le
    réassemblage (segment perdu puis retransmis) arrive après l'ouverture du canal : les octets du canal
    reçus avant sa lecture sont perdus pour ce transfert, marqué tronqué ;
  - **port non standard** : seul le port 21 est reconnu comme contrôle ;
  - **ports réutilisés** : un flux plus ancien que la commande ne peut pas être associé ; deux attentes du
    même port sur la même paire : la plus ancienne d'abord ;
  - **déterminisme** : les flux d'une paire arrivent au même shard dans le même ordre pour 1 à N shards et
    tout découpage en chunks (test d'équivalence fichier unique et chunks, 1, 4 et 7 shards). Le résultat
    ne dépend du nombre de shards ou de l'ordonnancement que lorsqu'une borne est atteinte : sessions et flux
    de données suivis (4 096 et 1 024 au total, compteurs atomiques partagés par les shards depuis P7.4 : une
    paire très chargée, toute dans un shard, peut utiliser toute la borne au lieu d'une part par shard), budget
    mémoire partagé épuisé (comme le budget des blobs) ;
  - FTPS implicite (990) et contrôle après `AUTH TLS` : chiffrés, non analysés (la note « suite chiffrée »
    l'indique) ; leurs flux de données ne sont pas associés.

## ADR-033 — Découpage de l'API en crates : socle, fonctions en ligne, vues par groupe d'onglets

- Contexte : P5.21. `netsift-api` (environ 28 000 lignes dont 12 000 de tests, 33 modules) se compilait
  d'un bloc, sur un seul cœur pour l'essentiel (une crate = une unité de compilation pour le front-end de
  rustc), et toute modification d'une vue la recompilait en entier, tests compris, dans chaque worktree
  (sccache ne met pas en cache les crates incrémentales du workspace). Les branches parallèles éditaient
  toutes `lib.rs` (liste des `mod` et des `.merge`). Mesures : `docs/perf/build.md`.
- Décision :
  - **crates** :
    - `netsift-api-core` : erreurs problem+json (`ApiError`), extracteurs (`ApiQuery`, `ApiJson`),
      authentification, garde des mutations, plages temporelles (ADR-030, `range`), aides de session
      (`session` : `parse_id`, `open_ready`, `Stats`, limites de pagination), politique des chemins et
      navigateur de dossiers (`fs`), DTO communs (`contract`, `endpoint`), conversions, configuration
      (`ApiConfig`), état partagé (`AppState` : configuration, catalogue, bases des plages, signal d'arrêt),
      `blocking`, et `app()` qui entoure des routes des couches servies (préfixe `/api/v1`, `/health`,
      jeton, garde, repli problem+json, CORS) ;
    - `netsift-api-online` : client sortant (`outbound`), GeoIP (état, téléchargement, import, fraîcheur,
      `GET /server-info` qui l'affiche), réglages, mises à jour GitHub, vérifications au démarrage ;
      reqwest et rustls ne sont compilés que là. État `OnlineState` (base GeoIP, réglages, états des
      fonctions en ligne) qui enveloppe l'`AppState` du socle ;
    - une crate de vues par **groupe d'onglets**, `netsift-api-<groupe>`, chacune exposant
      `routes() -> Router<Arc<AppState>>` ; groupes canoniques, repris tels quels par le découpage du store
      (P5.22) et des analyseurs (P5.23) :
      `local` (ARP, Ethernet, SSDP, puis WiFi), `web` (DNS, HTTP et en-têtes, TLS),
      `files` (SMB, FTP, objets : images, documents), `messaging` (SIP, Telnet, MQTT, puis MQTT-SN et IBM MQ),
      `traffic` (Overview, Connections, Servers, Network, ports ouverts, Credentials) ;
    - `netsift-api` : assemblage du routeur, sessions, imports, exports, `Server` et API publique
      inchangée pour `netsift-cli` et `apps/desktop` (`ApiConfig`, `Server`, `serve`, `router`,
      `recover_interrupted`, `contract`... réexportés), tests de bout en bout par le routeur complet
      (`tests.rs`, `upgrade_tests.rs`, tests du filtre temporel sur toutes les vues `range/`) ;
    - `netsift-api-testkit` (dev-dependency seulement) : `app(config, routes)` sert les routes d'une crate
      avec les couches de `app()`, et la configuration usuelle des tests ;
  - **état** : `AppState` (socle) est l'état des routes des vues. `OnlineState` et l'état du serveur
    (registres des imports et exports, options d'import, état en ligne) le contiennent et le
    déréférencent (`Deref<Target = AppState>`), pour que les aides du socle (`open_ready`, `fs`,
    `blocking`, générique) s'appliquent à tous. Chaque groupe de routes reçoit son état par
    `Router::with_state` avant la fusion : le routeur final est un `Router<()>` ;
  - **dépendances** (graphe sans cycle) : `api-core` <- `api-online`, crates de vues, `api` ;
    une crate de vues ne dépend que d'`api-core`, de `netsift-store` et, si besoin, de `netsift-geo`,
    jamais d'une autre crate de vues ni de `netsift-api`, ni d'`api-online`. Exception : `files` dépend de
    `netsift-engine` pour les miniatures (`netsift_engine::thumbs`, rendu à la demande). En
    dev-dependency seulement, une crate de vues peut ajouter `netsift-api-traffic` quand ses tests lisent
    les compteurs de `/summary` ou les identifiants de `/credentials` (`local`, `files`, `messaging`), et
    `netsift-engine` et `netsift-fixtures` pour importer des sessions de test ;
  - **points d'assemblage** : un nouvel onglet ajoute son module dans la crate de son groupe (un `mod` et
    une ligne `.merge` triée dans le `lib.rs` du groupe) ; un nouveau groupe ajoute une ligne triée dans
    `netsift-api/src/lib.rs` (`build`) et sa dépendance dans `crates/netsift-api/Cargo.toml` et le
    `Cargo.toml` du workspace. Les listes centrales restantes sont celles du store (modules du résumé,
    `ModuleRows`) et `ApiError` (variante `Feature` pour une erreur propre à une fonction) ;
  - **types TypeScript** : chaque crate exporte ses types (`#[ts(export)]`, même dossier
    `ui/src/api/types/` par `.cargo/config.toml`) ; le gate et la CI lancent `export_bindings` sur toutes
    les crates du workspace (`cargo test --workspace --lib export_bindings`), plus seulement sur
    `netsift-api`.
- Conséquences : routes, DTO et réponses inchangés (types générés identiques octet pour octet) ; les
  tests d'une vue ne voient que les routes de sa crate (plus `traffic` s'il le faut) : un test qui
  traverse plusieurs groupes va dans `netsift-api`. Modifier une vue recompile sa crate, `netsift-api`
  (petite) et ses dépendants, plus les crates de tests qui dépendent de `traffic` quand c'est `traffic`
  qui change. Les instantanés `insta` des tests déplacés changent de nom (préfixe de la crate).

## ADR-034 — Découpage des analyseurs en crates : socle, groupes, enregistrements par groupe

- Contexte : P5.23, même problème qu'ADR-033 pour `netsift-analyze` (environ 23 000 lignes dont 5 500 de
  tests, une seule unité de compilation) : modifier un analyseur recompilait tous les autres, tests compris,
  et chaque branche éditait les mêmes listes (`mod` de `lib.rs`, registre, enum `Record`, `AnalyzerConfig`).
  Point à trancher : l'enum `Record`, dont chaque protocole ajoute des variantes, ne doit pas imposer de
  recompiler tous les analyseurs à chaque ajout. Mesures : `docs/perf/build.md`.
- Décision :
  - **crates**, mêmes groupes qu'ADR-033 :
    - `netsift-analyze-core` (socle) : trait `Analyzer<R>`, `RecordSink<R>`, `AnalyzerId`, `BlobRef`,
      `lift` ; classification (`AppProto`), services IANA (et leur table `data/`), le type `Credential` et
      les aides de ses émetteurs (`credential::text`), lecteurs binaires bornés (`bytes`), NTLMSSP (SMB et
      HTTP), reconnaissance MIME (HTTP et FTP), `bounds::shard_share` (ADR-023), entrées de fuzz du socle ;
      `testutil` derrière la feature `test-util` (dev-dependency des groupes) ;
    - `netsift-analyze-<groupe>` : `local` (arp, ethernet, oui et sa table `data/`, ssdp), `web` (dns,
      http, tls), `files` (ftp, smb), `messaging` (mqtt, sip, telnet), `traffic` (core, connections,
      credentials, ports, servers). Chaque groupe définit son enum d'enregistrements `<Groupe>Record`
      et ses réglages `<Groupe>Config` (un champ par analyseur qui en a ; `for_import(shards)` appelle, une ligne
      triée par analyseur, le `for_import` des réglages dont les bornes sont globales) ;
    - `netsift-analyze` : registre (`Registry`, `AnalyzerConfig`, `builtin()`), enum `Record`, et réexports
      des modules des groupes sous leurs anciens chemins (`netsift_analyze::http`, `::fuzz`...) : l'engine
      et `fuzz/` ne dépendent que d'elle. Les tests qui croisent plusieurs groupes (identifiants de
      `credentials`, `http` et `smb`) y vont, en tests d'intégration (`tests/credentials.rs`) ;
  - **enregistrements** : **un enum par groupe, emboîté** dans `Record` (`Record::Web(WebRecord::Dns(..))`).
    Le trait est générique sur le type d'enregistrement : un analyseur implémente `Analyzer<WebRecord>` et
    émet dans un `RecordSink<WebRecord>` ; le registre l'enveloppe par `lift` (générique sur l'analyseur,
    conversion `From<WebRecord> for Record`) en `Analyzer<Record>`, ce qu'exécute le moteur. Ajouter une
    variante à `WebRecord` recompile `web`, `netsift-analyze` et ce qui en dépend, jamais les autres groupes.
    Chaque groupe qui émet des identifiants a sa variante `Credential(Credential)`, type commun du socle ;
    l'engine les traduit toutes par la même fonction. Écartés : un enum `Record` unique dans le socle (tout
    ajout recompile tous les groupes, le problème de départ) ; des enregistrements en objets de trait
    (`Box<dyn Any>` ou trait de traduction implémenté par chaque groupe) : perte de l'exhaustivité du
    `match` de la traduction, ou dépendance des groupes envers `netsift-store`, interdite (le store ne
    dépend pas des analyseurs et l'inverse non plus) ;
  - **réglages** : `AnalyzerConfig` a un champ par groupe (`web.http.store_bodies`...) plus les ressources
    partagées (`geo`, `blobs_dir`) ; `AnalyzerConfig::for_import(shards)` appelle `for_import` de chaque
    groupe, qui appelle celui des réglages de ses analyseurs : `HttpConfig`, `FtpConfig` (budget neuf,
    ADR-032) et `MqttConfig` font le partage des bornes jusque-là codé dans l'engine (mêmes minimums,
    mêmes résultats). Les constructeurs prennent les réglages de leur groupe
    (`HttpAnalyzer::new(&WebConfig)`) ; les anciens `boxed(&AnalyzerConfig)` disparaissent ;
  - **dépendances** : socle <- groupes <- `netsift-analyze` <- `netsift-engine` ; un groupe ne dépend
    jamais d'un autre groupe : ce qu'ils partagent descend dans le socle. Tous dépendent de
    `netsift-dissect` et `netsift-flow` ; `netsift-geo` est réexporté par le socle ;
  - **fuzz** : chaque crate garde ses entrées privées dans son module `fuzz` (feature `fuzzing`),
    réexportées par `netsift_analyze::fuzz` ; la feature `fuzzing` de `netsift-analyze` active celles des
    crates qui en ont. Mêmes cibles, mêmes entrées, mêmes graines ; seule la construction des analyseurs
    change dans les cibles (`lift(HttpAnalyzer::new(&config.web))`) ;
  - **points d'assemblage** (liste dans `docs/GIT_WORKFLOW.md`) : un protocole ajoute son module dans la
    crate de son groupe, une ligne triée dans chaque liste du groupe (`pub mod`, `<Groupe>Record`,
    `<Groupe>Config`), une dans `builtin()` du registre, une dans les réexports de `netsift-analyze`
    (une ligne par module, pour que deux protocoles d'un même groupe n'éditent pas la même ligne), un `mod`
    et un bras dans la fonction de son groupe de `netsift-engine/src/translate.rs`.
- Conséquences : sorties identiques (instantanés `insta` aux contenus inchangés, renommés avec le préfixe
  de leur crate ; tests d'équivalence d'import inchangés). Chaque enregistrement coûte une conversion
  `From` et un appel indirect de plus (le puits de `lift`), négligeable devant la traduction en ligne du
  store. Modifier un analyseur recompile son groupe, `netsift-analyze` (petite) et l'engine ; modifier le
  socle recompile tous les groupes. Les anciens chemins `netsift_analyze::<module>` restent valides.

## ADR-035 — Points d'assemblage : un fichier par vue ou protocole, une ligne triée au plus

- Contexte : P5.24. Chaque vague parallèle (5.A, 5.B) éditait les mêmes listes centrales (navigation et
  routeur, registre du filtre temporel, dictionnaires `en.ts` / `fr.ts` et `credentials.ts`, fichier unique de
  captures de 1 000 lignes, `demo.rs`, test d'équivalence `ingest.rs`, graines de fuzz, table des plages et liste
  des migrations, documents de mesures et de fuzzing) : l'orchestrateur résolvait les conflits à la main.
- Décision : ajouter un onglet ou un protocole ajoute des fichiers, plus au plus **une ligne triée** dans une
  liste d'assemblage ; un conflit sur une telle liste se résout en gardant les deux lignes, à leur place.
  - **vues (UI)** : chaque vue déclare son entrée dans `ui/src/views/<dossier>/<id>.view.ts` (`view` :
    portée, chemin, icône, groupe, **ordre explicite** de la barre latérale, `enabled`, `timeRange`, module
    chargé à la demande) et ses chaînes dans `<id>.i18n.ts` (`texts` : libellé `nav.items.<id>`, carte de
    l'Overview `nav.modules.<id>`, chaînes `views.<id>`, libellés des types d'identifiants et des clés de
    détail qu'émet le protocole, fusionnés dans `views.credentials`). Une ligne par vue dans
    `ui/src/views/registry.ts` (`export * as <id> from ...`), dont la clé est l'identifiant de la vue ;
    `nav.ts`, `router.ts`, `timeRange.ts` et `i18n/views.ts` en dérivent tout. Le registre est statique (et non
    `import.meta.glob`) pour garder le typage des clés de traduction ; un test vérifie que chaque manifeste
    du disque y est inscrit. Le manifeste exporte `texts` et `view` séparément : le type des dictionnaires ne
    dépend que des chaînes, jamais des modules de vue (pas de cycle de typage). Le registre des vues du
    filtre temporel (`timeFilterViews.ts`) disparaît ; les clés `views.overview.modules.<id>` deviennent
    `nav.modules.<id>` (mêmes textes). Mots et noms identiques en français : exports `sameInFrench` et
    `names` du fichier de chaînes de la vue, lus par `i18n.test.ts`.
  - **captures** : un fichier par vue, `ui/tests/visual/views/<vue>.spec.ts`, qui déclare ses captures et
    ses secrets par `defineShots` ; le déroulé commun (largeurs, thèmes, langues, assertions anti-débordement
    et anti-chevauchement, vérification des secrets, puce de plage des captures `*-range`) est dans
    `ui/tests/visual/support/shots.ts`. Mêmes noms de tests et de fichiers d'images ; `scripts/ct/shots.sh`
    refuse un nom de capture qu'aucun fichier ne déclare (liste par `playwright test --list`).
  - **démo** : un module par vue, `crates/netsift-cli/src/demo/<vue>.rs` (`SHOWCASE` : trafic ajouté, capture
    unique ou non, vérification de la session de démo), une ligne triée dans `showcases!`. L'ordre de fusion
    des paquets de même horodatage est fixé par un **rang** explicite (`rank`) : l'ordre alphabétique changeait
    les captures de démonstration ; avec les rangs, elles restent identiques octet pour octet (vérifié par
    empreintes). Un nouveau module prend un rang supérieur aux autres.
  - **tests d'équivalence** : un binaire `crates/netsift-engine/tests/ingest/` avec ses aides
    (`support.rs`) et un module par protocole dont l'état traverse flux, shards ou chunks, une ligne `mod`
    triée. Mesure (22 threads) : après une modification de `netsift-engine`, `cargo test --no-run` des 13
    binaires de test prend 13 à 15 s, celui du seul binaire `ingest` aussi (éditions de liens en parallèle) ;
    chaque binaire pèse environ 43 Mo. Les protocoles qui avaient déjà leur binaire (`dns.rs`, `ftp.rs`...)
    le gardent ; un nouveau peut faire l'un ou l'autre.
  - **graines de fuzz** : `fuzz/examples/gen_corpus/` avec un module par protocole ou cible (`Seeds` :
    scénarios, découpage des flux de ses ports, entrées écrites à la main), une ligne triée dans
    `protocols!` ; même ensemble de graines qu'avant (contenus comparés par empreinte).
  - **migrations** : `crates/netsift-store/build.rs` liste `migrations/NNNN_<nom>.sql` (et `catalog/`) et
    génère les registres triés (`include_str!`) : ajouter une migration, c'est ajouter son fichier. La table
    des plages disparaît : le propriétaire d'une plage est le nom de sa première migration (`NN00_<nom>.sql`),
    et un test vérifie l'ordre, le préfixe des noms de chaque plage et l'ouverture des plages en `NN00` ; un
    autre fige la liste des migrations fusionnées avant cette décision (versions et noms inscrits dans
    `schema_migrations`, donc schéma et sessions inchangés).
  - **docs** : mesures par sujet dans `docs/perf/<sujet>.md` (index trié dans `PERFORMANCE.md`), cibles de
    fuzz en tableau trié dans `FUZZING.md`, index des specs en liste triée.
- Conséquences : points d'assemblage restants listés dans `docs/GIT_WORKFLOW.md` et le skill `parallel`.
  Restent hors de cette décision : les listes centrales de `netsift-api` et `netsift-analyze` (`lib.rs`, routes,
  registre des analyseurs, enum `Record`), traitées par P5.21 (ADR-033) et P5.23, les étapes de fin d'import
  (`SESSION_FINALIZERS`, ordonnées par dépendance, non triées) et les blocs `[[bin]]` de `fuzz/Cargo.toml`
  (exigés par cargo-fuzz, triés).

## ADR-036 — Découpage du store en crates : socle, groupes d'onglets, assemblage

- Contexte : P5.22. `netsift-store` (environ 32 000 lignes dont 9 000 de tests) se compilait d'un bloc et
  toute modification d'une requête d'onglet recompilait aussi `netsift-api-core`, donc toutes les crates de
  vues de l'API (ADR-033) et leurs tests. Trois listes y couvraient tous les protocoles : l'enum
  `StoreRecord` (trois endroits à éditer par protocole), `SESSION_FINALIZERS` et les migrations. Mesures :
  `docs/perf/build.md`.
- Décision :
  - **crates** (mêmes groupes que l'API, ADR-033) :
    - `netsift-store-core` : connexion et pragmas, `Session` (ouverture, mise à niveau ADR-013), `Catalog`,
      migrations et registres (`schema.rs`, `build.rs`, `migrations/`), writer par lots générique,
      `meta`, étapes de fin d'import (type `Finalizer`, marqueurs, exécution) et l'étape `indexes`
      (ADR-023), plages (`range` : `TimeRange`, aides `?98`/`?99`, `ModuleRows`) et cache des bases de
      plages (`ranges::RangeCache`, ADR-030), pagination keyset, lignes du cœur (`meta`, `chunks`,
      `anomalies`, `timeseries`, `hosts`, `flows`), `EndpointInfo` et `count_rows` (partagés par tous
      les groupes) ;
    - `netsift-store-<groupe>` (`local`, `web`, `files`, `messaging`, `traffic`) : tables écrites, lignes,
      requêtes des vues et étapes de fin d'import de ses onglets ; ne dépend que du socle. `traffic` porte
      aussi l'Overview (`traffic.rs`, dont l'étape `timeseries`) et la construction des bases de plages
      (`ranges::BUILDER` : étapes `connections`, `ports`, `servers`, `network` rejouées sur une plage) ;
    - `netsift-store` : assemblage. Il réexporte le socle et les groupes **sous les mêmes chemins
      qu'avant** (`netsift_store::dns`, `::query`, `::ranges`...), **une ligne `pub use
      netsift_store_<groupe>::<module>;` par module**, dans l'ordre de rustfmt (deux branches qui ajoutent
      chacune un module au même groupe ne se disputent pas une même ligne), et définit ce qui couvre tous les
      groupes : `StoreRecord`, `SESSION_FINALIZERS`, `StoreWriter` (writer du socle instancié avec les
      deux), `ASSEMBLY`. `netsift-engine`, `netsift-cli`, `netsift-api`, `apps/desktop` et `fuzz/` n'ont pas
      changé de dépendance ni de chemins ;
  - **migrations** : tous les fichiers restent dans **`crates/netsift-store-core/migrations/`**, découverts
    par le `build.rs` du socle (inchangé, ADR-035) ; un groupe n'a pas de `build.rs`. Le schéma est celui
    d'un seul fichier SQLite : une ouverture en lecture seule vérifie toutes les versions
    (`check_current`), le catalogue et les mises à niveau migrent tout, les tests de plages
    (`ranges_have_one_owner`, liste figée des migrations fusionnées) portent sur la liste entière, et les
    tests de chaque groupe ouvrent des sessions au schéma complet (clés vers `flows`, tables d'autres
    groupes lues par une étape) sans dépendre des autres groupes. Une migration modifiée recompile tout,
    comme avant ; c'est rare, et ajouter un protocole recompile de toute façon l'assemblage et le moteur ;
    une requête modifiée ne recompile que son groupe ;
  - **étapes de fin d'import** : chaque étape est déclarée à côté de ses tables, `pub const FINALIZER:
    Finalizer` du module de son groupe (`netsift_store_web::dns::FINALIZER`), le socle déclare `indexes`
    (`deferred::FINALIZER`). `SESSION_FINALIZERS` est assemblée dans **`crates/netsift-store/src/finalize.rs`**,
    une ligne par étape, dans l'ordre d'exécution (règles d'ADR-014 inchangées, mêmes identifiants, versions
    et ordre). Un lecteur teste sa propre étape (`FINALIZER.done(conn)`), plus la liste ;
    `step_done(conn, id)`, `finalizers_complete` et `run_finalizers` restent dans `netsift_store::finalize`
    pour les appelants qui ont toute la liste ;
  - **injection** : le socle ne connaît pas la liste des étapes ni la construction des plages ; il les reçoit.
    `StoreWriter::spawn(session, config, steps)` (générique sur le trait `WriteRecord` : `kind`, `insert`)
    supprime les index secondaires d'une session `Import` avant le premier enregistrement (et non plus à
    l'ouverture : il lui faut les tables que remplissent les étapes) et exécute `steps` après le dernier ;
    `Session::open_finished(dir, upgrade, steps)` et `open_upgrading(dir, steps)` ; `RangeCache::new(builder)`.
    `netsift_store::ASSEMBLY` (`Assembly { steps, ranges }`) regroupe les deux pour l'API :
    `AppState::new(config, &netsift_store::ASSEMBLY)` (`netsift-api`, `netsift-api-testkit`), et
    `open_ready` passe `state.store.steps`. `Assembly::CORE_ONLY` (socle seul, sans plages) sert aux tests
    qui n'ouvrent aucune session (`netsift-api-online`), derrière la feature `test-util` du socle ;
  - **enregistrements** : chaque type de ligne implémente `WriteRecord` dans son groupe
    (`netsift_store_core::write_record!(ArpRow, "arp_messages")`) ; `StoreRecord` est déclaré par la macro
    `store_records!` de `netsift-store/src/records.rs`, **une ligne par variante** (même enum, mêmes
    variantes et même ordre, `kind()` inchangé) ;
  - **dépendances** : socle <- groupes <- `netsift-store` ; `netsift-api-core` ne dépend que du socle ; une
    crate de vues `netsift-api-<groupe>` dépend du socle et de `netsift-store-<groupe>` (exception
    inchangée : `api-files` dépend de `netsift-engine`, donc de tout le store) ; `netsift-api-testkit`
    dépend de `netsift-store` (pour `ASSEMBLY`) ; les tests d'un groupe qui ont besoin d'écrire plusieurs
    sortes de lignes ou d'exécuter plusieurs étapes déclarent leur propre sous-ensemble (`testing` du
    `lib.rs` du groupe) ; un test qui a besoin de tous les groupes va dans `netsift-store` ;
- Conséquences : schéma, noms et versions de migrations, marqueurs d'étapes et contenu des sessions
  inchangés (test d'équivalence d'import, instantané du schéma), types ts-rs et routes inchangés. Ajouter un
  protocole au store : sa migration (`netsift-store-core/migrations/NN00_<proto>.sql`), son module dans son
  groupe (une ligne `pub mod` triée dans le `lib.rs` du groupe, une ligne `pub use` triée dans celui de
  `netsift-store`), une ligne triée dans `store_records!` et,
  s'il a une étape, une ligne dans `SESSION_FINALIZERS` (ordre d'exécution). Modifier une requête recompile
  son groupe, `netsift-store` (petite), `netsift-engine`, la crate de vues du groupe, `netsift-api-files`
  (par `netsift-engine`) et `netsift-api`, plus `netsift-cli` ; plus `netsift-api-core` ni les autres crates
  de vues. Les instantanés `insta` des tests déplacés changent de nom (préfixe de la crate).
  Liste centrale restante : `ModuleRows` (requêtes de comptage des cartes de l'Overview, dans le socle,
  une variante et une requête par module).

## ADR-037 — Provenance des formats des protocoles sans RFC

- Contexte : P5.17. Le protocole des canaux IBM MQ (« Formats and Protocols », FAP) n'est pas publié par IBM ;
  d'autres protocoles industriels ou propriétaires suivront. Sans RFC, la tentation est de lire un
  dissecteur existant : celui de Wireshark (`packet-mq.c`) est sous GPL, comme Scapy ou les scripts Nmap
  (licence dérivée de la GPL), et NetSift est sous Apache-2.0, sans code GPL porté (ADR-002, ADR-024,
  `deny.toml`). Il faut une règle qui dise d'où un format peut venir, et comment le code avoue ce qu'il
  suppose.
- Décision : pour un protocole sans RFC, les sources sont prises dans cet ordre, et la spec de l'onglet
  (`docs/specs/<onglet>.md`) les cite, avec la date de consultation :
  1. **documentation de l'éditeur** (manuels, références des structures et des constantes, pages des codes
     d'erreur, exemples), même partielle : c'est elle qui nomme les champs et fixe les valeurs ;
  2. **sources publiques sous licence permissive** (MIT, BSD, Apache-2.0, ISC...), licence vérifiée dans le
     dépôt même (fichier `LICENSE`), lues **comme une description de format** : noms et positions des
     champs, valeurs constantes, ordre des messages. Rien n'est copié ni traduit ligne à ligne ; le code est
     écrit autrement, dans la structure du parseur de NetSift (pour IBM MQ : modules Metasploit Framework,
     BSD-3-Clause) ;
  3. **jamais** de code ni de documentation sous GPL, LGPL, AGPL, licence dérivée ou inconnue, ni d'outil
     dont la licence interdit l'étude : ils ne sont ni lus ni cités comme source (la spec dit qu'ils ne l'ont
     pas été) ;
  4. ce qu'aucune source ne publie est une **hypothèse**, numérotée dans la spec (« Hypothèses non
     publiées ») : ce sont les seules règles de déduction du parseur ; hors d'elles, il ne devine jamais une
     valeur, et une structure absente ou incohérente est rapportée absente. Les fixtures (`netsift-fixtures`)
     choisissent, là où la forme n'est pas publiée, une valeur dont le parseur ne dépend pas, et le disent ;
  5. les hypothèses sont **validées sur une capture réelle** rejouée localement par l'utilisateur (jamais
     commitée) avant d'être tenues pour acquises ; tant qu'elles ne le sont pas, l'onglet le dit
     (sous-titre « décodage partiel d'un protocole non publié » pour IBM MQ) et la plateforme, la version ou
     tout indice déclaratif sont présentés comme tels (« annoncée », « déduite »).
- Conséquences : le périmètre décodé est plus étroit qu'avec un dissecteur GPL (IBM MQ : en-têtes de
  segment, données initiales et d'utilisateur, appels MQI repérés par marqueur et version des structures
  publiques ; contenu des autres appels, segments non documentés et mot de passe MQCSP non décodés), et
  chaque écart est écrit dans la spec. Une capture réelle qui contredit une hypothèse se corrige dans le
  parseur et dans la spec, avec un test sur une fixture synthétique qui reproduit la forme observée. La
  revue d'une branche vérifie la liste des sources de la spec ; `deny.toml` reste la barrière pour les
  dépendances.

## ADR-038 — MQTT-SN : état d'une session qui survit à son flux UDP

- Contexte : P5.16 (`docs/specs/mqtt-sn.md`, décision 11). Une session MQTT-SN (un client vu par une
  passerelle) dure souvent bien plus que le flux UDP qui la porte : un capteur endormi se tait plusieurs
  minutes (au-delà de l'expiration de 60 s des flux UDP), revient parfois depuis un autre port (NAT, port
  éphémère), et un `CONNECT` sans Clean Session reprend la table des identifiants de topics de sa session
  précédente. Les analyseurs sont instanciés par shard sans état partagé (ARCHITECTURE.md) et le résultat
  doit être le même quel que soit le nombre de shards et le découpage en chunks.
- Décision :
  - **état par shard, clé sans flux** : l'analyseur `mqtt_sn` garde ses sessions dans une table de shard
    indexée par (adresse et port du client, adresse et port de la passerelle, identifiant du nœud sans fil
    s'il est encapsulé), et non par flux. `shard_hash` (ADR-032, interface figée) place une paire d'adresses
    non ordonnée sur un shard, ports ignorés : tous les flux d'une session, et ceux d'un même client vers la
    même passerelle depuis un autre port, arrivent au même shard, dans l'ordre de capture. Aucun partage entre
    shards ; un test de l'analyseur vérifie que `shard_hash` ignore les ports (garde-fou si le routage change) ;
  - **vivant = horodatages, pas mémoire** : après chaque message, la session reçoit `expires_ts` (horodatage du
    message plus 1,5 fois la durée de veille annoncée si elle dort, sinon 1,5 fois le keep alive, entre 60 s et
    24 h ; 300 s si le keep alive est inconnu). Elle est vivante pour un message à `t` si et seulement si
    `t <= expires_ts`, que le shard l'ait encore en mémoire ou non : un message après l'échéance ne la prolonge
    jamais, il ouvre une session `partial`. Le shard balaie les sessions échues au plus toutes les 30 s de temps
    paquet (et à `finish`) : quand il le fait ne change rien au résultat ;
  - **fin résolue en fin d'import** : seules les fins portées par un message (`disconnect`, `gateway`,
    `reconnect`) sont écrites par l'analyseur ; les autres sessions sont émises avec `end_kind` NULL, leur
    échéance et leur dernier état, et l'étape `mqttsn` les résout contre le dernier horodatage de la capture
    (`stats.last_ts`, identique quel que soit le découpage) : `capture` si l'échéance ne l'a pas atteint, sinon
    `asleep` si elle dormait, sinon `timeout`. Aucun état de fin ne dépend de l'horloge d'un shard. Un ajout de
    chunks (ADR-040) déplace la fin de la capture : l'étape recalcule aussi les fins qu'elle avait résolues ;
  - **héritage dans une fenêtre fixe** : un `CONNECT` sans Clean Session reprend la table de la session du même
    ClientId entre les mêmes adresses et vers la même passerelle (adresse et port) dont le dernier message est le
    plus récent, s'il date d'au plus 1 h (`INHERIT_WINDOW`, temps paquet), quelle que soit la fin de cette
    session. Le shard garde la table de la dernière session finie de chaque (adresse du client, passerelle,
    ClientId), **même vide**, au moins jusqu'à `last_ts + 1 h` et ne la purge que sur ce critère ; les sessions
    encore en mémoire, même échues, sont aussi candidates : le choix ne dépend que des horodatages, jamais du
    moment où le shard balaie ses sessions (test : mêmes paquets avec et sans un datagramme d'une autre paire qui
    déclenche le balayage). Les candidates vivantes sont indexées par (adresse du client, passerelle, ClientId) :
    ni l'héritage ni le réveil ne parcourent les sessions du shard ;
  - **table héritée non recopiée** : les entrées héritées ne sont pas réécrites dans `mqttsn_registry` (un
    `CONNECT` sans Clean Session peut se répéter toutes les quelques secondes : jusqu'à 1 024 lignes par paquet
    sur une entrée hostile) ; la session note sa source (`inherited_from`) et le nombre d'identifiants repris
    (`inherited_topics`), et le détail d'une session recompose sa table en remontant la chaîne des sources
    (64 au plus, 1 024 entrées, le plus récent l'emporte) ;
  - **réveil depuis un autre port** : un `PINGREQ` avec ClientId sans session vivante de sa clé est rattaché à la
    session vivante endormie du même ClientId entre les mêmes adresses et vers le même port de passerelle
    (`port_changes`) ; jamais entre adresses différentes, faute de garantie de shard. Hors des ports 1883 et
    1884, le premier datagramme d'un flux est retenu s'il reprend ainsi une session vivante ;
  - **bornes** : 65 536 sessions suivies (vivantes et tables gardées pour l'héritage) et 32 Mio d'état, partagés
    entre les shards (ADR-023, au moins 16 sessions et 1 Mio par shard) ; au-delà, une session n'est pas suivie
    et elle est comptée (`mqtt_sn.sessions_unfollowed`, « au moins n »), une table refusée faute de budget est
    comptée dans `state_dropped`. Le résultat ne dépend du nombre de shards que lorsqu'une borne est atteinte.
- Conséquences et limites :
  - un client silencieux plus longtemps que son keep alive ou sa veille annoncés, puis accepté par la passerelle,
    apparaît en deux sessions (la seconde `partial`) ; un identifiant enregistré avant la capture reste non résolu ;
  - réveil d'un client dont l'adresse change (NAT avec une autre adresse publique, DHCP) : nouvelle session ;
  - une session vivante au moment d'un ajout de chunks n'est pas reprise par l'ajout (ADR-040, flux à cheval) ;
  - les identifiants de lignes (`mqttsn_messages.id`) suivent l'ordre d'arrivée au writer : les comparaisons
    entre imports portent sur `(session_id, seq)` ; l'identifiant d'une session est l'index de trame du message
    qui l'ouvre (ADR-022), stable ;
  - test d'équivalence fichier unique et chunks d'une minute (coupures pendant les veilles), 1, 4 et 7 shards,
    avec une capture dont une paire d'adresses envoie beaucoup après l'échéance d'une session d'une autre paire,
    un réveil depuis un autre port, la borne de la fenêtre d'héritage (une heure exactement, une heure et une
    microseconde) et deux candidates en concurrence (`crates/netsift-engine/tests/ingest/mqtt_sn.rs`).

## ADR-039 — Documents : objets non images retenus par HTTP, classés à la fin de l'import

- Contexte : P5.11 (onglet Documents, `docs/specs/documents.md`). ADR-016 ne confiait au disque que les
  images des réponses HTTP ; FTP stockait déjà tous les fichiers (ADR-032) ; SMB n'en extrait aucun. La vue
  doit montrer le type réel des fichiers (DOCX dans un ZIP, Word dans un conteneur OLE, DLL parmi les PE)
  et signaler les noms trompeurs, sans jamais exécuter, décompresser ni rendre un contenu.
- Décision :
  - **sélection HTTP** : en plus des images, les corps de réponse complets dont la signature est celle
    d'un document, d'une archive ou d'un exécutable (`DOCUMENT_TYPES` : PDF, RTF, ZIP, OLE, gzip, bzip2,
    xz, zstd, 7z, RAR, tar, CAB, PE, ELF, Mach-O) deviennent des objets, mêmes bornes (32 o à 16 Mio), même
    budget de session et même rétention par shard (`Retain::Object`, ex-`Retain::Image`). Un PE n'est
    retenu que si `e_lfanew` désigne `PE\0\0` dans les octets lus (`MZ` seul est trop faible). Pages, XML,
    scripts, polices, WebAssembly, audio, vidéo et corps de requête restent hors disque. `sniff_mime`
    apprend RTF, bzip2, xz, zstd, CAB, tar et Mach-O ;
  - **classement** : trois colonnes ajoutées à `objects` (migration `2000_documents.sql`) : `format`,
    `category` (`image`, `document`, `archive`, `executable`, `text`, `media`, `other`), `mismatch`.
    Remplies par l'étape de fin d'import `objects`, passée en version 2, pour les lignes non classées
    (`netsift_store_files::documents::classify`, fonction pure sur des lectures bornées du blob : tête de
    64 Kio, répertoire central ZIP de 256 Kio au plus trouvé par l'enregistrement de fin, premier secteur
    du répertoire OLE, en-tête COFF du PE ; aucune décompression, aucune allocation tirée d'un champ lu,
    décalages vérifiés). Le contenu décide ; l'extension n'affine qu'un conteneur générique (ZIP, OLE,
    texte) et signale un désaccord de catégorie. Les images sont classées par un seul `UPDATE` sur leur
    type détecté (sans lecture ni désaccord de nom), les autres objets par lots de 1 000 en keyset
    (mémoire bornée quel que soit le nombre d'objets). Quand la première occurrence d'un objet change
    de nom ou de type (ajout de chunks, P5.13), l'upsert remet son classement à NULL pour qu'il soit
    refait. L'étape donne `thumb = 'none'` aux non-images, y compris aux lignes `pending` déjà présentes
    (le moteur ne tente plus de les décoder), et l'API ne rend jamais un objet non image ;
  - **un seul classement pour tous les protocoles**, à la fin de l'import plutôt que dans les analyseurs :
    HTTP, FTP et un futur SMB partagent le code, les sessions existantes sont classées par le rejeu de
    l'étape, et les tables des protocoles ne gagnent aucune colonne. Le store lit les blobs de sa session
    (`blobs/` à côté de `session.db`) ; sans fichier, le type détecté et le nom suffisent ;
  - **API** : routes d'objets existantes, `kind=document` (tout sauf les images) et filtres `category`,
    `format`, `source`, `mismatch`, recherche par préfixe d'empreinte ; téléchargement inchangé
    (`application/octet-stream`, `attachment`, `CSP: sandbox`), nom avec l'extension du format détecté et
    `.bin` en plus pour ce qu'un visualiseur exécuterait ou rendrait avec du contenu actif à l'ouverture :
    exécutables et scripts, balisage (`html`, `xhtml`, `svg`, `xml`) et documents Office à macros
    (`docm`, `xlsm`, `pptm`) ; aucun rendu (`thumb` et `preview` répondent 404) ;
  - **sessions antérieures** : la vue `documents` est créée par la mise à niveau, donc « non analysée »
    jusqu'à un réimport (les documents HTTP n'avaient pas été stockés), même si l'étape rejouée classe
    leurs objets.
- Conséquences : les documents HTTP consomment le budget de blobs (1 Gio) et la rétention par shard au
  même titre que les images ; quand le budget est atteint, les objets retenus dépendent de l'ordre
  d'arrivée (déjà vrai, ADR-016). L'étape `objects` coûte environ 6 µs par objet et 60 µs par document lu
  (`docs/perf/documents.md`). L'extraction de fichiers SMB2 reste à faire (analyseur), la vue l'accueillera
  sans changement (`source = 'smb'`).

## ADR-040 — Ajout de chunks à une session existante

- Contexte : P5.13. Une capture qui continue (anneau dumpcap, nouveaux fichiers d'un même enregistrement)
  devait être réimportée en entier pour être vue d'un bloc. L'index de trame est l'identifiant des flux
  (ADR-022) et les tables sont remplies par des upserts additifs ou commutatifs, puis complétées par les
  étapes de fin d'import (ADR-014, ADR-023) : ajouter des paquets à une session terminée doit reprendre la
  numérotation, ne jamais lire deux fois une trame et rejouer ce qui dérive de l'ensemble. P5.14
  (surveillance d'un dossier) s'appuiera sur cet ajout.
- Décision :
  - **entrée** : `netsift_engine::append(catalog, session, chemin, options, ...)` sur une session `ready` ou
    `incomplete`, avec le même inventaire et le même choix de groupe qu'un import ; API
    `POST /sessions/{id}/append { path, group_ids, recursive }` (202, même flux SSE que l'import, sur
    l'identifiant de la session), CLI `netsift ingest --append <session>`, UI : action « Ajouter des chunks »
    de chaque session prête ou incomplète (vue Captures), assistant d'import sans nom de session ;
  - **chunks déjà présents ignorés** : un membre de même chemin et inchangé (taille, date de modification,
    empreinte des 64 premiers Kio), ou de même taille et même empreinte qu'un chunk lu (copie), n'est pas
    relu. On peut donc redonner un dossier qui a grandi (cas de P5.14). Un membre listé mais jamais lu
    (doublon, ignoré) qui a changé depuis est traité comme nouveau ; les chunks non lus d'un import annulé
    comptent comme présents (pour les lire, réimporter) ;
  - **refus, avant toute écriture des données** (`AppendRefusal`, 409 `urn:netsift:problem:append-<code>` avec le nom du
    fichier, jamais son chemin) : session ni prête ni incomplète (`not-appendable`) ; rien de nouveau
    (`nothing-new`) ; chunk déjà lu qui a changé depuis (`modified`, le relire compterait ses paquets deux
    fois) ; chunk dont le premier paquet précède le début de la session (`earlier`) ou la fin de ce qu'elle
    contient (`overlap` : derniers horodatages des chunks, débuts des chunks non lus compris ; égalité
    acceptée) ; types de lien sans aucun commun avec la session (`linktype` : une autre capture, à importer à
    part). Un changement partiel de types de lien ou de snaplen est accepté, avec l'anomalie de l'import.
    Pour lire l'état de la session dans la version courante, l'ouverture qui précède ces contrôles applique
    les migrations et les étapes de fin d'import en attente (ADR-013, ADR-014), comme toute ouverture par
    l'API : un ajout refusé peut donc avoir mis la session à niveau, jamais modifié ses données ;
  - **concurrence** : l'entrée du catalogue lue avant le calcul de l'état de la session sert de
    comparaison : `Catalog::begin_append(entrée, source)` ne passe la session `importing` que si son état
    et son `updated_ns` n'ont pas changé, sinon refus `not-appendable` (un autre ajout commencé ou fini
    entre-temps, venu de l'application ou de la CLI). Pendant l'ajout, `meta.import.append_running`
    (écrit par `append::begin`) empêche une ouverture de la session (`Session::open_finished`, liste des
    sessions rechargée toutes les 3 s, requête commencée avant le passage à `importing`) de lancer les
    étapes de fin d'import sur la session en cours d'écriture : elle la lit telle quelle, les étapes restent
    au writer. La fin de l'ajout (après le writer) et `recover_interrupted` l'effacent ; après un plantage,
    les étapes en attente sont alors rejouées à l'ouverture suivante ;
  - **chunks antérieurs ou qui chevauchent refusés** : les paquets déjà analysés ne peuvent plus être
    fusionnés par horodatage avec les nouveaux (fusion k-voies) ; les accepter donnerait des index de trame,
    donc des identifiants de flux, qui ne suivent plus l'ordre de capture, des flux et appariements différents
    de ceux d'un import unique, et des statistiques de continuité fausses. Réimporter le dossier complet
    coûte une lecture et reste exact ;
  - **numérotation** : les nouveaux chunks prennent les identifiants qui suivent `max(chunks.id)`, les trames
    l'index `meta.import.next_frame`, écrit à la fin de chaque import et de chaque ajout. Une session importée
    avant cette clé et jamais étendue repart de `stats.packets` ; une session sans la clé (ajout ou import
    arrêté par un plantage) repart d'un plancher reconstruit depuis ses lignes
    (`netsift_store::append::frame_floor` : un de plus que le plus grand `flows.id`, `flow_id`, `frame` ou
    `*_frame` de toutes les tables, au moins `stats.packets`), si bien qu'aucun identifiant de flux n'est
    réutilisé ;
  - **jonction** : les anomalies entre le dernier chunk de la session et les nouveaux sont celles qu'un import
    de tous les chunks produirait : trou temporel (même contrôle sur toutes les étendues, gardé quand un
    nouveau chunk suit un chunk de la session), numéros manquants ou réutilisés si les nouveaux chunks
    continuent le même jeu nommé (même motif et préfixe que `import.group`), changement de types de lien ou
    de snaplen entre chunks lus consécutifs ; les anomalies `empty_chunk` / `unreadable_chunk` marquées
    `last` ne le sont plus quand un chunk lisible suit ;
  - **flux à cheval** : l'état de la table de flux, du réassemblage TCP et des analyseurs n'est pas conservé
    entre deux passes. Comme à la fin de tout import, chaque flux encore actif à la fin de la session s'y est
    terminé (`EndOfCapture`, ou `Timeout` s'il était inactif depuis plus que son délai) ; ses paquets dans
    les nouveaux chunks ouvrent un nouveau flux, d'identifiant l'index de son premier paquet ajouté, repris en
    cours (TCP sans SYN, MQTT pris en cours sur 1883...). Une transaction coupée reste coupée : requête HTTP
    sans réponse d'un côté, réponse seule de l'autre ; requête DNS en `timeout` (réglée par l'étape `dns` de
    la passe précédente) et réponse orpheline. Le résultat est déterministe (même résultat quel que soit le
    nombre de shards) et égal à l'import unique de tous les chunks, table par table, à ces flux près : les
    agrégats par paquet (`timeseries` et ses cumuls, `stats.packets`) sont identiques, `flows` compte une
    ligne de plus par flux actif des deux côtés de la jonction ;
  - **écriture** : `OpenMode::Append` (réglages d'import en masse, données gardées) ; avant le writer,
    `netsift_store::append::begin` efface dans une transaction le marqueur des étapes (`finalizers`) et
    `import.next_frame`, et compte l'ajout (`import.appends`). Le writer diffère alors les index secondaires
    comme un import (en gardant les définitions encore en attente d'une passe précédente) ; les étapes
    rejouent tout après le dernier enregistrement (idempotentes et indépendantes de l'ordre d'arrivée des
    lignes, ADR-014, elles dérivent leurs tables de l'ensemble de la session). Depuis P6.7 (ADR-055), un petit
    ajout garde les index, et les étapes qui ont une forme incrémentale ne traitent que les nouvelles lignes. Les statistiques `stats.*` sont cumulées ; les options de l'import
    (`import.source`, `import.group`...) restent celles du premier import ; le catalogue ajoute la source à
    ses chemins et la taille des nouveaux chunks à `source_bytes` ; les tables créées après l'import
    (ADR-013) restent « non analysées » ;
  - **compteurs additifs** (`mqtt.connections_unfollowed` et les upserts qui additionnent) : correctement
    cumulés, pas rendus idempotents. Chaque trame n'est analysée qu'une fois par session, puisqu'un chunk
    présent n'est jamais relu (même après un ajout annulé, échoué ou interrompu, ses lignes de chunks sont
    écrites en premier) ; la somme est celle de l'import unique ;
  - **annulation et reprise** : un ajout annulé garde ce qu'il a lu, comme un import (`incomplete`,
    statistiques et `import.next_frame` à jour, étapes rejouées) ; un ajout en échec avant sa première
    écriture dans la session rend son entrée du catalogue telle qu'elle était (état, détail, sources) ; en
    échec après, il laisse la session `incomplete` avec le détail public « append interrupted by an error »
    et non `failed`, ses lignes antérieures étant intactes ; un plantage la laisse `importing`, passée `incomplete` au démarrage suivant
    (`recover_interrupted`), sans `import.next_frame` (plancher reconstruit) et avec ses étapes en attente,
    rejouées à l'ouverture (ADR-014). Pas de transaction englobante (un ajout peut durer des minutes et
    écrire des Gio) : la cohérence repose sur ces marqueurs ;
  - **plages** (ADR-030) : le dossier `ranges/` de la session est supprimé au début de l'ajout ; son
    empreinte (marqueur des étapes, statistiques) change de toute façon, une base de plage antérieure n'est
    jamais relue.
- Conséquences :
  - pendant l'ajout, la session est `importing` : ses vues répondent 409 comme pendant un import, et un
    second ajout ou une suppression sont refusés ;
  - les étapes de fin d'import et les index secondaires repassaient sur toute la session : un ajout coûtait au
    moins le temps de la phase `finalizing` de l'import complet (environ 44 s sur le banc de 5 Go,
    ADR-023), même pour un petit chunk. Réduit par ADR-055 (étapes incrémentales, index gardés par un petit
    ajout) ;
  - les options sont celles de l'ajout (analyseurs, bornes, base GeoIP du moment) et non celles du premier
    import, qui restent seules dans `meta` (`import.analyzers`, `import.shards`...). La fenêtre d'appariement
    DNS lue par l'étape `dns` reste celle du premier import. Les hôtes déjà vus gardent leur pays (upsert
    « non NULL, puis le plus petit ») ; seuls les nouveaux prennent celui de la base de l'ajout (ADR-009) ;
  - `hosts.names` peut différer de l'import unique quand un hôte atteint le plafond de 64 noms : les étapes
    `servers` (noms DHCP) et `dns` de la première passe ont ajouté leurs noms avant ceux des
    enregistrements de la seconde, alors qu'un import unique ajoute d'abord tous les noms DNS et NBNS des
    enregistrements, puis ceux des étapes. Sous le plafond, l'ensemble trié est le même ;
  - les bornes partagées d'un import repartent à zéro à chaque ajout, sauf le budget des objets extraits
    (ADR-016), commun à la session depuis ADR-055 (`import.blob_bytes`) ; les anomalies de groupe
    (`out_of_order`, `merge_fanout_limit`, `limit_reached`) ont une ligne par passe ;
  - un chunk en cours d'écriture déjà lu (statut `truncated`) qui grandit ensuite est refusé (`modified`) :
    P5.14 ne devra lire un fichier qu'une fois fermé par l'outil de capture ;
  - tests : `netsift-engine/tests/append.rs` compare, table par table (identifiants de substitution et
    identifiants publics aléatoires des identifiants exceptés), l'import de A suivi de l'ajout de B à l'import
    de A+B, avec le trafic de tous les analyseurs, 1, 3 et 7 shards, dossier qui grandit ou dossier séparé,
    et avec un B qui apporte hôtes, noms DNS et DHCP, identifiants et objets absents de A ; plus la jonction
    (fichier manquant, trou), les flux coupés, le compteur MQTT, une ouverture de la session pendant l'ajout,
    les refus, l'annulation, l'échec et le plantage ; tests du store (`append`, index différés, catalogue), de l'API, de la CLI et de
    l'assistant ; comparaison du catalogue périmée (`begin_append_refuses_an_entry_changed_since_it_was_read`).

## ADR-041 — Surveillance d'un dossier de chunks en cours d'écriture

- Contexte : P5.14. Une capture en cours (dumpcap `-b`, tcpdump `-C` / `-G`) doit pouvoir être analysée au fil
  de l'eau. L'ajout de chunks (ADR-040) sait étendre une session, mais refuse un chunk déjà lu qui a changé
  depuis (`modified`) et rejoue toutes les étapes de fin d'import sur toute la session à chaque ajout. Il faut
  donc ne lire un fichier qu'une fois fermé par l'outil de capture, regrouper les nouveaux fichiers, et
  démarrer, arrêter et signaler proprement la surveillance.
- Décision :
  - **sondage, pas de notification système** : chaque passage liste le dossier (`read_dir` et métadonnées :
    nom, taille, date de modification ; jamais le contenu), toutes les 5 s (`DEFAULT_POLL`, au plus
    l'intervalle). Une crate de notification (`notify` : inotify, FSEvents, ReadDirectoryChangesW) ne voit pas
    de façon fiable les partages réseau (SMB, NFS) où arrivent souvent les captures, ne dit pas quand un
    fichier est fermé (le critère ci-dessous reste nécessaire) et ajoute des threads et du code par système ;
    un listing toutes les 5 s coûte quelques millisecondes pour des milliers de fichiers. Non récursif ;
    fichiers cachés ignorés (nom commençant par `.` : fichiers temporaires des outils de copie et de
    synchronisation) ; borné à 100 000 entrées parcourues, fichiers cachés et sous-dossiers compris (au-delà,
    arrêt `too-many-files`). Jusqu'à 2 listings en échec de suite sont tolérés (partage réseau un instant
    injoignable) ; au 3e, arrêt `folder-unavailable` ;
  - **un fichier n'est lu qu'une fois fermé** : parmi les fichiers nommés comme des captures (`.pcap`,
    `.pcapng`, `.cap`, `.dmp`, numérotés par tcpdump `-C` comme `cap.pcap12`, numéro seul, sans extension,
    éventuellement suffixés `.gz`, `.zst` ou `.lz4`), **deux** sont tenus pour ouverts : le plus récent par
    date de modification et le dernier dans l'ordre naturel des noms (`cap.pcap10` après `cap.pcap9`,
    `_00012_` après `_00011_`). Ils ne sont ni ouverts ni sondés tant que d'autres fichiers n'ont pas pris
    leur place. Le seul critère de date ne suffit pas : un fichier étranger plus récent (journal,
    `Thumbs.db`, `desktop.ini`), une date dans le futur, un recul d'horloge (N+1 daté avant N), un second
    outil ou une compression après rotation (`-z gzip`, dont le `.gz` est plus récent que le fichier en
    cours) feraient lire tronqué le chunk en cours d'écriture, refusé ensuite (`modified`). De plus, un
    fichier n'est jamais lu si sa taille ou sa date ont changé depuis le listing précédent : un fichier
    n'est donc lu qu'au deuxième passage qui le voit identique (avant un import qui démarre la surveillance :
    deux listings à 1 s d'intervalle). dumpcap et tcpdump ferment le fichier N avant de créer N+1, sur tous
    les systèmes ; sous Windows, la taille et la date d'un fichier ouvert lues dans le répertoire peuvent
    être en retard, d'où le critère du nom. Seuls les nouveaux fichiers fermés sont inventoriés :
    `netsift_engine::plan_files` sonde une liste de fichiers et non le dossier entier, `ingest_files` et
    `append_files` importent ou ajoutent à partir d'elle. Option `settle_s` (0 par défaut, 3 600 au plus) : un
    fichier fermé doit en plus garder la même taille et la même date pendant ce délai (dossier rempli par une
    copie ou une synchronisation qui n'écrit pas dans un fichier caché) ;
  - **nouveaux fichiers** : ceux que la session ne contient pas tels quels (même chemin, taille et date que
    sa ligne `chunks`) et qui n'ont pas déjà été donnés à un ajout. L'ajout reçoit les nouveaux fichiers fermés
    et le dernier chunk de la session encore présent, qu'il ignore (déjà lu) mais qui permet de reconnaître un
    jeu tcpdump `-C`, qui demande deux fichiers, avec son numéro de séquence ; si cet ensemble forme deux jeux,
    l'ajout est refait sans lui. Une copie d'un chunk déjà lu ou un fichier qui n'est pas une capture
    (`nothing-new`, aucune capture) est noté et n'est plus proposé, sans erreur ; une copie compressée d'un
    chunk de la session (même dossier, même nom suffixé `.gz`, `.zst` ou `.lz4` : tcpdump `-z`) n'est jamais
    proposée, ce qui évite un refus `overlap` quand l'outil compresse après la rotation ;
  - **regroupement** : un ajout prend tous les nouveaux fichiers fermés, et ne commence jamais moins de
    `interval_s` après la fin du précédent : les fichiers arrivés pendant un ajout ou pendant ce délai sont
    lus ensemble par le suivant. Le premier ajout d'une surveillance n'attend pas. Valeur par défaut :
    **60 s** (5 s à 24 h). Un ajout rejoue toutes les étapes de fin d'import et les index secondaires (environ
    44 s sur la session du banc de 5 Go, ADR-023, ADR-040) et rend la session `importing` (ses vues répondent
    409) : avec 60 s entre deux ajouts, une grosse session reste consultable plus de la moitié du temps, une
    petite presque tout le temps ; une rotation rapide (`-b filesize` sur un lien chargé, plusieurs fichiers
    par minute) donne un ajout par minute et non un par fichier ; une rotation usuelle (`-b duration:60` à
    `300`) n'est retardée que d'une minute au plus. Chaque jonction entre deux ajouts scinde les flux en
    cours (ADR-040) : un intervalle plus long en scinde moins ;
  - **import et surveillance** : importer un dossier pendant la capture lirait le fichier ouvert, ensuite
    refusé (`modified`) par la surveillance. `POST /sessions/import` accepte donc `watch { interval_s?,
    settle_s? }` : l'import ne lit que les chunks fermés (`ingest_files`), puis la surveillance démarre sur la
    nouvelle session si elle est `ready`. Il faut un dossier d'un seul jeu, sans `recursive` ni `group_ids`, et
    au moins un chunk fermé (sinon 400 : attendre que l'outil commence son deuxième fichier). Sur une session
    existante : `POST /sessions/{id}/watch { path, interval_s?, settle_s? }` (202, session `ready` ou
    `incomplete`, sinon 409 `append-not-appendable` ; 409 si une surveillance de la session tourne déjà ;
    400 hors bornes ou si le chemin n'est pas un dossier), `DELETE /sessions/{id}/watch` (204, idempotent) ;
  - **état et progression** : `SessionSummary.watch` (absent sans surveillance) : dossier, `active`,
    intervalle, délai de stabilité, début, dernier passage, fin du dernier ajout, nombre d'ajouts, chunks lus,
    fichiers en attente, fichier en cours d'écriture, ajout en cours, erreur `{ code, file }` (un nom, jamais
    un chemin ; le détail va au journal). Un ajout de la surveillance compte comme un import : il prend une
    place de `max_imports` (sinon reporté au passage suivant), apparaît dans `ServerMonitor::running_imports`
    (confirmation à la fermeture du desktop) et publie sa progression sur le flux SSE de la session, comme
    `POST .../append` ;
  - **arrêt et erreurs** : `DELETE` arrête la surveillance après l'ajout en cours ; elle disparaît de l'état de
    la session aussitôt, mais son thread compte encore (`MAX_WATCHES`, nouvelle surveillance de la session
    refusée en 409) jusqu'à sa fin ; `POST .../cancel` annule
    l'ajout en cours (la session garde ce qu'il a lu, `incomplete`, ADR-040) et arrête la surveillance
    (`cancelled`). Une erreur arrête la surveillance, sans pause ni reprise automatique, et reste visible
    jusqu'à ce que l'utilisateur relance ou efface : `folder-unavailable` (dossier supprimé, déplacé, démonté,
    illisible), `too-many-files`, `multiple-groups` (deux outils écrivent le dossier : le critère du fichier le
    plus récent ne vaut que pour un seul), `append-<refus>` (`overlap`, `earlier`, `modified`, `linktype`,
    `not-appendable` : la session n'est pas touchée, refus avant écriture), `append-failed` (disque plein,
    erreur d'E/S ou de base : la session reste `incomplete` avec ce qui a été écrit, ADR-040), `session-gone`.
    Seule exception : une session `importing` (ajout manuel ou de la CLI en cours) est réessayée au passage
    suivant. Supprimer la session arrête sa surveillance et attend la fin de son thread (10 s au plus) avant
    de supprimer, pour qu'aucun ajout ne commence sur une session supprimée ; si un ajout tourne, la session
    est `importing` et la suppression est refusée. Si la surveillance demandée par un import ne peut pas
    démarrer (trop de surveillances, arrêt du serveur), l'import reste fait et l'état de la session porte
    l'erreur `start-failed` ;
  - **vie du thread** : un thread par surveillance (`netsift-watch`, 16 au plus), endormi entre deux passages.
    L'arrêt du serveur (`begin_shutdown`) arrête les surveillances et annule leur ajout ; aucune ne démarre
    ensuite (contrôle sous le verrou du registre) ; `wait_jobs` attend leurs threads dans `IMPORT_GRACE`,
    donc dans le `STOP_LIMIT` du desktop (ADR-012). Le desktop demande confirmation avant de quitter tant
    qu'une surveillance tourne, même au repos (`ServerMonitor::running_watches`), puisqu'elle ne sera pas
    relancée ;
  - **pas de persistance** : une surveillance vit en mémoire et ne redémarre pas au lancement suivant (ni
    l'API, ni le desktop, ni la CLI). Elle ajoute des données sans action de l'utilisateur et le dossier a pu
    changer entre deux lancements (capture arrêtée, autre capture) : la relancer reste un choix explicite ;
  - **horloge** : l'horloge murale ne sert qu'à planifier les passages et à dater l'état ; elle est injectée
    (`WatchClock`, `SystemClock` en production) pour que les tests n'attendent pas. L'analyse ne connaît que
    le temps des paquets ;
  - **CLI** : `netsift watch <dossier> --out <données> [--session <id> | --name <nom>] [--interval 60]
    [--settle 0] [--shards N]` ; sans `--session`, les chunks fermés du dossier sont d'abord importés dans
    une nouvelle session ; Ctrl-C arrête la surveillance et annule l'ajout en cours ; code 1 sur erreur ;
  - **UI** : case « Surveiller le dossier » à l'étape 2 de l'assistant, pour l'import d'un dossier comme pour
    l'ajout de chunks (dossier d'un seul jeu, sans sous-dossiers), avec l'intervalle (30 s, 1, 5 ou 15 min) ;
    carte « Surveillance de dossiers » dans la vue Captures (état, dossier, dernier passage, chunks ajoutés,
    fichiers en attente, fichier en cours d'écriture, erreur, Arrêter ou Effacer) et icône discrète devant le
    nom de la session surveillée ; liste rafraîchie toutes les 3 s tant qu'une surveillance est active.
- Conséquences :
  - le dernier chunk d'une capture terminée reste le dernier par nom et n'est jamais lu par la surveillance :
    une fois la capture arrêtée, l'utilisateur l'ajoute par « Ajouter des chunks » (ADR-040) ou « Terminer »
    (ADR-054) ; de même, un
    fichier daté dans le futur ou un chunk fermé plus récent que le suivant (recul d'horloge) attend qu'un
    fichier plus récent apparaisse ;
  - l'étape 2 de l'assistant inventorie le dossier (`/sessions/import/scan`), donc lit l'en-tête et le premier
    paquet du fichier en cours d'écriture, sans rien enregistrer : seul l'import puis la surveillance
    n'y touchent pas ;
  - un anneau qui réutilise ses noms (tcpdump `-C` avec `-W`) réécrit des chunks déjà lus : refus `modified`
    (pris en charge depuis ADR-054) ;
    l'anneau de dumpcap (`-b files:N`) supprime les anciens fichiers et en crée de nouveaux, il est pris en
    charge (les chunks supprimés restent dans la session, mais Save PCAP ne peut plus les relire) ;
  - chaque ajout coûte au moins la phase `finalizing` de toute la session (suivi de P5.13) : l'intervalle le
    borne, il ne le supprime pas. Les bornes partagées d'un import (budget des objets) repartent à zéro à
    chaque ajout (ADR-040) ;
  - tests : `netsift-engine/tests/watch.rs` (horloge simulée, fichiers écrits par des événements datés) : un
    dossier qui grandit donne la session de l'import unique, table par table, une fois le dernier chunk
    ajouté ; le fichier en cours d'écriture n'est lu qu'à l'apparition du suivant, en entier ; fichiers arrivés
    pendant un ajout ou pendant l'intervalle regroupés ; délai de stabilité ; copies et fichiers qui ne sont
    pas des captures ; fichier non capture plus récent, fichier daté dans le futur, N+1 daté avant N, copie
    compressée d'un chunk de la session ; arrêt, annulation, dossier disparu, session supprimée, refus `overlap` sans
    modification de la session. Tests unitaires du listing, de l'ordre naturel et des codes ; tests de l'API
    (import puis surveillance de bout en bout, refus, bornes, arrêt du serveur, lecture seule), de la CLI et
    de la vue Captures.

## ADR-042 — SMB : fichiers recollés par identifiant et par sens, seuls les fichiers complets deviennent des objets

- Contexte : P5.25 (`docs/specs/smb.md`, `docs/specs/documents.md`). L'analyseur SMB sautait les PDU `READ` et
  `WRITE` sans les mettre en tampon ; aucun fichier n'arrivait dans `objects`. En SMB2/3, une réponse `READ` ne
  rappelle ni le fichier ni le décalage, un client garde plusieurs requêtes en vol (crédits) servies dans le
  désordre, une PDU porte jusqu'à 8 Mio de données, et une chaîne composée (`CREATE` + `READ` + `CLOSE`)
  désigne le fichier qu'elle ouvre par un identifiant de substitution. Il fallait aussi décider du sort d'un
  fichier dont on n'a vu qu'une partie.
- Décision :
  - **parseurs** dans `netsift-dissect` (`smb2` : en-tête, chaîne composée, parties fixes de `TREE_CONNECT`,
    `CREATE`, `CLOSE`, `READ`, `WRITE`, `SET_INFO` fin de fichier, en-tête de transformation SMB3), règles
    anti-panique du crate ; l'état dans `netsift-analyze-files` (`smb::files`, `smb::segments`) ;
  - **lecture en flux** : une PDU de plus de `max_pdu` (64 Kio) n'est plus sautée. Chacun de ses messages est
    mis en tampon jusqu'à 64 Kio, un message plus gros jusqu'à ses 512 premiers octets, de quoi lire où sont
    ses données ; celles-ci vont directement au fichier, sans copie intermédiaire. Le tampon de découpage reste
    borné par shard (16 Mio) ;
  - **appariement** requête et réponse par `MessageId` (une réponse provisoire `STATUS_PENDING` laisse la
    requête en attente), au plus 1 024 requêtes en vol par connexion ; un fichier ouvert est créé dès la
    requête `CREATE`, sous le `MessageId` de celle-ci jusqu'à ce que la réponse donne son `FileId` : une
    écriture composée avec son `CREATE` arrive dans le bon fichier. Arbres (`TREE_CONNECT`) retenus par
    connexion (64 au plus) ; les partages de tubes nommés et d'imprimantes, les répertoires et les fichiers
    ouverts avant la capture ne sont pas suivis. Sur un arbre dont le `TREE_CONNECT` n'a pas été vu (peut-être
    `IPC$`), une ouverture n'est pas suivie si son nom est celui d'un tube connu (`srvsvc`, `lsarpc`, `samr`,
    `netlogon`, `wkssvc`, `spoolss`...) ou si la réponse `CREATE` ressemble à un tube (horodatages ou attributs
    nuls). Un `MessageId` réutilisé avant la réponse d'un `CREATE` libère l'ouverture en attente. La fin de
    fichier d'un `SET_INFO` n'est retenue qu'à sa réponse en succès. Les noms sont décodés sans caractères de
    contrôle ni de mise en forme bidirectionnelle (U+200E, U+200F, U+202A à U+202E, U+2066 à U+2069) ;
  - **recollage par fichier et par sens** : lecture et écriture d'un même fichier ouvert sont deux recollages
    distincts, chacun en parties disjointes indexées par décalage (les parties contiguës fusionnent, 4 096
    parties au plus). Un octet reçu deux fois garde, **en lecture, son premier exemplaire** (le fichier n'a pas
    changé entre deux lectures) et, **en écriture, son dernier** : c'est ce que le serveur conserve (un
    archiveur qui réécrit l'en-tête local après le corps, Office, une base de données) ; garder la première
    écriture donnerait un objet « complet » dont l'empreinte ne correspond à aucun fichier réel. Le
    remplacement ne débite pas de nouveau le budget ;
  - **mémoire** : la capacité des tampons, débitée avant toute allocation d'un budget de 128 Mio partagé par
    les shards et recréé à chaque import (même mécanisme que FTP, ADR-032, ADR-023), jamais une taille lue
    dans la capture. Un tampon double par pas de 8 Mio au plus (copies amorties), ou grandit au plus juste
    quand le budget ne permet pas plus : la mémoire réelle ne dépasse pas le budget. 4 096 fichiers ouverts
    suivis au total (part de chaque shard, au moins 16) ;
  - **complet** = les octets reçus couvrent exactement `[0, taille)`, taille donnée par la réponse `CLOSE`
    (attributs demandés), sinon par `SET_INFO` (écriture) ou par la réponse `CREATE` (lecture ; écriture :
    la plus grande de la taille à l'ouverture et de la fin des octets écrits), et aucune écriture refusée par
    le serveur. Un fichier complet de 64 Mio au plus est confié à `put_object` (budget de session des objets,
    ADR-016) et listé par l'étape `objects` (`source = 'smb'`, `uri` = `\\serveur\partage\chemin`) : même
    classement (ADR-039), mêmes vues ;
  - **un fichier partiel est compté, jamais retenu comme objet** : sa ligne `smb_files` (migration 2300) garde
    le partage, le chemin, le sens, la taille connue, les octets vus et la raison (`partial`, `too_large`,
    `memory`, `failed`) ; la vue SMB les compte. Écarté : stocker la partie vue comme objet « partiel ». Son
    empreinte ne désignerait aucun fichier réel (inutilisable pour une recherche d'indicateur), les trous
    seraient comblés de zéros ou recollés bout à bout, le classement lirait un contenu tronqué (format et
    « nom trompeur » faux), et la table `objects` est dédupliquée par contenu. C'est aussi la règle de HTTP
    (pas de `206`, pas de corps tronqué) et de FTP (transfert tronqué sans objet) ;
  - **SMB3 chiffré** : chaque message à en-tête de transformation est compté (`smb_sessions.encrypted`), rien
    n'est déchiffré ; la vue SMB signale les sessions chiffrées. SMB 3.1.1 compressé (`\xfcSMB`) et SMB1 ne
    sont pas lus.
- Conséquences : la table `smb_files` ne dépend ni de l'ordre d'arrivée ni du nombre de shards (une connexion
  est traitée par un seul shard, lignes écrites une fois sur `(flow_id, seq)`), vérifié par le test
  d'équivalence fichier unique et chunks de 64 Kio, 1, 4 et 7 shards ; le résultat ne dépend du nombre de
  shards que lorsqu'une borne partagée est atteinte. Le recalage après une trame illisible se fait sur place
  dans la boucle de découpage, sans copie ni récursion (coût linéaire, au plus 7 octets gardés entre deux
  segments). Limites : multicanal SMB 3 (un même fichier lu par
  plusieurs connexions TCP, qui peuvent être sur des shards différents) non recollé ; un message dont les
  données commencent au-delà de 512 octets n'est pas suivi ; une perte de segments rend le fichier en cours
  partiel et force une resynchronisation sur la PDU suivante ; un nom contenant `#` est coupé par
  `documents::file_name` pour l'extension (sans effet sur le contenu). Sessions antérieures : `smb_files` est
  créée vide par la mise à niveau, donc « non analysée » jusqu'à un réimport (ADR-013) ; la vue SMB le dit
  (`SmbStats.files_analyzed`).

## ADR-043 — Fiche hôte : une route par section dans la crate du groupe qui possède les tables

- Contexte : P5.12 (onglet Hosts, `docs/specs/hosts.md`). La fiche d'un hôte agrège ce que tous les groupes
  savent de lui : flux, conversations, ports et rôles (`traffic`), DNS, HTTP et TLS (`web`), MAC et ARP
  (`local`), fichiers, SMB et FTP (`files`), MQTT, SIP, Telnet et IBM MQ (`messaging`). ADR-033 et ADR-036
  interdisent à une crate de vues de dépendre d'une autre crate de vues ou du store d'un autre groupe ; une
  requête par section est demandée (moins de 300 ms chacune sur une grosse session).
- Options écartées :
  - **une route unique d'agrégation dans `netsift-api`** (qui dépend de tout) : une requête monstre dont le
    temps est la somme des sections, sans chargement progressif, ni section repliée sans coût ; elle grossirait
    la crate d'assemblage, recompilée par toute modification d'une vue, et irait contre ADR-033 (les routes
    de vues vivent dans leurs crates) ;
  - **une crate `netsift-api-hosts` dépendant de tous les stores de groupes** : nouvelle exception au graphe
    des dépendances, et chaque branche qui change une table d'un groupe recompilerait cette crate et
    éditerait son code ;
  - **une table d'hôtes enrichie en fin d'import** (compteurs par protocole) : coût à chaque import et à
    chaque ajout de chunks (ADR-040) pour une fiche ouverte de temps en temps, colonne à ajouter par
    protocole, sessions anciennes non couvertes.
- Décision :
  - **une route par section, dans la crate de vues du groupe qui possède ses tables**, sous le préfixe
    commun `/sessions/{id}/hosts/{ip}` : `traffic` sert la liste (`/hosts`, `/hosts/stats`), l'identité
    (`/hosts/{ip}`), la série (`/timeline`), les pairs (`/peers`) et les services (`/services`), et filtre les
    identifiants par hôte sur sa route existante (`/credentials?host=`) ; `web` sert `/web`, `local`
    `/local`, `files` `/files`, `messaging` `/messaging`. Chaque crate ajoute un module `hosts` (une ligne
    `mod`, une ligne `.merge`, points d'assemblage d'ADR-033) et son store un module `host_<groupe>` (`hosts`
    pour `traffic`), réexporté par `netsift-store` (ADR-036). L'UI assemble les sections : une requête
    chacune, en parallèle, une section repliée n'étant pas demandée ;
  - **socle commun** : la ligne d'activité (« l'hôte apparaît N fois dans tel protocole, avec tel rôle, tant
    de pairs, de telle date à telle date ») est décrite par chaque groupe en constantes
    (`netsift_store_core::host::ActivitySpec` : table, colonnes de l'adresse, du pair et des dates, unité,
    vue qui détaille) et comptée par une seule fonction du socle du store ; son DTO (`HostActivity`,
    `HostRole`, `ActivityUnit`) et l'analyse de l'adresse du chemin (`parse_ip`, 400 si invalide) sont dans
    `netsift-api-core::host`. Un protocole ajouté à un groupe ajoute une ligne à la liste de son groupe,
    rien ailleurs ;
  - **index** (migration `2400_hosts.sql`) : deux index couvrants des flux par adresse source et destination
    (`first_ts, last_ts, bytes_fwd, bytes_rev`), qui remplacent les index sur l'adresse seule, les index
    client de HTTP et TLS, et un index couvrant partiel des requêtes DNS d'un client ; celui-ci est nommé par la
    requête (`INDEXED BY`) après vérification de son existence dans `sqlite_master`, seule exception à la règle
    d'ADR-023 et ADR-030, parce que SQLite lui préfère un parcours par saut cinq fois plus lent sur un client
    chargé ; les autres lectures par adresse avaient déjà leur index ou portent sur des tables petites. Aucune table, aucune étape de fin d'import : la vue est analysée dès que ses sources le sont,
    sessions anciennes comprises ;
  - **plage temporelle** (ADR-030) : les sections lues dans des tables repliées par la base de plage (liste,
    identité, pairs, services) l'ouvrent comme les vues agrégées ; les autres filtrent leurs enregistrements
    ponctuels par leur date, leurs lignes repliées par chevauchement ; la série répartit le volume de chaque
    flux uniformément sur sa durée et ne garde que la part dans la période ;
  - **lien depuis toutes les vues** : le layout de session pose une fois `HostLinkContext`, `Endpoint` devient
    un lien vers `/sessions/{id}/hosts/{ip}` ; mode sans lien (`link={false}`, `NoHostLink`) dans un élément
    déjà interactif (`DataTable` à lignes cliquables, `BarList` sélectionnable, en-têtes dépliables).
- Conséquences : aucune crate ni dépendance nouvelle ; une section nouvelle est une route de plus dans la
  crate de son groupe et un composant dans `ui/src/views/hosts/`. Une fiche ouverte envoie jusqu'à neuf
  requêtes (dont certaines partagées entre sections) au lieu d'une ; chacune est bornée (top 10, 20, 200) et
  lit un hôte par un index qui commence par son adresse, sauf la série, linéaire en nombre de flux de l'hôte
  par index couvrant (`docs/perf/hosts.md`). Les index couvrants des flux ajoutent les colonnes de dates et
  d'octets aux deux index par adresse qu'ils remplacent. La source de chaque nom (DNS, NBNS, DHCP) n'est pas
  stockée : `hosts.names` reste réuni, la section DNS dit quels noms résolvent vers l'adresse.

## ADR-044 — MQTT sur WebSocket : l'analyseur `mqtt` lit lui-même l'Upgrade

- Contexte : P5.15b (`docs/specs/mqtt.md`). MQTT passe aussi par WebSocket (RFC 6455, section 6 des specs
  OASIS) : une requête HTTP/1.1 `GET` avec `Upgrade: websocket`, une réponse `101`, puis des trames. La spec
  validée prévoyait que l'analyseur `http` garde la requête d'Upgrade, décode les trames et confie les
  charges au moteur de connexion MQTT (`mqtt::Conn`). Depuis ADR-034, `http` est dans le groupe `web` et
  `mqtt` dans le groupe `messaging`, et un groupe ne dépend jamais d'un autre. Trois pistes :
  (a) `http` signale l'Upgrade et le moteur ou le registre transmet le flux à `mqtt` ; (b) un analyseur
  WebSocket propre dans `messaging` ; (c) l'analyseur `mqtt` reconnaît lui-même l'ouverture WebSocket.
- Décision : **(c)**.
  - **lecture** : `netsift_dissect::websocket` (pur, borné, fuzzé, cible `websocket`) lit les têtes de
    l'ouverture (requête `GET` HTTP/1.x et réponse, 8 Kio au plus, 64 lignes : chemin, `Host`, `Upgrade`,
    `Sec-WebSocket-Protocol`, `Sec-WebSocket-Extensions`, valeurs bornées) et décode les trames par un
    décodeur incrémental (FIN, RSV, opcode, longueurs 7/16/64 bits, masque) qui démasque par morceaux de
    4 Kio dans un tampon alloué une fois, sans jamais allouer selon la longueur annoncée ; trames de
    contrôle de 125 octets au plus, entières, code et raison de `close` lus ; opcode réservé, RSV sans
    extension, contrôle fragmenté ou trop long, continuation hors message, message dans un message :
    décodeur arrêté. Ce n'est pas un second parseur HTTP : seuls les champs d'une ouverture WebSocket sont lus ;
  - **détection** : dans l'analyseur `mqtt`, une connexion TCP dont la première donnée du client commence
    par `GET ` (sur tout port) passe par la lecture de l'ouverture au lieu de la sonde MQTT. Elle est MQTT si
    la réponse `101` choisit `mqtt` ou `mqttv3.1`, ou n'en choisit aucun alors que la requête en proposait un ;
    sinon si la première charge binaire du client est un CONNECT valide et exact (règle 2 de la spec), les
    charges étant gardées jusque-là (16 trames du client au plus, dans le budget de sonde) ; sinon elle est
    ignorée. Les charges des messages binaires sont données au même `Conn` que TCP (`transport = 'ws'`,
    chemin, hôte, sous-protocole, code de fermeture) : un paquet coupé entre trames ou messages, plusieurs
    paquets par trame, des trames de contrôle intercalées ne changent rien au flux d'octets vu par le moteur ;
  - **cas limites** : messages texte comptés dans `protocol_errors` et ignorés ; `permessage-deflate` négocié :
    connexion marquée `ws_compressed`, et les charges d'un sens ne vont plus au moteur dès son premier message
    compressé (RSV1), ses trames de contrôle restant lues ; trame invalide : les deux sens s'arrêtent ; trou de
    réassemblage dans les trames : le sens s'arrête (compté dans `gaps`), le découpage WebSocket ne se
    resynchronise pas ;
  - **bornes** (ADR-023) : les têtes et les charges en attente de décision sont imputées au budget de sonde
    de `mqtt` (32 Mio partagés), les têtes coupées entre segments et les octets du client avant la réponse à
    un quart au plus de ce budget (les sondes MQTT des autres ports ne sont pas affamées) ; des octets du
    client au-delà de 64 Kio avant la réponse font abandonner la connexion (jamais coupés) ; la détection
    sans sous-protocole abandonne après 16 trames du client ou 16 trames du serveur ; une connexion suivie prend en plus de sa part fixe l'état WebSocket
    (décodeurs et tampon de démasquage, environ 4,5 Kio) sur le budget d'état ; au-delà ou à la borne de
    connexions, elle est comptée non suivie, comme sur TCP ;
  - (a) écarté : il faudrait un canal entre analyseurs (le trait `Analyzer` est figé et ne permet pas à un
    analyseur d'en appeler un autre), un ordre d'exécution garanti des analyseurs dans un shard et un type
    d'événement partagé dans le socle, ou une dépendance `web` -> `messaging` interdite ; (b) écarté : même
    lecture de l'ouverture qu'en (c), mais avec un état de connexion MQTT à partager entre deux analyseurs
    ou un moteur dupliqué.
- Conséquences :
  - l'analyseur `http` est inchangé : la transaction de l'Upgrade reste dans `http_transactions` et la
    connexion y passe toujours en tunnel à la réponse `101`. Les têtes d'une connexion qui commence par `GET `
    sont donc lues deux fois (par `http` et par `mqtt`), pour quelques centaines d'octets par connexion ;
  - toute connexion HTTP en clair crée une entrée dans la table de flux de `mqtt` jusqu'à la fin de sa tête
    de requête (tampon borné à 8 Kio quand la tête est coupée entre segments, aucune copie sinon), puis passe
    à « ignorée » si elle ne demande pas WebSocket ;
  - le premier segment du client doit contenir `GET ` en entier (4 octets) ; HTTP/2 (RFC 8441) et `wss`
    (TLS) ne sont pas reconnus ;
  - un futur protocole sur WebSocket (STOMP, AMQP sur WebSocket...) dans un autre groupe réutiliserait
    `netsift_dissect::websocket` de la même façon, sans lien avec `mqtt`.

## ADR-045 — Rapports : modèle indépendant du format, règles de risque explicites, HTML autonome

- Contexte : P5.18. Deux rapports (synthèse non technique, rapport technique) en anglais ou en français,
  sur une session ou une plage, produits par l'application et la CLI, remis à des tiers. P5.19 ajoutera un
  PDF natif à partir du même modèle. Contraintes : sessions de plusieurs millions de paquets (mémoire
  bornée), contenu de capture hostile, aucune ressource externe, jamais de rendu dans la webview
  (ADR-006, ADR-016).
- Décision :
  - **crate `netsift-report`**, qui ne dépend que de `netsift-store` (plus `rusqlite`, `serde`, `sha2`,
    `base64`) et que seules `netsift-api` et `netsift-cli` utilisent. Elle lit la base de la session en
    SQL (lecture seule) plutôt que par les routes des vues : un rapport traverse tous les groupes d'onglets
    (ADR-033, ADR-036), et une crate de vues ne peut pas dépendre des autres ;
  - **trois étages** : `build` lit le **modèle** (`model::Report`, `serde::Serialize`), sans texte traduit
    ni mise en forme (clés `MetricKey`, `ListKey`, `FactKey`, `RuleId`, nombres bruts, horodatages en ns,
    textes de capture tels que lus mais coupés à 160 caractères) ; `compose` en fait un **document neutre**
    (`doc::Document` : titres, paragraphes, paires, chiffres, tableaux, graphiques sous forme de données,
    constats) dans une langue ; un **rendu** dessine le document (`html::render` en P5.18, un rendu PDF en
    P5.19 sans toucher aux deux premiers étages). Les caractères invisibles (contrôles, remplacements
    bidirectionnels, largeur nulle) sont écrits `[U+XXXX]` au moment de la composition, pour tous les
    rendus ;
  - **bornes** : top 10, 10 preuves par constat (plus le total), 25 fichiers sources, 20 anomalies,
    50 identifiants, 120 points de série ; toutes les agrégations en SQL (`LIMIT`, `GROUP BY`) ; la taille
    du modèle et du fichier ne dépend pas de la session. Période d'ADR-030 (ponctuel par horodatage,
    replié par chevauchement) ; tables repliées en fin d'import sur la session entière, flux sommés sous
    plage ;
  - **sections par protocole déclarées comme des données** (`collect/modules.rs` : table qui dit si
    l'analyseur a tourné, requêtes de chiffres, requêtes de listes) ; un nouveau protocole ajoute une entrée
    et ses libellés, et un test exécute chaque requête sur le schéma courant ;
  - **règles de risque explicites** (`rules.rs`) : identifiant stable, gravité fixe, requête de comptage et
    requête de preuves (trame ou flux, extrémités, détails), condition exacte écrite dans l'annexe du
    rapport ; aucune pondération ni score global. Quatorze règles en P5.18 (identifiants en clair et
    cassables, Telnet et FTP sans TLS, TLS obsolète, suites faibles, certificats, balayage de ports, outil
    de balayage SIP, services hors de leurs ports, MQTT sans authentification, IBM MQ sur canal système,
    documents au nom trompeur, SMB1, conflits ARP), chacune testée sur des lignes positives et négatives ;
  - **HTML autonome** : CSP `meta` dont la seule ouverture est l'empreinte SHA-256 de la feuille de style
    intégrée (pas de `'unsafe-inline'`, donc aucun attribut `style`), toutes les autres directives à
    `'none'` ; aucun script, aucune ressource, liens internes seulement ; tout texte échappé ; graphiques
    SVG générés en Rust ; mise en page imprimable (A4). Heures en UTC, noms des fichiers sources sans
    leur chemin ;
  - **identifiants** : les secrets ne sont lus en base que si `show_credentials` est demandé (désactivé
    par défaut, explicite dans l'UI et la CLI) ; la synthèse n'en imprime jamais ;
  - **job comme Save PCAP** (ADR-021) : `POST /sessions/{id}/reports` (202), polling, annulation (drapeau
    entre les étapes et `sqlite3_interrupt` sur la connexion pour une requête longue), fichier
    `<données>/exports/netsift-<session>-<kind>-<lang>-<job>.html` nommé par le serveur, écrit en `.part`
    puis renommé, jamais écrasé, au plus 2 rapports simultanés, refusé par un serveur `--read-only` ;
    livraison par le plugin opener (fichier ou dossier, portée `exports/`) en desktop, pièce jointe en web ;
  - **UI** : vue « Rapports » du groupe `session` (pas de carte de module dans l'Overview).
- Conséquences : le rapport dépend du schéma des tables (requêtes SQL propres) : un changement de schéma
  casse le test qui exécute toutes ses requêtes, pas la production en silence. Les jobs vivent en mémoire,
  les fichiers restent dans `exports/` (aucune purge, comme les exports). Le rapport technique de la
  démonstration est fixé par un instantané `insta` du modèle. Limites : balayages UDP non détectés,
  conflits ARP légitimes (VRRP) signalés comme possibles, règles limitées à ce que les analyseurs
  enregistrent. Mesures : `docs/perf/reports.md`.

## ADR-046 — Rapports PDF : krilla, polices IBM Plex embarquées, mise en page propre au PDF

- Contexte : P5.19. Les deux rapports d'ADR-045 doivent aussi exister en PDF natif, généré côté Rust depuis le
  même document neutre (`doc::Document`) que le HTML, sans navigateur ni outil externe : polices embarquées,
  tableaux sur plusieurs pages, graphiques vectoriels, texte sélectionnable et copiable (français, adresses IPv6),
  aucun contenu actif. Contraintes du dépôt : Rust pur, licences permissives (`deny.toml`, une seule version par
  crate), taille du binaire.
- Options comparées (versions de décembre 2026) :

  | Crate | Licence | Niveau | Polices | Dépendances | Constat |
  |---|---|---|---|---|---|
  | `printpdf` 0.13 | MIT AND BSD-3-Clause | haut (mise en page HTML intégrée) | sous-ensembles via sa pile de texte | par défaut `azul-layout`, `azul-css`, `rust-fontconfig`, césure, décodeurs d'images ; API refaite à chaque version majeure | trop lourd pour un document que nous mettons en page nous-mêmes ; la mise en page HTML intégrée n'apporte rien ici |
  | `pdf-writer` 0.15 | MIT OR Apache-2.0 | bas (objets PDF un à un) | à écrire : sous-ensemble (`subsetter`), polices CID, `ToUnicode`, largeurs | minimales | le plus léger, mais tout le traitement des polices et des annotations serait notre code à maintenir |
  | `krilla` 0.8 | MIT OR Apache-2.0 | moyen (surfaces, glyphes, chemins) | TrueType/OpenType, sous-ensembles (`subsetter`), `ToUnicode`, métriques (`skrifa`) | `pdf-writer`, `skrifa`/`read-fonts`/`write-fonts`, `subsetter`, `kurbo`, `tiny-skia-path`, `xmp-writer` ; sans les fonctions par défaut, ni décodeurs d'images ni `rustybuzz` | retenu |

- Décision :
  - **krilla** sans ses fonctions par défaut (`raster-images`, `simple-text`), utilisé par l'export PDF de Typst,
    maintenu, construit sur `pdf-writer` : il écrit les polices CID en sous-ensemble avec leur `ToUnicode`, les
    chemins, les liens internes, les signets et les métadonnées (titre, langue), et sort un PDF 1.7 à table de
    références croisées classique. `skrifa` (même version que krilla) donne la table des caractères et les
    chasses pour la mise en page ;
  - **polices IBM Plex** (SIL OFL 1.1) : Plex Sans normal et demi-gras pour le texte et les titres, Plex Mono pour
    les adresses, empreintes, identifiants et heures (un zéro distinct de la lettre O, des colonnes qui
    s'alignent). Deux familles plutôt qu'une : une police à chasse fixe seule rend les paragraphes de la synthèse
    longs et peu lisibles, une proportionnelle seule fait danser les empreintes. Couverture : latin étendu, grec,
    cyrillique, espaces typographiques du français. Fichiers TTF non modifiés dans `crates/netsift-report/fonts/`
    (origine et empreintes dans son `README.md`), inclus par `include_bytes!` (environ 590 Kio), licence ajoutée
    aux licences tierces comme troisième sorte de paquet (`EMBEDDED_FONTS`, `docs/LICENSES.md`). Les polices
    déjà présentes dans l'image de dev (Liberation 1.07) sont sous GPLv2 avec exception : écartées ;
  - **texte glyphe par glyphe**, sans mise en forme OpenType (ni ligature ni crénage) : un hash ou une adresse
    se lit et se copie exactement comme écrit, et la largeur mesurée pour couper les lignes est celle dessinée.
    Un caractère que les polices n'ont pas (CJK, arabe, emoji) est écrit `[U+XXXX]`, comme les caractères
    invisibles déjà neutralisés par `compose` (ADR-045) ; il n'y a donc jamais de texte bidirectionnel à
    ordonner ;
  - **mise en page propre au PDF** (`pdf/layout.rs`, `pdf/table.rs`, `pdf/blocks.rs`) : flux de blocs en pages
    A4 sous forme d'opérations de dessin, écrites quand toutes les pages sont connues (« Page n sur N », numéros
    de page du sommaire, destinations des liens). Les tableaux calculent leurs largeurs sur le contenu
    (identifiants, chiffres, adresses et heures d'abord entiers, petites colonnes de texte servies avant les
    longues, texte réduit jusqu'à 76 % pour un tableau très large avant de couper un identifiant), répètent leur
    en-tête et ne coupent une ligne entre deux pages que si elle dépasse une page ; mêmes règles de coupure que
    le HTML (`text::address_port`). Les graphiques sont dessinés depuis la géométrie partagée avec le SVG
    (`chart.rs`) : un seul calcul des barres et des libellés pour les deux rendus ;
  - **rien d'actif** : ni JavaScript, ni `OpenAction`/`AA`, ni action autre que les liens internes du sommaire,
    ni pièce jointe, ni formulaire, ni lien externe ; métadonnées réduites au titre du rapport, à la langue et
    au créateur (`NetSift`, sans `/Producer`), reprises dans le flux XMP que krilla écrit avec le nombre de pages
    et l'identifiant du document (empreinte du contenu), sans le nom de la session ni aucun texte de capture ;
    PDF non balisé (pas d'arborescence de structure) ;
  - **bornes après affichage** : un caractère invisible écrit `[U+XXXX]` occupe huit caractères ; `compose`
    recoupe chaque texte à sa borne après cette expansion (`text::visible_within`), pour les deux rendus, afin
    qu'un secret fait de caractères invisibles ne produise pas des centaines de pages ;
  - **intégration** : option `format` (`html` par défaut, `pdf`) du job de rapport (`ReportJob.format`, fichier
    `.pdf` dans `exports/`, mêmes `.part`, annulation vérifiée aussi après le rendu), `netsift report --format`,
    choix « HTML | PDF » dans la vue Rapports.
- Conséquences : krilla tire `base64` 0.22 alors que nos crates utilisent la 0.23 : les deux versions sont dans
  le binaire. `cargo deny` ne le signale pas, car la 0.23 est aussi dans l'arbre de Tauri, ignoré par `skip-tree` ;
  à résorber quand krilla passera à la 0.23. Le rendu PDF ne prend aucune décision de contenu (ADR-045) : un bloc ajouté au document doit
  être dessiné par les deux rendus. Les tests relisent chaque PDF avec `lopdf` (dev-dependency, MIT) : structure,
  texte extrait par `ToUnicode`, absence de noms actifs. Le binaire `netsift` en release grossit de 2,8 Mio
  (+11 % : 0,6 Mio de polices, 2,2 Mio de code) ; le rendu prend 30 ms pour un rapport technique de 14 pages
  (`docs/perf/reports.md`). Limites : pas de police pour les écritures non latines, grecques ou
  cyrilliques (écrites par point de code), pas de PDF balisé (accessibilité) ni PDF/A, pas de liens dans le texte
  courant (le document neutre n'a pas de renvoi en ligne).

## ADR-047 — Fichiers du dossier d'exports, fin des jobs et fichiers temporaires laissés par un arrêt brutal

- Contexte : P6.3. Les exports PCAP et les rapports s'accumulent dans `<données>/exports/` sans moyen de les
  voir ni de les supprimer depuis l'application (ADR-021, ADR-045) ; les jobs vivent en mémoire, donc un fichier
  d'un lancement précédent n'est plus téléchargeable en mode web. Le desktop se fermait sans confirmation pendant
  un export (ADR-021). Plusieurs écritures passent par un fichier temporaire puis un renommage, et un arrêt brutal
  peut en laisser : téléchargement d'une mise à jour (dans un dossier choisi par l'utilisateur, ADR-027, y compris
  quand le téléchargement s'arrêtait entre la création du `.part` et la prise de son garde), objets extraits et
  miniatures (`.tmp`, ADR-016). Enfin, un champ mal typé de `online` dans `settings.json` remettait tous les
  réglages à leur défaut (ADR-025).
- Décision :
  - **routes** `GET /export-files` (`ExportFileList` : dossier, fichiers du plus récent au plus ancien, 1 000 au
    plus, total), `GET /export-files/{name}` (pièce jointe, mêmes en-têtes que `/exports/{job}/file`) et
    `DELETE /export-files/{name}` (204), dans `netsift-api` (module `export_files`), à côté des jobs dont il
    doit connaître les fichiers en cours d'écriture ;
  - **noms** : seuls les noms que le serveur donne sont vus, `netsift-` puis `[a-z0-9-]+`, extension `.pcapng`
    (PCAP), `.html` ou `.pdf` (rapports), 128 octets au plus : ni séparateur, ni `..`, ni caractère de contrôle,
    rien qui sorte du dossier, que le nom arrive brut ou encodé (`%2f`, `%2e%2e`, `%00`) ; seulement un fichier
    régulier directement dans `exports/`, vérifié sans suivre de lien (`symlink_metadata`,
    `DirEntry::file_type`) : un lien ou un dossier au nom valide n'est ni listé, ni lu, ni supprimé (404). Au
    téléchargement, le fichier ouvert est comparé au fichier vérifié (périphérique et inode sous Unix) ; sous
    Windows, il est ouvert sans suivre de point d'analyse (`FILE_FLAG_OPEN_REPARSE_POINT`) et refusé s'il n'est
    pas un fichier régulier. Les
    autres fichiers du dossier (déposés à la main, `.part` d'un job en cours) ne sont ni listés ni supprimables :
    l'utilisateur les gère avec son gestionnaire de fichiers. Au plus 100 000 entrées lues par liste ;
  - **suppression** : définitive (pas de corbeille), après confirmation dans l'UI ; refusée par un serveur
    `--read-only` (403, garde et route), refusée pour le fichier qu'un job en cours écrit (409
    `export-file-busy`, le job a pu renommer son fichier sans être encore marqué terminé), 409
    `export-file-locked` quand le système la refuse (fichier ouvert sous Windows), 404 fichier absent, 400 nom
    invalide. La liste et le téléchargement restent permis en lecture seule (lectures) ;
  - **UI** : carte « Fichiers exportés » de Paramètres, entre « En ligne » et « À propos ». Le dossier est commun
    à toutes les sessions et survit aux jobs : la vue Rapports et le dialogue Save PCAP, liés à une session et à
    ses jobs, ne sont pas le bon endroit. Tableau (nom tronqué au milieu, type, taille, date de modification avec
    le fuseau), cartes sous 768 px ; « Ouvrir le dossier » en desktop (plugin opener, portée inchangée),
    téléchargement par fichier en web ;
  - **`ExportJob.path` retiré** : l'UI de Save PCAP ne l'a jamais lu (le desktop ouvre le dossier, le web
    télécharge par l'identifiant du job) ; un chemin absolu de moins dans l'API. `ReportJob.path` reste : il sert
    à « Ouvrir le rapport » en desktop ;
  - **fin d'un job** (`exports::finish`, `reports::finish`) : un job qui finit `cancelled` ou `failed` ne laisse
    aucun fichier à lui. Son `.part` est supprimé s'il reste (défense en profondeur derrière le garde du writer) ;
    un fichier complet dont l'annulation est arrivée avant que le job soit marqué terminé est supprimé et le job
    marqué `cancelled` (une annulation après la fin ne change rien, comme avant). Une panique du thread
    d'export ou de rapport est attrapée (`catch_unwind`) : le job passe `failed` au lieu de rester `running` pour
    toujours, son `.part` est supprimé. Un fichier qui existait déjà (`DestinationExists`) appartient à quelqu'un
    d'autre et n'est jamais touché ; seul un fichier régulier est supprimé, jamais à travers un lien ;
  - **fermeture du desktop** : confirmée aussi pendant un export PCAP ou un rapport (`ServerMonitor::running_exports`,
    `running_reports`, comptés dès la réservation de leur place), même dialogue natif que pour un import, texte
    élargi. Remplace, sur ce point, la décision d'ADR-021 (« la fermeture du desktop ne demande pas de
    confirmation pour un export ») : un rapport ou un gros export peut prendre des minutes ;
  - **téléchargement d'une mise à jour** : le `.part` est créé sur le thread bloquant avec son garde
    (`PartFile::create`) : un téléchargement abandonné pendant la création (arrêt du serveur) laisse le garde au
    résultat que personne n'attend, qui supprime le fichier. Pendant le téléchargement, `<données>/update-download.json`
    note la destination et le PID ; il est supprimé à la fin du téléchargement. Au démarrage d'un serveur non
    `--read-only`, avant tout téléchargement, la note est lue et supprimée ; puis, sur un thread de fond (le
    dossier choisi par l'utilisateur peut être lent à lister), les fichiers réguliers du dossier de destination
    nommés exactement `<nom>.<pid>-<n>.part` (noms que ce téléchargement a pu utiliser) et modifiés il y a au moins
    5 minutes sont supprimés ; s'il en reste de plus récents (un autre processus NetSift sur le même dossier de
    données), la note est réécrite pour un démarrage suivant, sauf si un nouveau téléchargement a écrit la sienne
    entre-temps (création exclusive) ;
  - **GeoIP** : le téléchargement se fait en mémoire (`get_bytes`), sans `.part` ; les `.tmp` d'installation sont
    déjà supprimés au démarrage (ADR-015) ;
  - **objets extraits et miniatures** : au démarrage d'un serveur non `--read-only`, un thread de fond
    (`netsift_engine::housekeeping`) supprime dans `sessions/*/blobs/<aa>/` et `sessions/*/thumbs/<aa>/` les
    fichiers réguliers nommés exactement comme leurs temporaires (`.<sha256>.<pid>.<shard>.<n>.tmp`,
    `.<sha256>.png.<pid>.<n>.tmp`), jamais un fichier de ce processus (PID dans le nom : miniatures écrites à la
    demande, import lancé aussitôt) ni un fichier modifié depuis moins de 5 minutes (un `netsift ingest` lancé sur
    le même dossier de données). La corbeille des sessions supprimées est ignorée. Thread de fond : lister les
    dossiers d'objets de toutes les sessions peut prendre un moment, le serveur ne l'attend pas ;
  - **`settings.json` lu champ par champ** : chaque réglage de `online` est lu seul (un champ qui n'est pas un
    booléen garde son défaut, désactivé, sans toucher l'autre), une section `online` qui n'est pas un objet compte
    comme absente, et les bandeaux masqués restent lus un par un. Un fichier qui n'est pas un objet JSON, illisible
    ou trop grand donne toujours les défauts.
- Conséquences : pas de purge automatique (âge, taille totale) : la suppression reste une décision de
  l'utilisateur. Un fichier déposé dans `exports/` sous un autre nom n'apparaît pas dans l'UI. Un `.part` de mise à
  jour de moins de 5 minutes au démarrage attend le démarrage suivant, et un nouveau téléchargement remplace la note
  d'un ancien (l'orphelin éventuel de l'ancien reste alors dans le dossier choisi). Les règles d'âge et de PID
  supposent des horloges cohérentes : un fichier daté du futur n'est jamais supprimé.

## ADR-048 — Caractères invisibles d'une capture : marque visible dans l'UI, valeur brute à la copie

- Contexte : P6.1. Un texte venu d'une capture (nom DNS, URL, en-tête, nom de fichier SMB ou FTP, sujet MQTT,
  message SIP ou SSDP...) peut contenir des remplacements bidirectionnels (U+202E transforme
  `invoice<U+202E>fdp.exe` en `invoiceexe.pdf` à l'écran), des isolats, des caractères de largeur nulle ou des
  contrôles. Les rapports les écrivent déjà `[U+XXXX]` (ADR-045, `netsift-report/src/text.rs`) ; l'UI n'avait que
  des retraits ad hoc (Pictures, Documents, canevas de Network), qui cachaient le caractère au lieu de le montrer,
  et la visionneuse de Pictures copiait la valeur nettoyée.
- Décision :
  - **une fonction et un composant communs** : `visibleText` (`ui/src/lib/visibleText.ts`) écrit chaque caractère
    invisible `[U+XXXX]`, comme les rapports, pour les endroits qui ne prennent que du texte (`title`, `alt`,
    `aria-label`, libellés et infobulles des graphiques, canevas) ; `CaptureText` (`ui/src/components/`) affiche une
    **marque discrète** (le point de code dans un cadre fin, en gris, non sélectionnable), sa nature dans
    l'infobulle (« Caractère de contrôle bidirectionnel U+202E »), une seule marque pour une suite du même caractère
    (avec son nombre), au plus 100 marques puis du texte `[U+XXXX]` (DOM borné) ;
  - **même ensemble que `text.rs`** (contrôles C0 et C1 sauf la tabulation, U+00AD, U+034F, U+061C, remplissages
    hangul, U+180E, U+200B-200F, U+202A-202E, U+2060-2069, sélecteurs de variante, U+FEFF, étiquettes), plus
    **U+2028 et U+2029**, qui coupent une cellule d'une ligne ; un texte sur plusieurs lignes (`<pre>` des messages
    bruts SIP, SSDP, des transcriptions, listings FTP, extraits MQTT et IBM MQ) garde ses sauts de ligne (LF et
    CRLF), un CR isolé reste marqué ;
  - **isolation** : un texte qui a une marque ou une lettre de droite à gauche est rendu dans un `span`
    `dir="ltr"` et `unicode-bidi: isolate`, qui ne peut pas réordonner ce qui l'entoure ; un texte ordinaire est
    rendu tel quel, sans élément de plus (DOM et captures inchangés). Un texte rendu en fragments (surlignage d'une
    recherche, tête et fin d'un nom tronqué au milieu) est isolé une seule fois (`IsolatedText`, fragments
    `CaptureText isolate={false}`), pour qu'un mot de droite à gauche garde son ordre d'un fragment à l'autre ;
  - **troncature après expansion** : une marque est atomique (`inline-block`), une coupure CSS passe avant ou après ;
    les libellés tronqués en texte (`truncateLabel`, `truncateMiddle`, canevas) sont bornés après l'écriture
    `[U+XXXX]` sans jamais couper une notation ni une paire de substitution (`visibleWithin`, `visibleMiddle`,
    comme `visible_within` de `text.rs`) ;
  - **copie brute** : `CopyButton`, `SecretValue` et les copies des vues reçoivent toujours la valeur brute ; seuls
    l'affichage et les infobulles changent. Une sélection copiée à la main ne contient pas les marques ;
  - **application par les composants partagés** d'abord : cellules texte de `DataTable`, `BarList`,
    `MiddleTruncate`, noms d'`Endpoint`, `FilterChip`, `Badge`, `SecretValue`, `StatCard`, titres de `PageHeader`,
    `Card` et `Dialog`, `normalizeOption` des graphiques (catégories et légendes) et `escapeHtml` / `truncateLabel`
    des infobulles ; puis les champs propres à chaque vue. Les retraits ad hoc sont supprimés ; un nom fait
    seulement de caractères invisibles s'affiche désormais par ses marques au lieu du nom de fichier de secours.
- Conséquences : toute nouvelle vue affiche un texte de capture par `CaptureText` (ou un composant partagé qui
  l'utilise) et ses `title` par `visibleText`. U+2028/U+2029 sont marqués dans l'UI mais pas encore dans les
  rapports (`text.rs`, à aligner). Le bidi implicite d'un texte de droite à gauche sans contrôle reste appliqué à
  l'intérieur de l'isolat (lecture naturelle de l'arabe ou de l'hébreu) ; un libellé dessiné par ECharts ou sigma
  n'est pas isolé, seulement débarrassé de ses contrôles.

## ADR-049 — Classement des documents : partie pure dans `netsift-dissect`, fuzzée sans le store

- Contexte : P6.4. Le classement des objets extraits (ADR-039 : répertoire central ZIP, répertoire OLE, en-tête
  COFF, texte) lit des décalages et des longueurs dans des fichiers hostiles, mais vivait dans
  `netsift-store-files`, que `fuzz/` n'atteint pas (il dépend d'`analyze`, `capture`, `engine`, `geo`) et ne doit
  pas atteindre directement : le store tire SQLite et ses tables. Il n'y avait donc pas de cible de fuzz. Les
  règles d'ADR-036 voulaient qu'un groupe du store ne dépende que de `store-core`.
- Décision :
  - la partie pure (constantes de bornes, `Category`, `Classification`, trait `Source` et sa lecture d'une
    tranche, `file_name`, `classify` et ses décodeurs) passe telle quelle dans `netsift_dissect::documents`,
    avec ses tests ; `netsift-dissect` reste sans I/O ni dépendance interne ;
  - `netsift-store-files` garde `FileSource` (lectures bornées du fichier du blob), seule partie avec I/O, et
    réexporte le reste sous `netsift_store_files::documents` : l'étape `objects`, l'API et les snapshots ne
    changent pas ;
  - nouvelle arête `dissect` <- `store-files`, seule exception à « un groupe du store ne dépend que de
    `store-core` » ; `fuzz/` atteint le classement par `netsift_analyze::dissect`, sans nouvelle dépendance ;
  - cible `documents` (`docs/FUZZING.md`) : blob lu d'un bloc ou creux (tête, trou, queue), lectures
    vérifiées bornées et dans le blob.
- Alternatives écartées : `netsift-analyze-core` (à côté de la reconnaissance MIME) aurait fait dépendre un
  groupe du store de toute la pile d'analyse (`flow`, `geo`) ; `netsift-store-core`, atteint par `fuzz/` seulement
  à travers `engine` et `store`, aurait gardé SQLite sur le chemin de la cible ; une nouvelle crate aurait
  ajouté un point d'assemblage et une dépendance à `fuzz/` pour un seul module.
- Conséquences : `netsift-store-files` compile `netsift-dissect` (déjà compilé par toute l'application,
  `etherparse` compris). Un classement d'un autre type d'objet (SMB, ADR-042) s'ajoute dans
  `netsift_dissect::documents` ; ce qui lit un fichier ou la base reste dans le store.

## ADR-050 — Vues de messagerie sous plage : agrégats de fin d'import plutôt que la base des plages

- Contexte : P6.5. Sous une plage de la moitié de la session, plusieurs requêtes du groupe `messaging`
  dépassaient 300 ms parce qu'elles regroupaient à la lecture toutes les lignes de la plage : arbre et nombre de
  topics MQTT (environ 650 ms, tri des lignes par nom de topic), files IBM MQ (regroupées deux fois, page et total),
  passerelles MQTT-SN (idem), `/sip/stats` (comptage de chaque message de la plage). Sur la session entière,
  gestionnaires et files IBM MQ regroupaient aussi toutes les lignes. La base des plages de P5.2b (ADR-030)
  aurait demandé d'étendre la construction partagée des plages (socle et groupe `traffic`, travaillés en même
  temps par P6.6b) et garde une première requête de plusieurs secondes par plage.
- Décision : chaque vue garde ses réponses exactes (mêmes sémantiques ADR-030, tests d'équivalence contre
  l'ancien regroupement) et lit des tables remplies par les étapes de fin d'import de son groupe, versionnées
  (ADR-014 : une session existante les reçoit à l'ouverture), avec repli sur l'ancien regroupement tant que
  l'étape manque ou qu'une borne est dépassée :
  - **lignes repliées lues par plage** (MQTT) : copie étroite des agrégats par topic (`mqtt_topic_spans`), clé
    = début de l'intersection de la ligne et de sa connexion, plus l'index partiel des lignes de plus d'une heure
    (même astuce que `flows_long`) ; les topics d'un nœud sont un intervalle de rangs dans l'ordre de l'arbre
    (`mqtt_topics.seq`), sommés en mémoire (au plus `MAX_RANGE_TOPICS` topics) ; un niveau lit ses enfants par
    nom avec une marge bornée, puis par rang (index `(parent, seq)`) ; table laissée vide et regroupement si un
    topic est hors de l'arbre ou si un sous-arbre est coupé (topic contenant U+0001 ou U+0000) ;
  - **compteurs ponctuels par seau temporel** (SIP) : messages comptés par minute, heure et jour ; une plage est
    lue en au plus cinq intervalles de seaux et deux bords de moins d'une minute comptés dans la table source
    (horodatages négatifs jamais mis en seau), sommés en SQL (mémoire bornée quel que soit le nombre de
    valeurs) ;
  - **listes groupées de la session entière** (IBM MQ) : une ligne par gestionnaire et par file ; sous plage, un
    seul parcours des lignes de la plage donne la page (les `limit + 1` plus petites clés après le curseur) et le
    total (au plus 200 000 clés en mémoire, sinon regroupement SQL) ;
  - une route qui affiche une page et son total les calcule en une fois (`*_page_counted`).
- Alternatives écartées : tables de messagerie dans la base des plages (modification du socle et du constructeur
  `traffic`, première requête lente, empreinte disque par plage) ; agrégats tenus en mémoire par le serveur
  (perdus au redémarrage, non bornés) ; seaux d'une seule largeur (la minute laisse des centaines de milliers de
  lignes d'user-agents sur une longue session, l'heure laisse des bords d'une heure sur une capture dense).
- Conséquences : coût ajouté aux étapes, mesuré dans `docs/perf/{mqtt,ibm-mq,sip}.md` (environ 2 s par million de
  lignes de topics MQTT, 2 s par million de messages SIP) et un peu de disque (par exemple 23 Mo de seaux pour
  450 Mo de messages SIP). Ces étapes reconstruisent leurs tables en entier : ce coût est payé de nouveau à chaque
  ajout de chunks (ADR-040, P6.7) et à la première ouverture d'une session importée avant elles (ADR-014) ; les
  autres ouvertures de la session attendent alors le verrou au plus `UPGRADE_BUSY_TIMEOUT` (30 s, puis 503,
  ADR-013), quelques secondes par million de lignes d'après les mesures. Le nombre d'émetteurs SIP reste un `count(DISTINCT)` linéaire sous plage. Le même
  schéma vaut pour les autres groupes : seaux pour des enregistrements ponctuels comptés, table étroite par
  intersection pour des lignes repliées, tables de session entière pour des listes groupées.

## ADR-053 — Servers : brokers MQTT, gestionnaires IBM MQ et signalements DHCP lus en SQL depuis les tables de messagerie

- Contexte : P6.9. L'onglet Servers (groupe `traffic`, ADR-017) doit lister les brokers MQTT et les gestionnaires
  IBM MQ, dont les preuves sont dans les tables du groupe `messaging` (`mqtt_connections`, `mq_connections`).
  ADR-033, ADR-034 et ADR-036 interdisent toute dépendance entre groupes (analyseurs, store, API). Il faut aussi
  signaler un serveur DHCP pirate (P3.8).
- Décision :
  - **rôles `mqtt` et `ibm_mq`** : nouvelles branches des vues sources `server_evidence_source` et
    `server_roles_source`, recréées par la migration `2800_servers_brokers.sql` (socle du store, où vivent toutes
    les migrations) et dans la construction des plages (`ranges/build.rs`). Le couplage reste au niveau du
    schéma SQL d'un seul fichier de session, comme les branches DNS, SMB et HTTP d'ADR-017 : aucune crate du
    groupe `traffic` ne dépend d'une crate `messaging`. Preuves : `mqtt_connection` (le broker a émis au moins un
    paquet MQTT), `mq_connection` (le gestionnaire a répondu : données initiales, réponse à MQCONN ou message
    rendu), et ports TCP 1883, 8883 et 1414 ouverts. Seule la preuve `mqtt_connection` exige un paquet MQTT du
    broker : un SYN-ACK depuis 1883, 8883 ou 1414 suffit à la preuve `open_port` (et donc au rôle), même si la
    connexion est ensuite fermée sans échange ;
  - **rôle non analysé** : une session importée avant l'analyseur MQTT ou IBM MQ (table dans
    `tables_added_after_import`, ADR-013) a `analyzed: false` sur ce seul rôle ; le reste de la vue est servi ;
  - **signalements** : vue `server_signals_source` matérialisée dans `server_signals` par l'étape `servers`
    (version 4, rejouée à l'ouverture des sessions existantes, ADR-014) et reconstruite sous plage (version 2 de
    la construction). Deux types, définis dans `docs/specs/servers.md` : `dhcp_id_mismatch` (option 54 différente
    de l'adresse source, hors étape relais émise depuis `giaddr`) et `dhcp_competing` (deux serveurs répondent à
    une même transaction xid et MAC). Les signalements ne comptent pas dans le rang des serveurs : c'est une
    table à part, pas une preuve de `server_evidence` ;
  - **Open Ports** : l'analyseur `ports` reconnaît `ibm-mq` (données initiales strictes du gestionnaire) et `mqtt`
    (CONNACK répondant à un CONNECT complet du client) avec les fonctions de détection de `netsift-dissect`, que
    tous les groupes peuvent utiliser.
- Alternatives écartées : une étape de fin d'import du groupe `messaging` qui écrirait des preuves dans une table
  du socle (deux écrivains pour un même rôle, ordre des étapes entre groupes à tenir) ; un rôle émis par
  l'analyseur MQTT (dépendance `traffic` -> `messaging` à la lecture, ou enregistrement d'un groupe dans l'enum
  d'un autre) ; un « segment » défini par le sous-réseau des adresses offertes (calcul d'adresses en SQL, faux
  positifs sur un trunk) au lieu de la transaction commune.
- Conséquences : une migration qui renomme ou recrée `mqtt_connections` ou `mq_connections` doit recréer les vues
  de 2800 (SQLite réécrit les vues lors d'un `ALTER TABLE ... RENAME`). Un serveur `--read-only` qui sert une
  session dont l'étape `servers` est antérieure à la version 4 lit les vues sources (plus lent, jamais faux,
  ADR-023). Deux serveurs de segments différents qui ne répondent jamais à une même transaction ne sont pas
  signalés.

## ADR-054 — Surveillance d'un dossier : noms réutilisés, compression après rotation, fin de la surveillance

- Contexte : P6.10. La surveillance (ADR-041) refusait (`modified`) un anneau qui réutilise ses noms (tcpdump
  `-C N -W M`, qui réécrit `file0` à `file(M-1)` ; tcpdump `-G` dont le motif `strftime` se répète, comme
  `cap-%M.pcap`), tenait toujours pour ouvert le dernier fichier par nom (dans un anneau, il est fermé dès le
  premier retour au premier nom), et ne savait reconnaître une copie compressée après rotation que par son nom,
  ce qui perd en silence le contenu d'un nom réutilisé puis compressé avant d'être lu. Enfin, le dernier chunk
  d'une capture terminée devait être ajouté à la main.
- Décision :
  - **nouveau contenu sous un nom déjà lu** (`netsift_engine::append`, donc aussi l'ajout manuel) : un fichier
    au chemin d'un chunk lu et qui a changé est un **nouveau chunk** si son premier paquet est postérieur au
    dernier paquet de la dernière ligne `chunks` de ce chemin (sans paquet : s'il est plus petit, un en-tête
    seul). Un chunk qui a grandi ou a été modifié garde son premier paquet : il reste refusé (`modified`). Le
    critère est le contenu, pas la taille, la date ni l'empreinte des 64 premiers Kio, qui changent dans les
    deux cas. Un chemin a donc plusieurs lignes `chunks` au fil des tours ; la plus récente sert de référence.
    Un fichier réécrit qui contient un chunk déjà lu (copie, copie compressée) reste ignoré ;
  - **ordre d'un anneau** : quand des nouveaux chunks numérotés repartent en arrière (numéro inférieur à celui
    du dernier chunk du même jeu ou égal à lui, ou numéros dans un autre ordre que les premiers paquets), ils sont ordonnés
    par premier paquet et enregistrés sans numéro de séquence : pas de « numéro manquant » ni de « numéro
    réutilisé » au passage du dernier nom au premier, identifiants de chunks dans l'ordre de la capture. Le
    contrôle de numérotation à la jonction ne regarde que le numéro du dernier chunk de la session. Le même jeu
    est celui du premier import, ou, pour tcpdump `-C`, le même nom de base dans le même dossier que le dernier
    chunk de la session (un premier import qui n'a pris qu'un fichier de l'anneau est un préfixe commun) ;
  - **fichier en cours d'écriture** : si la capture non compressée la plus récente porte un nom déjà lu et qui a
    changé depuis, l'outil est revenu à ce nom : c'est lui qu'il écrit, et le dernier par nom est fermé. À date
    égale (horodatage grossier de FAT, HFS+ ou d'un partage : `file0` tronqué dans la seconde de la dernière
    écriture de `file2`), le nom réutilisé passe pour le plus récent. Un fichier lu puis modifié à la main
    pendant la capture passerait pour ce retour : le dernier par nom, encore écrit, pourrait alors être lu s'il
    n'a pas changé entre deux passages, puis refusé (`modified`) quand il grandit ;
  - **nom plus petit jamais lu** (premier tour d'un tcpdump `-G` dont le motif se répète : `cap-%M` lancé à
    10:30 passe de `cap-59` à `cap-00`) : le dernier par nom (`cap-59`) n'est plus tenu pour ouvert quand la
    capture non compressée la plus récente (`cap-00`) **suit le même motif de noms** (noms comparés une fois
    chaque suite de chiffres remplacée par un même jeton et le suffixe de compression retiré) et que l'outil
    est passé à elle : elle est **apparue après** le dernier par nom, dans un listing qui ne précède pas son
    dernier changement (la rotation), ou elle a été **vue grandir** après ce dernier changement (surveillance
    démarrée alors que les deux existaient). Un fichier d'un autre nom (copie en cours, fichier daté dans le
    futur) ne libère jamais le dernier par nom ; le chunk précédent après un recul d'horloge non plus (il est
    apparu avant le dernier par nom et ne change plus). Tant que le dernier par nom est retenu pour son seul
    nom alors qu'il n'est pas la capture la plus récente, **les fichiers fermés plus récents que lui (date)
    attendent** : ils le suivraient dans la capture, et une session ne prend jamais un chunk qui commence avant
    sa fin (`overlap`). Le lot attendu est ajouté d'un coup, ordonné par premier paquet, quand le dernier par
    nom est libéré, quand l'anneau est détecté ou à « Terminer ». La même règle vaut pour l'import qui démarre
    une surveillance (`folder_files`, deux listings) ;
  - **compresseur** : la capture **non compressée la plus récente est toujours ouverte**, en plus de la plus
    récente et du dernier par nom : un compresseur n'écrit jamais de fichier non compressé, et son `.gz` en
    cours d'écriture (daté du moment) ou daté comme l'original dans la seconde de la rotation peut être à la
    fois le plus récent et le dernier par nom (`ring.pcapng2.gz` pendant que l'anneau réécrit `ring.pcapng0`,
    `cap-59.pcap.gz` pendant que `-G` écrit `cap-00`). L'état affiche alors ce fichier comme celui en cours ;
  - **horodatage grossier** : les captures datées comme la plus récente sont ouvertes aussi (`cap-59` fermé et
    `cap-00` créé dans la même seconde), sauf celles apparues avant une autre de ces captures (`cap.pcap9`
    fermé quand `cap.pcap10` apparaît dans la même seconde) ;
  - **compression après rotation** (tcpdump `-z`, `gzip`, `zstd` d'un chunk fermé) : un fichier compressé
    (`.gz`, `.zst`, `.lz4`) n'est **jamais lu tant que son original non compressé est listé** (le compresseur
    l'écrit peut-être ; l'original, complet, est lu). Une fois l'original supprimé, il n'est pas proposé s'il a
    la date de modification du chunk lu sous ce nom (`gzip` et `zstd` la conservent), sans être ouvert ; avec
    une autre date, il est proposé à l'ajout, qui l'ignore si son premier paquet est celui du chunk lu (copie,
    `nothing-new` sans erreur ni délai d'intervalle) et le lit sinon (nom réutilisé puis compressé avant
    lecture, ou original jamais lu) ;
  - **terminer la surveillance** : `POST /sessions/{id}/watch/finish` (202 avec l'état, 409 sans surveillance
    active ; `netsift_engine::watch::Watch::finish`), action « Terminer » de la carte de surveillance, distincte
    d'« Arrêter » (`DELETE`, qui arrête sans rien ajouter). Les nouveaux fichiers, **y compris ceux que l'outil
    peut écrire**, sont ajoutés en un dernier ajout, sans attendre l'intervalle, une fois inchangés (taille et
    date) depuis `finish_settle` (10 s, au moins le délai de stabilité de la surveillance), mesurés par
    l'horloge injectée de la surveillance et non par la date des fichiers (un partage réseau peut avoir une
    autre horloge). Si un fichier change encore après `finish_wait` (60 s : la capture tourne toujours), les
    fichiers stables sont ajoutés et lui est laissé de côté (compté dans `pending`). Puis la surveillance se
    termine sans erreur et garde son état (`WatchInfo.finishing`, `active` faux) jusqu'à « Effacer ». « Arrêter »
    reste possible pendant la fin ; une erreur de l'ajout final s'affiche comme toute erreur.
- Conséquences :
  - aucun fichier que l'outil de capture écrit n'est lu tant qu'un seul outil écrit dans le dossier (ADR-041) :
    un fichier n'est lu qu'inchangé entre deux listings (et, en fin de surveillance, pendant `finish_settle`),
    et un fichier écrit par un autre outil (copie) ne libère pas le dernier par nom. « Terminer » suppose que
    la capture est arrêtée : un outil qui n'écrit plus depuis 10 s mais n'a pas fermé son fichier le verra lu
    tel quel, et un ajout manuel ultérieur du même fichier grandi serait refusé (`modified`) ;
  - un premier tour `-G` qui revient à un nom plus petit n'est ni refusé ni perdu, même sur un lien peu actif :
    le fichier créé à la rotation libère le dernier par nom sans avoir à grandir. Reste un cas : surveillance
    démarrée quand le nom plus petit existe déjà et qu'il ne grandit pas (tcpdump sans `-U` garde jusqu'à
    environ 4 Kio en tampon, une capture filtrée peu active n'écrit rien pendant des minutes) : le dernier par
    nom reste retenu, rien n'est ajouté, jusqu'au fichier suivant (une période `-G` plus tard, s'il arrive un
    paquet) ou « Terminer » ; si le fichier suivant créé par l'outil est ce nom retenu lui-même, son premier
    contenu est perdu. `tcpdump -U` (écriture à chaque paquet) l'évite ;
  - erreurs d'utilisation hors ADR-041 (un seul outil par dossier) : une copie à la main qui suit le motif des
    noms (`cp cap-31.pcap cap-07.pcap` pendant que `cap-45` est écrit sans grossir) passe pour la rotation et
    libère aussitôt le dernier par nom ; deux tcpdump dans le même dossier dont les motifs ne diffèrent que par
    des chiffres (`eth0-%M`, `eth1-%M`) ont le même motif : la rotation de l'un libère le fichier en cours de
    l'autre ;
  - un fichier copié daté dans le futur et nommé après la capture (`z-old.pcap`) est à la fois le plus récent
    et le dernier par nom : le fichier que l'outil écrit n'est alors ni l'un ni l'autre et peut être lu s'il ne
    change pas entre deux listings (comme avant, ADR-041 : un seul outil par dossier) ;
  - un nom réutilisé figure une fois par tour dans la vue Sources et la section Sources du rapport
    (`netsift-report/src/collect/overview.rs`), avec la taille et l'empreinte des 64 premiers Kio de ce tour :
    seul le dernier tour correspond au fichier sur disque, les précédents paraissent modifiés à qui les compare ;
  - Save PCAP ne peut plus relire un tour réécrit (comme les fichiers supprimés par l'anneau de dumpcap,
    ADR-041) : un export qui le touche échoue (`source changed`), un export des tours encore sur disque passe ;
  - l'import d'un dossier d'anneau qui a déjà bouclé (sans surveillance) ordonne toujours ses chunks par numéro (le lecteur
    suit les horodatages, mais des numéros manquants sont signalés à tort) : hors périmètre ;
  - tests : `netsift-engine/tests/watch.rs` (anneau tcpdump `-W 3` sur deux tours, avec et sans `-z gzip`, et
    motifs `-G` `cap-%M` qui se répètent, dont des premiers tours qui commencent en milieu de cycle — blocs de
    20 min depuis la minute 45 ou 59, avec et sans écriture visible entre deux listings, de 10 min de la
    minute 40 à 10, surveillance démarrée pendant l'écriture du premier fichier —, comparés table par table à
    l'import unique ; anneau compressé dans la seconde de sa rotation et compression lente du dernier nom qui ne
    font jamais lire le fichier en cours ; fichiers fermés qui attendent le dernier nom retenu, à l'import (`folder_files`, avec
    libération pendant la pause) et jusqu'à « Terminer » ; copie en cours qui ne libère pas le chunk ouvert ;
    rotation dans la même seconde ; chunk réécrit sans paquet postérieur refusé ; fichier en cours de compression jamais lu,
    copie à la même date ignorée, chunk compressé avant lecture lu une fois ; copie compressée à une autre date
    comparée par contenu ; « Terminer » qui ajoute le dernier chunk sans attendre l'intervalle, demandé pendant
    un ajout, interrompu par « Arrêter », qui laisse un fichier qui change encore, qui compte les fichiers
    apparus pendant l'ajout final, qui finit sans rien de nouveau), tests unitaires (fichiers ouverts d'un
    anneau, égalité de dates, nom plus petit, motif de noms, compression, noms réutilisés, retour des numéros d'un même jeu),
    fixtures `Naming::TcpdumpRing` et `Naming::TcpdumpG`, test de l'API
    (`finishing_a_watch_appends_the_last_chunk`) et de la vue Captures.

## ADR-055 — Étapes de fin d'import incrémentales après un ajout de chunks

- Contexte : P6.7. Un ajout (ADR-040), donc chaque passage d'une surveillance de dossier (ADR-041, ADR-054),
  rejouait toutes les étapes de fin d'import sur toute la session et différait ses index secondaires comme un
  import : 109 s pour ajouter 27,5 Mo à la session du banc de 5 Go, dont 50 s d'index et 37 s de DNS, quelle
  que soit la taille de l'ajout. Le budget des objets extraits repartait aussi de zéro à chaque ajout.
- Décision :
  - **base de l'ajout** : `append::begin` note, dans la transaction qui commence l'ajout, ce que la session
    contient (`AppendBase` : premier chunk de l'ajout, plus grand `rowid` de chaque table ordinaire à `rowid`,
    lues dans `pragma_table_list` ; les flux nouveaux sont ceux au-dessus du plus grand `rowid` de `flows`) pour chaque étape faite à ce moment (`meta` `import.append_bases` : bases et marqueur `id:version`
    de chaque étape). Une ligne n'est qu'ajoutée pendant un ajout (les upserts gardent le `rowid` de la ligne
    qu'ils mettent à jour) : tout ce qui dépasse la base vient de l'ajout ;
  - **forme incrémentale** facultative d'une étape (`Finalizer::incremental`) : avec la base, elle ne dérive
    que ce que les nouvelles lignes changent et laisse les tables que laisserait `run` sur toute la session.
    `run_steps` l'appelle quand l'étape a une base, sinon `run` ; l'entrée de l'étape (toutes versions) quitte
    `import.append_bases` dans la transaction de l'étape. Une étape qui n'était pas faite au début de l'ajout
    (échouée, nouvelle version) n'a pas de base de cet ajout : elle garde celle d'un ajout antérieur qu'elle doit
    encore (plus ancienne, elle borne toutes les lignes ajoutées depuis), sinon tourne en entier. Après un run
    interrompu (`import.next_frame` absent au début de l'ajout suivant), les entrées dues sont oubliées : ses
    lignes de chunks n'ont pas leurs statistiques ;
  - étapes **incrémentales** : `timeseries` (heures à partir du premier paquet des nouveaux chunks, totaux
    sommés sur la table des heures ; en entier si `import.next_frame` manque), `dns` (seules les requêtes de
    groupe de l'ajout sont en attente ; paires des nouveaux messages créées après le plus grand id ou recomptées
    sur tous leurs messages par `dns_messages_pair_ts` ; nouvelles lignes dans `dns_fts`, et une réponse
    antérieure prise par une nouvelle requête en sort avec sa paire recomptée ; noms donnés par les réponses
    des nouveaux messages à tous les hôtes, et par toutes les réponses aux hôtes ajoutés, candidates trouvées
    par `dns_fts`, une recherche par hôte ; au-delà de 2 000 hôtes ajoutés, un balayage par exemple, toutes les
    réponses pour tous les hôtes en une requête, mêmes noms), `http` (index de recherche : seules les nouvelles lignes, les tables n'étant qu'ajoutées).
    Les autres restent **globales** (tableau et coûts dans `docs/PERFORMANCE.md`) : leurs tables classent ou
    agrègent toute la session (rôles et rangs des serveurs, graphe borné, comptes par catégorie, arbre des
    topics, dialogues SIP) et coûtent environ 5 s ensemble sur le banc ;
  - **index secondaires** : un ajout ne les diffère que s'il pèse au moins le quart des fichiers déjà lus
    (`DEFER_INDEXES_RATIO`, `WriterConfig::defer_indexes`) ; plus petit, le writer les entretient ligne à ligne,
    en proportion des nouvelles lignes (sur le banc, 530 Mo ajoutés à 5,3 Go : 57 s en les gardant, 100 s en
    les différant). `AppendReport::indexes_deferred` le rapporte. Une définition notée par
    une passe antérieure reste recréée par l'étape `indexes`, mais celle d'un index qui existe au moment de
    différer remplace la définition notée (une migration a pu le recréer après un arrêt d'un ancien build) ;
  - **ouverture pendant un ajout** : `upgrade` exécute les étapes par `run_steps_unless_appending` ; chaque
    étape prend le verrou d'écriture d'emblée (`BEGIN IMMEDIATE`) et relit dans sa transaction
    `import.append_running` et les marqueurs. `append::begin` prenant le même verrou, un ajout qui commence
    après ce contrôle attend la fin de l'étape, et l'ouverture s'arrête avant la suivante (`stopped`, sans délai
    de nouvel essai) : plus aucune fenêtre entre le contrôle et les étapes ;
  - **budget des objets** : `meta` `import.blob_bytes` cumule les octets d'objets imputés au budget par l'import
    et les ajouts ; un ajout part de `max_blob_bytes` moins ce cumul. Pour une session antérieure, ou après un
    run interrompu (`import.next_frame` absent : ses objets n'ont pas été comptés), la taille de `blobs/` le
    remplace, certificats compris (jamais imputés, quelques Kio chacun : le budget restant est un peu sous-estimé).
- Conséquences :
  - même contenu, table par table, qu'un import unique (ADR-040) et qu'un rejeu complet des étapes sur la
    session étendue (tests `netsift-engine/tests/append.rs` : ajouts successifs, ajout vide, flux et
    réponse DNS à la jonction, petit ajout sans index différés qui nomme un hôte d'après une réponse antérieure,
    index de recherche vérifiés contre leur table par `integrity-check`), à trois écarts près : les ids des
    paires DNS créées par un ajout suivent les existants au lieu de leur rang parmi toutes les paires (ordre
    des ex aequo des listes triées par nombre de messages), et l'id d'une paire vidée par un ajout (sa réponse
    prise par une nouvelle requête) peut être repris par une paire d'un ajout ultérieur ; le commentaire
    « deterministic: order of (proto, client, server) » de `dns_pairs.id` (migration 0100, publiée, non
    modifiée) ne vaut donc que pour un import unique ; `hosts.names` au plafond de 64 noms (déjà noté par
    ADR-040) ; les index FTS5 ont d'autres segments (mêmes résultats) ;
  - ajout de 27,5 Mo à la session du banc : 108,9 s avant, 8,6 s après ; 531 Mo : 57,4 s (détail et
    tableau des étapes dans `docs/PERFORMANCE.md`, section P6.7) ;
  - une nouvelle étape choisit d'avoir une forme incrémentale ; sans elle, elle reste juste (rejouée en entier).

## ADR-056 — Protocoles reconnus par leur contenu hors de leurs ports, et passage en TLS (STARTTLS)

- Contexte : P6.11. FTP, SMTP, POP3, IMAP, LDAP, SNMP et SIP n'étaient analysés que sur leurs ports connus :
  un serveur FTP sur 2121 ou un SIP sur 5080 n'avait ni session, ni identifiants, ni protocole de flux. Une
  connexion SMTP, IMAP, POP3 ou FTP qui passe en TLS (`STARTTLS`, `STLS`, `AUTH TLS`) n'alimentait pas l'onglet
  TLS. Plusieurs analyseurs de groupes différents (`traffic` : flux, ports, identifiants ; `files` : FTP ;
  `messaging` : SIP ; `web` : TLS) doivent reconnaître la même connexion, sans dépendre l'un de l'autre (ADR-034).
- Décision :
  - **pas de transmission entre analyseurs** : chaque analyseur concerné exécute le même reconnaisseur
    déterministe et partagé, `netsift_analyze_core::detect` (socle des groupes), sur les flux qu'il voit. Un flux
    reste sur son shard et ses octets arrivent dans l'ordre : tous les analyseurs rendent le même verdict, quel
    que soit le nombre de shards ou le découpage en chunks. Le coût (quelques lectures des premiers octets par
    flux non identifié) est préféré à un canal entre analyseurs, que le modèle d'exécution n'a pas ;
  - **seulement les connexions TCP dont aucun port n'est connu** (`detect::sniffable` : `flow_app_proto` vide) :
    un port connu garde son protocole (FTP sur 80 reste HTTP), un port connu d'un autre protocole n'est jamais
    réinterprété. Pour UDP, SIP et SNMP sont reconnus par datagramme, sur les flux sans port connu, avec les
    mêmes règles strictes (`sip::parse_strict`, `snmp::parse_strict` : message complet, champs obligatoires,
    aucun octet de trop) ;
  - **règles strictes, jamais sur un seul octet** : protocoles à accueil (FTP, SMTP, POP3, IMAP) reconnus sur
    l'accueil complet du serveur (`220`, `+OK`, `* OK`, lignes multiples bornées), la première commande du client
    et une réponse qui lui correspond ; un accueil qui nomme l'autre protocole (`ESMTP` contre `FTP`) rejette.
    SIP : un message complet avec Via `SIP/2.0/`, CSeq cohérent avec la méthode, Call-ID, From et To. LDAP : une
    requête BER bien formée (longueurs qui s'additionnent exactement) et le début d'une réponse de même identifiant
    et du type attendu (enveloppe, identifiant, en-tête de l'opération : une réponse peut dépasser plusieurs Kio) ;
  - **bornes** : 8 Kio lus par sens au plus (`MAX_SNIFF`), 1 024 flux en attente de verdict et 1 Mio de données
    par analyseur et par shard (`MAX_PENDING`, `MAX_TABLE_BYTES` ; au-delà un flux n'est pas reconnu) ; les octets
    vus avant le verdict ne sont gardés qu'une fois, dans le tampon de leur sens, avec la position de chaque
    segment (64 au plus, `MAX_SEGMENTS`, comptés aussi sans rejeu pour que toutes les tables rendent le même
    verdict : au-delà les données d'un même sens prolongent le dernier, avec le contexte de son dernier morceau,
    un changement de sens rejette), et rejoués aux analyseurs qui les traitent (identifiants, FTP, SIP, TLS) ;
    les règles disent ce qu'elles attendent (fin de ligne du côté qui doit parler, ligne vide d'une tête SIP,
    longueur annoncée, début d'une enveloppe BER) et ne sont réappliquées que sur ces données, la première
    donnée d'un sens, chaque tranche de 512 octets d'un sens ou un tampon plein : quelques dizaines
    d'applications par flux au plus, quel que soit le découpage (`docs/perf/protocol-detection.md`) ;
  - **UDP** : un flux sans port connu n'est examiné que sur ses 4 premiers datagrammes, puis sur tous s'il a été
    reconnu (`detect::UdpTries`, partagé par `core`, `ports`, `credentials` et `sip`), SIP seulement sur un
    datagramme qui commence par une majuscule, SNMP sur `0x30`. Limite : un flux SIP ou SNMP hors de ses ports
    dont les 4 premiers datagrammes ne sont pas reconnus (autre trafic d'abord, messages tronqués) ne l'est
    jamais ;
  - **sens du serveur** : le verdict indique quel côté parle en serveur ; une connexion vue à l'envers est
    analysée dans le bon sens par les identifiants, FTP et SIP ;
  - **STARTTLS** : `detect::starttls` suit une connexion FTP, SMTP, POP3 ou IMAP (port connu ou reconnue par
    contenu) jusqu'à la commande de passage (`STARTTLS`, `STLS`, `AUTH TLS|SSL|TLS-C|TLS-P`) et la réponse
    positive du serveur (220, `+OK`, OK étiqueté, 234 ; POP3 sans étiquette : réponses associées aux commandes
    dans l'ordre, une réponse multiligne — `CAPA`, `LIST`... — finie par `.`) ; la suite est une poignée de main TLS analysée comme les
    autres par l'analyseur `tls` (groupe `web`). Une réponse négative laisse la connexion en clair. Les
    analyseurs de texte (identifiants) cessent de lire après le passage. La colonne `tls_sessions.starttls`
    (migration `3100_starttls.sql`, valeurs `ftp`, `imap`, `pop3`, `smtp`) marque la session ; `flows.app_proto`
    garde le protocole en clair (`smtp`...) ; l'onglet TLS l'affiche dans le détail (« Passage en TLS depuis »).
    Tampon en clair borné à 64 Kio côté client sans commande de passage, lignes de 512 octets, 4 096 connexions
    suivies en clair par shard (`MAX_CLEAR_FLOWS`).
- Conséquences :
  - les ports, la vue Connexions (protocole du flux), les identifiants, FTP et SIP voient ces protocoles sur
    n'importe quel port ; l'onglet Open Ports remplit `detected` et la bannière ;
  - limites : une connexion prise en cours (sans le début) n'est pas reconnue hors port connu ; une connexion
    STARTTLS vue à l'envers sur un port connu (port client 25...) n'est pas suivie ; Servers n'a pas de rôle FTP,
    SIP ou messagerie (son rôle LDAP reste dérivé des ports) ; le StartTLS de LDAP (opération étendue) n'est pas
    suivi ; une session importée avant la migration a `starttls` vide (ADR-013) ;
  - les analyseurs gardent un état en attente borné par flux non identifié, libéré au verdict, et le verdict (24
    octets) jusqu'à la fin du flux ;
  - FTP associe d'abord une connexion à un canal de données annoncé (`PASV`, `PORT`...) ; seule une connexion non
    associée est soumise à la reconnaissance. Un canal de données dont le contenu ressemble à un contrôle FTP
    (transcription transférée en fichier) peut donc être étiqueté `ftp` par les autres analyseurs tout en restant
    un transfert pour l'onglet FTP ;
  - tests : reconnaisseur (`netsift-analyze-core/src/detect/tests.rs`, cas acceptés, refusés, entrées hostiles),
    chaque analyseur sur port non standard et sosies (HTTP, binaire, texte quelconque, SNMP avec octet de trop),
    STARTTLS des quatre protocoles sur port standard et non standard (`netsift-analyze-web` `tls::tests`),
    équivalence fichier unique, chunks et 1, 4, 7 shards (`netsift-engine/tests/ingest/detection.rs`), fixtures
    `netsift_fixtures::detection`.

## ADR-057 — Secrets masqués avant stockage hors des colonnes de secrets

- Contexte : P7.1. Des secrets restaient en clair dans des colonnes ordinaires, lues par les listes, la recherche
  et les index FTS : chaîne de requête des URI HTTP (`?password=`, `token=`, `api_key=`) dans
  `http_transactions` (`uri`, `query`), son FTS et les en-têtes `Referer` / `Location` ; aperçu d'un formulaire
  posté ; jeton passé en nom d'utilisateur MQTT (`mqtt_connections.username`) ; paramètres Digest et mots de passe
  d'URI SIP dans le brut d'un message malformé ou coupé. Deux options : masquer à l'affichage (l'UI) ou avant
  stockage (l'analyseur).
- Décision :
  - **avant stockage**, dans l'analyseur : la base, l'API, la recherche, les rapports et les exports ne voient
    jamais ces valeurs. Masquer à l'affichage aurait laissé les secrets dans les index de recherche (un `q` qui
    les trouve) et dans chaque nouveau lecteur de ces colonnes ;
  - **les identifiants sont lus avant le masquage** : un mot de passe passé en query ou en formulaire, un jeton
    MQTT sans mot de passe restent dans Credentials (secret masqué par défaut dans l'UI, servi par la route de
    détail) ; le jeton MQTT a sa table à part (`mqtt_username_tokens`, migration `3200_secret_masking.sql`),
    servie par le détail de la connexion seulement, comme `mqtt_connect_secrets` ;
  - **le nom reste visible, la valeur devient `<masked>`** (même marqueur que SIP) : `?user=bob&password=<masked>`
    garde la forme de la requête pour l'analyse. Le masquage des URI est dans le socle
    (`netsift_analyze_core::credential::uri`), partagé par HTTP et MQTT : mot de passe de l'autorité, paramètres
    sensibles du chemin (`;nom=valeur`), de la query et du fragment (`;` repère une paire, mais une valeur
    sensible court jusqu'au prochain `&` ou `#` : masquer trop est sûr), liste de noms comparés après décodage,
    découpés en mots (`docs/specs/http.md`). L'UI masque à l'affichage les en-têtes nommés selon la même règle
    (`ui/src/lib/secretNames.ts`). HTTP : cible de la requête, `Referer`,
    `Location`, `Content-Location` et tout en-tête dont la valeur contient une URI ou une query, aperçu d'un
    corps `application/x-www-form-urlencoded`. MQTT : chemin de la requête WebSocket, paramètres après le `?`
    d'un nom d'utilisateur (autorisateur personnalisé AWS IoT). Les en-têtes `Authorization`,
    `Proxy-Authorization`, `Cookie` et `Set-Cookie` restent stockés tels quels et sont indexés par la recherche
    des en-têtes (`http_headers_fts`) : c'est voulu, une session se retrouve par son cookie. C'est acceptable
    parce que leur valeur est masquée par défaut à l'affichage, n'apparaît dans aucune liste de transactions et
    que la recherche suppose de connaître déjà la valeur ;
  - **jeton en nom d'utilisateur** : critère de forme seul, sans dictionnaire, dans le socle
    (`netsift_analyze_core::credential::token`, réutilisable par d'autres protocoles) : JWT, préfixe connu, ou
    chaîne aléatoire (longueur, classes de caractères et changements de classe) ; il évite les faux positifs sur
    les noms ordinaires au prix de quelques jetons non reconnus (`docs/specs/mqtt.md`) ;
  - **sessions anciennes** : rien n'est réécrit (une migration SQL ne peut pas rejouer le masquage de
    l'analyseur, et réécrire `http_transactions` et son FTS à l'ouverture coûterait autant qu'un réimport) ; le
    réimport masque. Les colonnes ajoutées valent leur défaut (ADR-013).
- Conséquences :
  - une recherche HTTP ne trouve plus une valeur masquée (seulement le nom du paramètre) ; une URI masquée n'est
    plus rejouable telle quelle depuis la vue ;
  - un jeton MQTT n'apparaît plus dans les clients, la recherche ni les compteurs de noms ; le signalement
    `cleartext-credentials` le compte ;
  - tests : masquage unitaire et sur pcaps synthétiques (`http_mix::secret_queries`, `mqtt::token_sessions`,
    `mqtt_ws::authorizer_ws`, `sip::sip_malformed_secrets`), absence des secrets dans les journaux pendant l'import
    (`netsift-engine/tests/credentials_logs.rs`) et pendant que l'API les sert, listes, détails, exports,
    erreurs et rapport compris (`netsift-api/tests/secrets_logs.rs`).

## ADR-059 — Lecture des captures : codec enregistré, liens confinés au dossier, mémoire des lecteurs bornée

- Contexte : P7.3, reliquat de la lecture compressée (P5.7, ADR-029) et des captures hostiles (vague 2.A).
  Le codec n'était connu que par un booléen (`CaptureInfo::compressed`, `chunks.compressed`) et l'onglet
  Sources déduisait son suffixe du nom ; l'inventaire suivait un lien symbolique vers n'importe quel fichier ;
  la fusion k-voies pouvait ouvrir 64 lecteurs zstd de 32 Mio de fenêtre chacun ; les trous et chevauchements
  n'étaient publiés qu'à la fin de la lecture.
- Décision :
  - **codec** : `netsift_capture::Compression` (`none`, `gzip`, `zstd`, `lz4`) remplace le booléen de
    `CaptureInfo` (`compressed()` reste une méthode) ; colonne `chunks.codec` (migration
    `3400_chunk_codec.sql`, `compressed` gardé pour les sessions antérieures) et
    `ChunkInfo.codec` (`ChunkCodec | null`) dans l'API, à la place de `compressed`. Une session antérieure
    reçoit `none` pour un chunk non compressé reconnu et, pour un chunk compressé, le codec de son suffixe
    (ce que l'onglet affichait), sinon `NULL` (« Inconnue ») jusqu'à un réimport ;
  - **liens symboliques** : l'inventaire d'un dossier et le listage de la surveillance ne gardent un lien
    vers un fichier que si sa cible canonique est sous la forme canonique du dossier
    (`chunkset::resolves_inside`) ; sinon erreur de parcours `LINK_OUTSIDE` (inventaire) ou fichier ignoré
    (surveillance). Plutôt que de ne suivre aucun lien : un dossier de captures organisé par liens internes
    reste lisible, et le dossier inventorié est déjà dans les racines autorisées (mode web) ou choisi par
    l'utilisateur (desktop). La vérification et l'ouverture ne sont pas atomiques : un lien remplacé entre
    les deux est suivi (dossier de captures supposé non écrit par un adversaire pendant sa lecture) ;
  - **mémoire des lecteurs** : `ReadOptions::reader_memory`, budget commun aux lecteurs ouverts d'une
    fusion (256 Mio par défaut), chaque lecteur réservant le pire cas de son codec d'après l'inventaire
    (`chunkset::reader_memory` : zstd 32,5 Mio, LZ4 8,3 Mio, gzip 352 Kio, sans compression 256 Kio). Un
    chunk n'est ouvert que s'il tient dans le budget ; un lecteur est toujours permis. Au-delà, même
    traitement que `max_open` : `merge_fanout_limit` (avec le nombre de lecteurs alors ouverts) et paquets
    hors ordre comptés par `out_of_order`. Le pire cas plutôt que la fenêtre déclarée : une trame zstd
    suivante peut en déclarer une plus grande, et la réservation reste fixe pendant la lecture du chunk ;
  - **trous et chevauchements** publiés à la fin de la lecture seulement (documenté, non changé) : le seuil
    d'un trou dépend de l'intervalle médian de tout le jeu et l'étendue d'un chunk de sa lecture complète ;
    les publier plus tôt demanderait des lignes provisoires différentes de la table `anomalies`, que la
    progression reproduit à l'identique. `full_scan` de l'inventaire les prévoit avant l'import ;
  - **lecture compressée** : seul le mot `0` termine une trame LZ4 (`0x80000000` est un bloc vide stocké,
    comme dans `lz4frame.c`) ; après une trame ignorable, seule une trame zstd ou LZ4 est acceptée ; la
    taille de contenu déclarée d'une trame zstd est comparée aux octets décodés même sans somme de contrôle ;
  - **chemins Windows** (P7.4, `netsift_capture::path`) : partages UNC (`\\serveur\partage\...`) et chemins
    verbatim (`\\?\C:\...`, `\\?\UNC\...`) acceptés pour l'import, l'ajout, la surveillance et la destination
    d'une mise à jour ; un chemin de périphérique (`\\.\`, `//./`, `\??\`, tout chemin verbatim autre qu'un
    lecteur, un partage ou un volume, comme `\\?\NUL` ou `\\?\GLOBALROOT\`, ou un chemin simple dont un
    composant est un nom réservé, comme `C:\caps\COM1.pcap`) est refusé (400) par l'API avant toute ouverture
    (un tube ou un port peut bloquer). Sous Windows, l'inventaire et la surveillance d'un dossier ignorent de
    même une entrée au nom réservé (créée sur un partage depuis un autre système), avec une erreur de parcours
    pour l'inventaire. La forme canonique gardée et
    affichée (sources du catalogue, chemins des chunks, dossier surveillé) perd le préfixe verbatim que
    `std::fs::canonicalize` ajoute sous Windows quand la forme simple désigne le même fichier (ni `.` ou `..`,
    ni nom réservé comme `CON` ou `NUL.txt`, ni point ou espace final, ni caractère interdit, au plus 259
    octets) ; sinon elle reste verbatim. Le confinement des liens au dossier compare les formes verbatim des
    deux côtés, composant par composant : une forme simple et une forme verbatim d'un même
    dossier sont égales ; la casse compte, sauf pour le lecteur, le serveur et le partage. Règles appliquées au texte, testées sur toutes les plateformes ; la cible Windows
    n'est pas installée dans l'image de développement : le job `windows-check` de `ci.yml` compile et passe
    clippy sous Windows (les tests ne tournent que sous Linux).
- Conséquences : rupture de l'API HTTP, le champ `ChunkInfo.compressed` (booléen) disparaît au profit de
  `ChunkInfo.codec` (`"none" | "gzip" | "zstd" | "lz4" | null`) ; un client qui lisait `compressed` lit
  `codec !== null && codec !== "none"`. Le schéma gagne une colonne ;
  la vue Sources affiche le codec après le format (colonne « Format », infobulle « Compression : … » ; une
  colonne à part dépassait la largeur du tableau à 1280 px). Une fusion de plus de 7 chunks zstd qui se chevauchent sort
  des paquets hors ordre là où elle aurait pu consommer jusqu'à 2 Gio. Le rapport (fichiers sources)
  affiche le codec après le format (`pcapng, zstd`), « compressé » pour un chunk compressé d'une session
  antérieure dont le nom ne donnait pas le codec.

## ADR-064 — Identifiant des sessions TLS et DTLS multiples par flux

- Contexte : P7.8. Une connexion TCP peut porter plusieurs poignées de main en clair (nouvel essai après un
  refus, nouveau `ClientHello` après une session aboutie) et un flux UDP plusieurs poignées de main DTLS (autre
  aléa client). Jusqu'ici `tls_sessions.id` valait l'identifiant du flux (une session par flux), et rien ne
  disait de quel flux venait une session.
- Décision :
  - **première session d'un flux = identifiant du flux** ; une suivante prend l'**index de trame global** de la
    trame qui livre le début de sa poignée de main (ADR-022), au plus une nouvelle session par trame. Les index de
    trame sont uniques dans la session et un flux a l'index de sa première trame : deux sessions ne peuvent pas
    avoir le même identifiant, ni entre shards, ni entre chunks, ni après un ajout (ADR-040, index qui reprennent
    où la session s'arrêtait) ; l'identifiant ne dépend ni du shard ni de l'ordre de traitement ;
  - colonne **`flow_id`** (migration `3900`) : le flux de la session ; NULL pour une session importée avant
    3900, lue `coalesce(flow_id, id)` (une session par flux à l'époque) ; colonne **`transport`** (`tcp`, `udp`) ;
  - **aucune jointure ne suppose `tls_sessions.id = flows.id`** : les liens vers le flux (détail, Save PCAP du
    flux, onglets TLS de MQTT et d'IBM MQ) passent par `flow_id`, exposé par les DTO. Aucune requête ne filtre ni
    ne joint sur `flow_id` : pas d'index ; à ajouter avec la première vue qui en aurait besoin.
- Options écartées :
  - **clé composite `(flow_id, n)`** : `n` dépend de l'ordre des sessions vu par un shard et d'un ajout de chunks,
    et toutes les tables filles (`tls_client_hellos`, `tls_server_hellos`, `tls_session_certs`...) auraient dû
    migrer vers une clé à deux colonnes ;
  - **hachage** (flux, aléa client) : collisions provocables par une capture hostile (même raison qu'ADR-022).
- Conséquences : un lien vers le flux d'une session utilise `flow_id`, jamais `id`. Les sessions importées avant
  P7.8 restent à une par flux jusqu'à un réimport.

## ADR-066 — Graphiques des rapports HTML et PDF

- Contexte : P7.10. Les rapports (ADR-045, ADR-046) n'avaient qu'un graphique de trafic et des barres simples ;
  l'utilisateur veut des graphiques lisibles dans les deux formats, sans script, sans réseau ni ressource externe.
- Décision :
  - **une géométrie, deux rendus** : `doc::Chart` porte les données (`TimeSeries`, `Bars`, `StackedBars`,
    `Share`, `Events`, tons et unités), `chart::geometry` calcule les formes (texte, rectangles, lignes,
    repères) pour une largeur en unités ; `svg.rs` les écrit, le PDF les trace avec krilla. Pas de camembert
    (parts mal comparées), pas de double axe ;
  - **jeu de graphiques** : synthèse limitée à deux (trafic dans le temps par protocole, risques par gravité),
    pour tenir en deux pages ; le reste dans les sections du rapport technique (protocoles, hôtes envoyé / reçu,
    catégories, pays, conversations, ports serveur, éléments par constat et preuves dans le temps, listes des
    sections de protocoles, identifiants par protocole en nombres). Un graphique remplace un tableau quand il
    dit tout, sinon il le précède ; pas de graphique sous deux valeurs non nulles ;
  - **palette** : les sept familles de teintes de l'application (bleu HTTP, sarcelle des sessions chiffrées,
    ambre DNS, violet SMB, rose du transport, vert de la gestion du réseau, cyan NetBIOS ; autres protocoles par le
    même hachage), dans le même ordre, plus un gris clair pour « autres » et un gris neutre pour les classements
    qui ne sont pas des catégories. Les teintes restent celles de l'application à ±12° près (±30° pour le vert et
    le cyan), mais leur clarté est réglée pour l'impression en noir et blanc : les cinq familles fréquentes et
    le gris des autres à 20/255 de luma Rec. 601 au moins l'une de l'autre (la luma des conversions en niveaux
    de gris, `pdftoppm -gray` compris ; la luminance relative les classe autrement : bleu et violet s'y
    confondaient). Toutes les paires passent l'outil de validation de palette (séparation pour les daltonismes
    13.3 au moins, vision normale 15 au moins, clarté et chroma dans les bornes). Les couleurs de l'application ne
    sont pas reprises telles quelles : leurs clartés voisines (bleu, violet et rose entre 43 et 49 L*) donnent
    le même gris. Gravités : trois gris distincts (élevée foncée, faible moyenne, moyenne claire) et un repère de
    forme (rond, losange, carré). La couleur suit le protocole dans tout le rapport (`compose::Hues`), pas son
    rang ;
  - **largeurs** : géométrie à 640 unités (PDF : 510 pt, taille 9 = 7,2 pt) ; en HTML, chaque graphique est émis
    deux fois (640 et 360 unités) et la CSS montre l'étroit sous 600 px, sans script ; largeur au plus 800 px ;
  - **légendes** en colonnes de même largeur, sans jamais omettre une couleur dessinée ; texte de 12 et 11
    unités dans la variante étroite ; des preuves trop proches pour être distinguées sont groupées sous un repère
    qui porte leur nombre ;
  - **texte** : largeurs estimées par caractère de façon prudente (une police de repli à chasse fixe tient dans
    la place calculée, cas du Chromium du conteneur), chaque libellé porte sa largeur maximale et le PDF le
    recoupe avec les métriques réelles d'IBM Plex ;
  - **PDF** : un graphique n'est jamais coupé par un saut de page et un titre reste avec le graphique qui le suit ;
  - **relecture visuelle reproductible** : `./x.sh report-shots` (démo, `en` et `fr`, HTML et PDF, document de
    stress), vérifications Playwright du HTML à 4 largeurs (Liberation Sans substituée à la police par défaut à
    chasse fixe de l'image), pages PDF en PNG, en couleur et en niveaux de gris, par `pdftoppm`
    (`poppler-utils` ajouté à l'image de dev : outil GPL du conteneur, jamais lié ni distribué).
- Options écartées :
  - **ECharts ou une bibliothèque JS dans le HTML** : script interdit par la CSP du rapport, et rien pour le PDF ;
  - **rendre le SVG dans le PDF** (svg2pdf, usvg) : dépendances lourdes et deux mises en page différentes à
    maintenir ; la géométrie commune garde les deux formats identiques ;
  - **un seul SVG mis à l'échelle** : à 375 px un graphique de 640 unités tombe à 5 px de texte.
- Conséquences : un nouveau graphique est une variante de données dans `compose.rs` ; une nouvelle forme se
  dessine une fois dans `chart.rs`. Le modèle gagne `TrafficData.series` (5 protocoles et « autres ») et
  `HostsData.server_ports`, sans migration. L'image de dev doit être reconstruite pour `pdftoppm`.

## ADR-067 — SIP sur WebSocket, jetons Bearer SIP et RTP compté par appel

- Contexte : P7.11. Des architectures WebRTC font passer SIP sur WebSocket (RFC 7118, souvent depuis un
  navigateur) et confient l'authentification à un fournisseur OAuth 2.0 / OIDC comme Keycloak (RFC 8898 : défi
  `Bearer`, puis `Authorization: Bearer <jeton>`). Les flux RTP joints à un appel étaient comptés en entier, faux
  quand un même flux UDP porte plusieurs appels (port réutilisé avant l'expiration du flux).
- Décision :
  - **WebSocket dans l'analyseur `sip`**, comme MQTT (ADR-044) : il lit lui-même la requête `Upgrade` sur tout
    port, exige le sous-protocole `sip` offert (et choisi par le `101`, ou aucun choisi), puis décode les trames
    avec `netsift_dissect::websocket` et réutilise les aides de lecture de la tête de `mqtt::ws` (même crate de
    groupe). Mémoire bornée par un budget partagé entre shards (`SipConfig::max_ws_bytes`, ADR-023). WSS et SIP
    sur TLS ne sont que comptés (`encrypted_sessions`, sessions TLS vers 5061 et 7443).
  - **Le jeton Bearer est un secret, jamais une donnée de vue** : masqué dans le brut avant stockage (ADR-057),
    retiré du message par l'analyseur avant l'enregistrement, gardé seulement comme secret de l'identifiant
    `sip-bearer` (`plaintext`, coupé à 512 caractères comme `oauth-token`, P7.5). Les tables SIP ne gardent que
    sa forme (JWT ou opaque, longueur, coupe) et les revendications non secrètes d'un JWT
    (`netsift_analyze_core::credential::jwt`, partagé par les groupes), données comme **non vérifiées** : la
    signature n'est ni gardée à part ni contrôlée.
  - **Échanges avec le fournisseur calculés à la lecture**, par `/sip/dialogs` : requêtes SQL du groupe
    messaging sur `http_transactions` (hôte, avec ou sans port) et `tls_sessions` (SNI) du groupe web (ADR-053),
    dans une fenêtre d'une heure avant le dialogue à une minute après, 8 de chaque au plus. Une étape de fin
    d'import aurait dépendu de l'ordre des étapes de deux groupes et aurait dû être rejouée à chaque ajout.
  - **RTP en séquences par SSRC** : l'analyseur `sip` (qui voit tous les flux UDP de son shard) coupe les
    paquets RTP de chaque flux en séquences (SSRC, silence de plus de 5 s), confirmées par un second paquet au
    numéro de séquence voisin ; l'étape `sip` (version 4) donne chaque séquence au média du flux dont la fenêtre
    la chevauche et dont l'offre est la plus récente avant elle. Les compteurs du flux entier restent à côté ;
    les exacts sont `NULL` quand ils sont inconnus (session antérieure, flux non suivi, pas du RTP).
- Options écartées :
  - **analyseur `sip-ws` à part ou passage par l'analyseur HTTP** : HTTP est dans un autre groupe (pas de
    dépendance entre groupes, ADR-034) et un second analyseur aurait dupliqué l'émission des identifiants ;
  - **vérifier la signature** (clés `certs` du fournisseur) : demanderait un accès réseau ou des clés capturées,
    et l'outil n'a pas à valider l'authentification d'un tiers ;
  - **garder le jeton chiffré ou haché dans les tables SIP** : un hachage sans clé d'un jeton est rejouable, et
    l'identifiant suffit pour le retrouver ;
  - **compter le RTP par fenêtre de temps du dialogue seule** : deux appels qui se recouvrent sur un même flux
    se mélangent ; la SSRC les sépare, la fenêtre ne sert qu'à choisir l'appel d'une séquence.
- Conséquences : migration `4200_sip_oauth.sql`, étape `sip` en version 4 (rejouée à l'ouverture d'une session
  antérieure : schéma `digest` retrouvé d'après l'identifiant Digest, compteurs exacts inconnus) ; nouveau type
  d'identifiant `sip-bearer`. Suggestion pour le rapport (hors périmètre de P7.11, `netsift-report`) : une règle
  de risque « jeton SIP Bearer transmis en clair » (SIP sur UDP, TCP ou WebSocket non chiffré).

## ADR-068 — Codes de raison de lecture et image du graphe Network

- Contexte : P7.12. Les raisons des anomalies `skipped_record`, `read_error` et `unreadable_chunk` étaient des
  phrases anglaises du lecteur (`"timestamp out of range"`, message d'erreur système...) affichées telles quelles
  par l'UI, en français comme en anglais. Par ailleurs le graphe Network (sigma.js, WebGL) ne pouvait pas être
  enregistré : la webview n'ouvre pas de fenêtre, ne télécharge pas de `blob:` sous Tauri, et la CSP (ADR-006)
  interdit tout autre chemin ; un SVG issu d'une capture ne doit jamais être rendu (ADR-016).
- Décision (raisons) :
  - `netsift_capture::ReadReason` : enum des raisons, **code stable** en snake case (`ReadReason::code`, jamais
    modifié une fois publié ; une nouvelle raison a un nouveau code), **paramètres structurés**
    (`ReadReason::params` : `len`, `limit`, `block_type`, `interface`, `major`, `codec`) et texte anglais
    (`Display`, inchangé par rapport aux anciennes phrases) ; les erreurs système et les messages des
    décompresseurs ne sont pas des paramètres, ils restent dans le texte (détail technique) ;
  - le moteur range dans `anomalies.detail` le code (`reason_code`), les paramètres (`reason_params`) et le texte
    (`reason`) : aucune colonne, aucune migration ; l'API retire les deux premiers du détail et les rend typés
    (`AnomalyInfo.reason : ReadReasonInfo | null`, `ReadReasonCode` généré par ts-rs) ; l'UI traduit le code
    (`anomalies.reasons.*`, en et fr) et ajoute entre parenthèses le message du système ou du décompresseur ;
  - une session importée avant P7.12, ou un code inconnu de cette version (session d'une version ultérieure),
    n'a pas de `reason` : l'UI affiche le texte stocké, comme avant (test dans `upgrade_tests.rs`) ;
  - un test vérifie que chaque raison du lecteur (`ReadReason::EXAMPLES`) est un code du contrat de l'API.
- Décision (image du graphe) :
  - l'**UI produit l'image** du graphe tel qu'affiché : arêtes et nœuds visibles après les réducteurs (survol
    exclu, sélection et voisinage compris), dans l'ordre de dessin, et **les libellés exactement placés par le
    dessinateur de libellés** (relevés à chaque rendu) ; SVG écrit par l'application (éléments `svg`, `g`, `rect`,
    `line`, `circle`, `text`, `title`, couleurs hexadécimales seulement, libellés rendus visibles (ADR-048) puis
    échappés), PNG dessiné sur un canevas 2D à l'échelle 2 à partir de la même scène (le canevas WebGL n'est pas
    relu) ;
  - l'**API écrit le fichier** : `POST /sessions/{id}/exports/graph?format=png|svg`, corps = l'image, au plus
    16 Mio (413 au-delà), refusé par un serveur `--read-only` (403), session inconnue 404 ; PNG reconnu par sa
    signature et son bloc `IHDR` (côtés de 1 à 16 384 px), SVG accepté seulement s'il commence par la racine
    écrite par l'UI et ne contient que les éléments et attributs de la liste (aucun script, gestionnaire
    d'événement, lien, style, document embarqué ni déclaration ; `xmlns` sur la racine seulement et seulement
    l'espace SVG ; dans une valeur d'attribut, seules les cinq références XML `&quot;`, `&amp;`, `&lt;`, `&gt;`,
    `&apos;`, aucune référence numérique qui écrirait `url(` ou `javascript:` après le contrôle) ; nom choisi par
    le serveur `netsift-<session>-graph-<aléa>.png|svg`, écrit en `.part`, synchronisé puis renommé (au démarrage,
    seuls les noms exacts `netsift-<8>-graph-<8>.png|svg.part` sont supprimés) ;
  - les images sont des fichiers du dossier d'exports (ADR-047, types `graph_png` et `graph_svg`), listées dans
    « Paramètres > Fichiers exportés » ; après l'enregistrement, le bureau propose d'ouvrir le dossier (plugin
    `opener`, portée inchangée), le web un téléchargement par `GET /export-files/{name}` (pièce jointe, CSP
    `sandbox`).
- Options écartées :
  - **codes traduits côté moteur** ou dictionnaire de phrases anglaises dans l'UI : la langue de l'UI change sans
    réimport, et une phrase reformulée casserait la traduction ;
  - **colonne `reason_code`** : les raisons ne sont jamais filtrées en SQL, le détail JSON suffit et évite une
    migration ;
  - **`toDataURL` du canevas WebGL** : demande `preserveDrawingBuffer` (coût permanent) et ne contient pas les
    libellés (canevas séparé) ; **lien `blob:` avec `download`** : sans effet dans la webview Tauri ;
    **dialogue natif d'enregistrement** : il faudrait un droit d'écriture du frontend hors du dossier d'exports
    (plugin `fs`), alors que l'API écrit déjà dans `exports/` avec ses garde-fous ;
  - **rendu de l'image par le serveur** (resvg, rasterisation Rust) : nouvelle dépendance lourde pour refaire la
    disposition et les libellés de sigma, au risque d'une image différente de l'écran.
- Conséquences : `CaptureError::Malformed.reason`, `ReadWarning::SkippedRecord.reason`,
  `AnomalyKind::ReadError.reason`, `AnomalyKind::UnreadableChunk.reason`, `ChunkStats::error` et
  `CaptureMeta::read_error` deviennent des `ReadReason`. Le préfixe `chunk N:` des avertissements de la fusion
  k-voies disparaît (le chunk est déjà celui de l'anomalie). L'image n'existe qu'à partir de 768 px avec WebGL
  (la liste des paires la remplace sinon) ; un serveur `--read-only` ne la propose pas.

## ADR-069 — Réanalyse d'une session analysée par une version antérieure

- Contexte : P7.13. Une session créée par une version antérieure ne reçoit à l'ouverture que les migrations
  manquantes (ADR-013) : les modules ajoutés depuis restent « non analysés », les colonnes ajoutées vides, et le
  seul recours était un nouvel import, qui crée une autre session (constaté en passant de 0.4.0 à 0.5.0).
- Décision :
  - **savoir ce qui manque** (`netsift_store::reanalysis::status`) : l'import note dans `meta` le moment de son
    schéma (`import.schema_ns`, plus grand `applied_ns` à l'ouverture d'import), sa version de schéma, une
    **génération des analyseurs** (`import.analysis_generation`, constante `ANALYSIS_GENERATION`) et un
    identifiant de passe (`import.run_id`) ; la version de l'application est celle déjà notée
    (`engine.version`). Manquent : les tables ajoutées après l'import (`tables_added_after_import`, ADR-013), les
    analyses des **migrations appliquées après l'import qui portent une note `-- reanalyze: <code>`** dans leur
    SQL, et `analyzers` si la génération notée est inférieure à l'actuelle. Pour une session antérieure à ces clés,
    le moment de l'import est déduit : première migration appliquée plus une minute (toutes le sont ensemble à la
    création) ; sans génération notée, la génération 1 ;
  - les migrations qui ajoutent une analyse à un module existant reçoivent une note de commentaire (`1901` IBM MQ
    sur TLS, `2300` fichiers SMB, `3100` STARTTLS, `3200` masquage des secrets, `3900` sessions TLS, `3901`
    serveurs DHCPv6 et NTP, `4200` authentification SIP et RTP par appel). Modifier un fichier de migration déjà fusionné est ici sans effet : une ligne de
    commentaire, que SQLite ignore, et `schema_migrations` ne garde ni le texte ni son empreinte. Une prochaine
    migration de ce type porte sa note dès sa création ; un changement d'analyseur sans migration incrémente
    `ANALYSIS_GENERATION` ;
  - **API** : `SessionSummary.outdated { version, modules, features }`, absent pour une session à jour, en cours
    d'import, en échec ou illisible ; `modules` donne les modules de la vue d'ensemble des tables jamais analysées
    (`netsift_api_traffic::modules_of_tables`), `other` une table qu'aucun module ne montre ; calculé avec les
    chiffres de la liste et gardé dans le même cache (empreinte de la base) ; `SessionSummary.reanalyzing` pendant
    une réanalyse ;
  - **`POST /sessions/{id}/reanalyze`** : refus 409 avant tout (`reanalyze-not-finished`, `-busy` pendant un
    import, un ajout, une autre réanalyse, un rapport ou un Save PCAP de la session (qui gardent sa base ouverte),
    `-watching` pendant une surveillance de dossier, `-no-chunk`, `-chunk-ids` si les identifiants des chunks ne se
    suivent pas depuis 0, `-sources` avec les noms de fichiers des chunks absents ou modifiés : taille, date de
    modification, 64 premiers Kio, comme Save PCAP), 403 en `--read-only` ; réanalyse et ajouts (manuels ou d'une
    surveillance) d'une même session se réservent sous un même verrou avant leur thread, si bien qu'aucun ajout
    ne peut commencer entre la vérification et la substitution ; sinon un job du registre des imports : progression et
    fin sur le flux SSE de la session, annulation par `/cancel`, compté par `running_imports` (dialogue de
    fermeture du desktop), annulé à l'arrêt et attendu `STOP_LIMIT` ; un ajout, une surveillance et une
    suppression de la session sont refusés pendant ce temps. Une réanalyse annulée ou en échec finit par
    `failed` (`cancelled` pour une annulation), la session inchangée ;
  - **une passe d'import** (`netsift_engine::reanalyze`) sur **tous les chunks notés par la session** (import puis
    ajouts, dans l'ordre de leurs identifiants, doublons et fichiers ignorés gardés comme tels), avec les options
    notées (sélection, récursivité) et les analyseurs de cette version, dans `sessions/<id>/reanalyze-<pid>.db`.
    Les numéros de séquence de chunks ajoutés depuis un autre jeu (autre dossier ou nommage) sont retirés des
    contrôles de continuité, comme l'ajout les comparait, puis réécrits dans leurs lignes, avec le nombre d'ajouts
    (`import.appends`). La session reste
    consultable et garde son état pendant la passe ;
  - **substitution** (`replace_database`) : la base temporaire quitte le mode WAL (un seul fichier) ; puis, par
    essais courts toutes les 100 ms pendant 30 s au plus, les ouvertures de la session dans ce processus sont
    suspendues (aucune ne doit être en cours : elles sont comptées jusqu'à ce que leur connexion soit ouverte) et
    `session.db` quitte à son tour le mode WAL, ce que SQLite ne fait que sans autre connexion ouverte ; entre deux
    essais les ouvertures reprennent, si bien que la liste des sessions et les autres requêtes ne sont jamais
    bloquées plus d'un essai. Hors WAL, aucun `-wal` ancien ne peut s'appliquer à la nouvelle base. Ouvertures
    toujours suspendues : verrou d'écriture du catalogue pris (`Catalog::write_lock`, `BEGIN IMMEDIATE`, gardé
    le temps d'un cycle : le `begin_append` d'un autre processus attend, puis voit l'entrée changée et refuse),
    entrée du catalogue (état, sources, octets) **et fin de l'ancienne base** (`SessionEnd` : nombre et dernier
    identifiant de chunks, `import.appends`, `import.next_frame`, ajout en cours ; lue par une connexion à part,
    fermée avant le renommage) comparées à celles du plan, car un ajout d'un autre processus peut avoir fini sans
    avoir encore noté ses tailles ; suppression des `-wal`, `-shm` et `-journal` de l'ancienne base, renommage
    atomique sur `session.db`, nouvel état noté (à défaut, `updated_ns` avancé, `Catalog::touch`), verrou libéré,
    retour en WAL, suppression de `ranges/`. Un renommage refusé (lecteur d'un autre processus sous Windows) libère
    le verrou du catalogue (les autres sessions y écrivent pendant les essais suivants), remet l'ancienne base en
    WAL et reprend **tout**
    le cycle (sortie du WAL, comparaisons, renommage), jamais le renommage seul : un autre processus a pu écrire
    entre-temps. Un échec après la sortie du mode WAL (comparaison, renommage, annulation) remet l'ancienne base en
    WAL. L'entrée du catalogue est aussi comparée avant les essais, pour ne pas attendre si un ajout a déjà
    commencé. Pendant la réanalyse, un rapport, un Save PCAP ou une image du graphe de la session sont refusés
    (409 `reanalyze-running`). Avant : chunks vérifiés de nouveau
    (un fichier modifié pendant la lecture fait échouer la passe). Après : l'identifiant de passe entre dans
    l'empreinte des bases de plages (ADR-030) pour qu'une base de plage de l'ancienne base ne soit jamais relue,
    cache des résumés oublié, état et tailles du catalogue mis à jour (un échec de cette mise à jour est seulement
    journalisé : la base est déjà remplacée), miniatures générées ;
  - **annulation** : le writer est abandonné (interruption SQLite, étapes de fin d'import sautées), la base
    temporaire supprimée ; un arrêt brutal la laisse au pire, supprimée au démarrage suivant d'un serveur non
    `--read-only` selon les règles d'ADR-047 (noms exacts `reanalyze-<pid>.db` et compagnons `-wal`, `-shm`,
    `-journal`, fichiers réguliers, jamais ceux du processus, inchangés depuis 5 minutes) ;
  - **objets** : `blobs/` et `thumbs/` sont adressés par SHA-256 et réutilisés tels quels ; rien n'y est supprimé ;
  - **UI** : bandeau des vues d'une session (version, ce qui manque, six analyses au plus puis leur nombre,
    « Réanalyser » avec confirmation), masquable par session jusqu'à ce que la liste de ce qui manque change
    (préférence locale bornée), marque et état « Réanalyse » dans la liste des sessions (ajout de chunks et
    suppression désactivés), dialogue de progression de l'import avec ses textes, refus listant les fichiers.
- Options écartées :
  - **réanalyse automatique à l'ouverture** : une session pèse jusqu'à plusieurs Go de captures et des minutes de
    lecture ; les sources peuvent avoir été déplacées ; l'utilisateur doit choisir le moment. Le bandeau la propose ;
  - **réanalyser seulement les modules manquants** : les analyseurs partagent flux, réassemblage et tables
    communes (hôtes, flux, identifiants) ; une passe partielle donnerait une session qu'aucun import ne produit ;
  - **nouvelle session puis suppression de l'ancienne** : change l'identifiant (liens, rapports, préférences) ;
  - **réécrire `session.db` sur place** : l'ancienne base ne serait plus intacte en cas d'échec ;
  - **supprimer les objets orphelins** : un objet n'est référencé que par la base ; un rapport ou un export en
    cours de l'ancienne base peut encore le lire. À reprendre par un nettoyage explicite, plus tard.
- Conséquences : une migration qui enrichit un module existant porte une note `-- reanalyze:` et son libellé
  (`views.reanalyze.features.<code>` en et fr, vérifié par un test du store) ; un code inconnu de l'UI s'affiche
  « autres analyses ». Les sessions
  créées avant P7.13 sans module manquant ni migration notée après leur import ne sont pas signalées.

## ADR-070 — Rapports : jetons d'accès jamais imprimés, nommés dans le constat, tableaux larges en cartes

- Contexte : retouches des rapports avant la 1.0.0, après P7.10 (graphiques, ADR-066) et P7.11 (jetons Bearer SIP,
  ADR-067). Trois défauts : un identifiant `sip-bearer` se lisait « Mot de passe en clair » ; avec
  `show_credentials`, la colonne des secrets imprimait les jetons (Bearer SIP, réponses de jeton OAuth, jeton
  envoyé comme nom d'utilisateur MQTT), que les tables de vues masquent pourtant (ADR-057, ADR-067) ; à 375 px,
  les tableaux de 4 colonnes et plus (identifiants à 11 colonnes, preuves, fichiers sources, annexe) coupaient
  les mots au milieu, et à toute largeur le tableau des identifiants coupait « Password » ou « CONNECT ».
- Décision :
  - **nature du secret** lue en SQL par le rapport (`collect::credentials`, `model::SecretKind`), d'après une liste
    fermée des types émis par les analyseurs (`SECRET_KINDS`) : jeton (`sip-bearer`, `oauth-token`, `mqtt` dont le
    secret est le nom d'utilisateur, détail `secret_field`), autre secret partagé (`snmp`), mot de passe pour les
    types listés comme tels, et **inconnu** pour tout autre type, jamais imprimé (« secret, non imprimé ») : un
    futur type de jeton (SASL OAUTHBEARER, `Authorization: Bearer` HTTP) n'est pas imprimé par défaut, et un test
    échoue tant que le type émis par les fixtures n'est pas classé. Limite : un jeton qu'un client MQTT passe comme
    mot de passe (un JWT, courant sur les plateformes IoT) n'est pas reconnu comme tel et reste classé mot de passe,
    donc imprimé avec l'option. L'état d'un secret en clair se lit « Mot de passe en clair »
    pour un mot de passe seulement, « Secret en clair » sinon ; le total devient « Secrets en clair » et la
    synthèse dit « dont N avec un secret en clair ». Même texte en HTML et en PDF (même document) ;
  - **un jeton n'est jamais lu en base par le rapport**, même avec `show_credentials` (`CASE` dans la requête,
    comme la colonne entière sans l'option) : la cellule dit « jeton, non imprimé » et l'avertissement « sauf
    les jetons d'accès ». Un rapport part chez un tiers ; un jeton authentifie qui le détient jusqu'à son
    expiration, et le révoquer ne demande pas sa valeur (identité, émetteur et flux suffisent, et l'application
    le garde). Les mots de passe et lignes de récupération restent imprimés avec l'option ;
  - **pas de règle à part** pour les jetons SIP en clair : `cleartext-credentials` les compte déjà (l'analyseur
    SIP ne lit que SIP non chiffré, UDP, TCP ou WebSocket ; WSS et SIP sur TLS ne sont que comptés). Le constat
    compte ses jetons (`Finding.tokens`, requête de la règle) : total « 73 identifiants, dont 8 jetons
    d'accès », explication et recommandation propres quand il y a des jetons (révoquer les jetons exposés,
    protocoles chiffrés dont SIPS et WSS ; seulement des jetons : raccourcir aussi leur durée de vie) ; l'annexe
    écrit la condition. Une seconde règle aurait compté deux fois les mêmes identifiants ;
  - **tableaux larges du HTML** : à partir de 4 colonnes, un tableau devient une liste de cartes sous 600 px
    (écran seulement, comme `DataTable cards` de l'application) : une carte par ligne, chaque valeur après le
    nom de sa colonne (attribut `data-label` lu par `content: attr()`, aucun script), cellules vides omises.
    Au-delà, le texte d'une cellule ne se coupe plus qu'entre les mots (`overflow-wrap: break-word` ; colonnes à
    chasse fixe, empreintes et secrets, toujours n'importe où), et un tableau trop large défile dans son cadre,
    signalé par une ombre sur le bord où des colonnes sont cachées (dégradés `background-attachment: local`,
    sans script ni ressource). L'impression et le PDF gardent leur mise en page. La colonne des secrets passe
    en texte sans l'option (ses valeurs, « masqué », sont des mots) ;
  - **tableaux du PDF** : la colonne Type des identifiants coupait « authenticatio-n », car un mot plus large
    que 44 points pouvait toujours être coupé. Une colonne de texte est désormais au moins aussi large que son
    plus long mot, aux dépens des colonnes à chasse fixe qui se coupent n'importe où ; le texte du tableau
    rapetisse (jusqu'à 76 %) avant qu'un mot soit coupé ; en dernier recours (une URI de 100 caractères dans le
    nom d'utilisateur MQTT), on retient la taille qui coupe le moins de colonnes, la plus large d'abord, et une
    colonne coupée descend à 44 points pour que la largeur rendue serve d'abord aux colonnes aux mots courts.
- Options écartées : défilement horizontal seul à 375 px (une ligne d'identifiant fait trois écrans de large ; les
  règles UI demandent des cartes sous la largeur des tableaux) ; indication textuelle « faire défiler » (sans
  script, elle s'afficherait aussi quand le tableau tient) ; imprimer les jetons avec l'option comme les mots de
  passe.
- Conséquences : instantanés du modèle et du HTML de la démo mis à jour (sans migration) ; test de bout en bout
  sur les fixtures SIP OAuth et MQTT : aucun `eyJ` ni jeton des fixtures dans le HTML, le texte du PDF et le
  modèle, avec l'option ; la relecture Playwright (`report-shots`) vérifie en plus qu'aucun mot d'une cellule
  de texte n'est coupé, à chaque largeur, et le test de la CLI qu'aucun mot d'un tableau du PDF ne l'est (synthèse
  et technique, en et fr, plus le document de stress ; sauf les mots plus larges que la moitié du tableau). La synthèse de la démo tient en deux pages en `en` et en `fr`
  (vérifié dans les deux langues par le test de la CLI).
