# Architecture

## Vue d'ensemble

```
 dossier de chunks / fichier unique
            |
   [capture]  détection du jeu de chunks, ordre, contrôle de continuité,
            |  lecture pcap/pcapng(.gz/.zst/.lz4), fusion k-voies si chevauchement
            v
   [decode]   couche liaison -> IP (défragmentation) -> TCP/UDP
            |  (Ethernet, VLAN, Linux SLL/SLL2, raw IP, loopback, radiotap + 802.11)
            v
   [flows]    table de flux sharded (hash 5-tuple -> N workers), réassemblage TCP borné
            |
            v
   [analyze]  analyseurs (DNS, HTTP, TLS, SMB/NTLM, SNMP, credentials, ...) -> Records
            |
            v
   [store]    writer SQLite unique, transactions par lots, agrégats time-series
            |
            v
   [api]      axum : sessions, import (progression SSE), requêtes paginées, blobs
            |
     +------+--------+
     v               v
  Tauri (desktop)   navigateur (mode dev conteneur, http://localhost:5173)
     \_____ même frontend React (ui/) _____/
```

## Organisation du dépôt

```
Cargo.toml                 workspace (resolver 3, lints partagés)
rust-toolchain.toml        Rust 1.99.1
crates/
  netsift-capture/         lecture pcap/pcapng (gzip, zstd, LZ4), détection & ordonnancement des chunks, écriture pcapng
  netsift-dissect/         parseurs purs, sans I/O, fuzzables (L2..L7), classement des documents extraits
  netsift-flow/            défragmentation IP, table de flux, réassemblage TCP
  netsift-analyze-core/    trait Analyzer<R>, RecordSink, lift, classification, services IANA, Credential,
                           NTLMSSP, reconnaissance MIME, bornes partagées entre shards (socle des groupes)
  netsift-analyze-<groupe>/ analyseurs d'un groupe de protocoles : local, web, files, messaging, traffic (ADR-034)
  netsift-analyze/         registre des analyseurs, enum Record assemblé, réexports vus par l'engine et fuzz/
  netsift-store-core/      socle du store : connexion, sessions, migrations (toutes, `migrations/`), writer par lots,
                           étapes de fin d'import, plages (ADR-030), keyset, lignes du cœur
  netsift-store-<groupe>/  tables, requêtes et étapes de fin d'import d'un groupe d'onglets : local, web, files,
                           messaging, traffic (ADR-036)
  netsift-store/           assemblage du store : `StoreRecord`, `SESSION_FINALIZERS`, `StoreWriter`, `ASSEMBLY`,
                           réexports du socle et des groupes sous les chemins `netsift_store::<module>`
  netsift-geo/             GeoIP (mmdb DB-IP Lite), classification d'adresses
  netsift-report/          rapports (ADR-045, ADR-046) : modèle indépendant du format, règles de risque, rendus HTML
                           et PDF (krilla, polices IBM Plex embarquées), textes en/fr
  netsift-engine/          orchestration du pipeline (threads, progression, annulation)
  netsift-api-core/        socle de l'API : erreurs, extracteurs, jeton, garde, plages (ADR-030), sessions, DTO communs
  netsift-api-online/      fonctions en ligne de l'API : client sortant, GeoIP, réglages, mises à jour
  netsift-api-<groupe>/    routes et DTO d'un groupe d'onglets : local, web, files, messaging, traffic (ADR-033)
  netsift-api/             assemblage du routeur, sessions, imports, exports, serveur (DTO ts-rs -> ui/src/api/types/)
  netsift-api-testkit/     aides de test des crates de l'API (dev-dependency seulement)
  netsift-cli/             binaire `netsift` : ingest, watch, query, serve, export, report
  netsift-fixtures/        générateur de pcaps synthétiques + découpeur en chunks (dev only)
apps/desktop/              crate Tauri (tauri.conf.json, icônes, capabilities)
ui/                        frontend React/Vite
fuzz/                      cibles cargo-fuzz (nightly, hors workspace ; docs/FUZZING.md)
docker/                    image de dev/build
scripts/                   wt.sh (worktrees), release.sh, scripts exécutés dans le conteneur
docs/                      cette documentation
```

Dépendances autorisées entre crates (pas de cycle, pas de raccourci) :
`dissect` <- `flow`, `analyze-*`, `store-files` (classement pur des documents, ADR-049); `flow` <- `analyze-*`;
`analyze-core` <- groupes (`analyze-local`, `-web`, `-files`, `-messaging`, `-traffic`), **jamais de dépendance
entre deux groupes** (ce qu'ils partagent va dans `analyze-core`) ; `analyze-core` + groupes <- `analyze`
(registre) <- `engine` (qui atteint `flow` et `dissect` via les réexports d'`analyze`, et ne dépend d'aucune
autre crate d'analyse) ; `capture` <- `engine` ;
`store` <- `engine`, `api` ; `geo` <- `analyze-core`, `api` ;
`engine` + `store` <- `api` <- `cli`, `desktop`; `engine` + `store` <- `cli` (`netsift ingest`);
`store` <- `report` <- `api`, `cli` (`netsift report`) : `report` ne dépend que de `store` et n'est dépendu que
par `api` et `cli` (`engine` et `fixtures` en dev-dependency pour ses tests) ; `fixtures` <- `cli`
uniquement derrière la feature `demo` (`netsift demo-session`, jamais dans les builds de release).
`fixtures` <- `analyze-core` uniquement derrière la feature `test-util` (`testutil`, activée par les
groupes en dev-dependency, jamais dans les builds de l'application) ; `fixtures` <- `store-files` en
dev-dependency seulement (documents synthétiques des tests du classement, ADR-039).
Le store est découpé de même (ADR-036) : `store-core` <- `store-<groupe>` <- `store` (assemblage, seul dépendu
par `engine`, `api`, `cli`, `report` et `api-testkit`) ; un groupe du store ne dépend que de `store-core`
(exception : `dissect` <- `store-files`, ADR-049).
L'API est découpée en crates (ADR-033) : `store-core` + `geo` <- `api-core` <- `api-online`, crates de vues
`api-<groupe>`, `api`; une crate de vues ne dépend que d'`api-core`, de `store-core`, du `store-<groupe>` de son
groupe et de `geo`, jamais d'une autre crate de vues, d'`api-online` ni d'`api` (exception : `engine` <-
`api-files`, miniatures à la demande) ;
`api-online` (seule à tirer reqwest et rustls, imposé par `[bans]` de `deny.toml`) ne dépend que
d'`api-core` et de `geo`; `api` assemble tout (`api-core`, `api-online`, crates de vues, `engine`, `report`,
`store`, `geo`) et donne à `api-core` les étapes de fin d'import et la construction des plages
(`netsift_store::ASSEMBLY`). En dev-dependency : `api-testkit` (qui ne dépend que d'`api-core` et de `store`)
pour les crates de vues, et `api-traffic` pour les tests qui lisent `/summary` ou `/credentials` (`api-local`,
`api-files`, `api-messaging`), `engine` et `fixtures` pour importer des sessions de test. Groupes canoniques,
partagés avec le découpage du store et des analyseurs : `local` (ARP, Ethernet, SSDP, Wi-Fi), `web` (DNS, HTTP,
TLS), `files` (SMB, FTP, objets), `messaging` (SIP, Telnet, MQTT, MQTT-SN, IBM MQ), `traffic` (Overview,
Connections, Servers, Network, ports, Credentials).
Le crate `fuzz/` (hors workspace) dépend de `analyze` (feature `fuzzing`), `capture`, `engine` et `geo`,
et de `fixtures` pour son générateur de graines seulement.
`dissect` ne dépend d'aucune autre crate interne.

## Modèle d'exécution du pipeline

- 1 thread lecteur (`capture`) : produit des `RawPacket { ts_ns, chunk_id, offset, linktype, data: Bytes }`
  dans un canal borné (backpressure), numérotés dans l'ordre de lecture (index de trame global) ;
  l'identifiant d'un flux est l'index de la trame qui l'a ouvert (ADR-022).
- 1 thread décodeur L2/L3 qui calcule la clé de flux et distribue par hash vers N shards
  (N = cœurs - 2, min 1). Un flux est toujours traité par le même shard : l'ordre intra-flux est garanti.
- N workers de flux : défragmentation, réassemblage TCP, appel des analyseurs.
- 1 thread writer SQLite : reçoit des `Record` par canal borné, insère par lots
  (transaction toutes les ~200 000 lignes ou 1 s), met à jour la progression. Pendant l'import, la
  session n'a que ses index uniques : les index secondaires sont notés puis supprimés au démarrage du writer.
  Après le dernier enregistrement, il exécute les étapes de fin d'import
  (`SESSION_FINALIZERS` : index secondaires, appariements entre shards, tables dérivées et agrégats,
  index FTS), marquées dans `meta` et rejouées à l'ouverture si elles manquent (ADR-014, ADR-023) ;
  pendant un import, la progression les publie dans une phase `finalizing` (étape en cours, étapes faites).
- Annulation : `CancellationToken` partagé ; progression : octets lus / octets totaux de tous les chunks.
- Le temps « courant » est celui des paquets, jamais l'horloge murale (timeouts de flux, expiration).
  L'horloge murale ne planifie que les passages de la surveillance d'un dossier (`netsift_engine::watch`,
  horloge injectée, ADR-041).

## Trait d'analyseur (figé en fin de phase 1, générique sur l'enregistrement depuis P5.23)

```rust
pub trait Analyzer<R>: Send {                            // R : enum d'enregistrements du groupe
    fn id(&self) -> AnalyzerId;                          // "dns", "http", ...
    fn on_packet(&mut self, ctx: &PacketCtx, pkt: &Decoded<'_>, out: &mut dyn RecordSink<R>) {}
    fn on_stream(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8], out: &mut dyn RecordSink<R>) {}
    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<R>) {}
    fn finish(&mut self, out: &mut dyn RecordSink<R>) {}
}
```

- Un analyseur est instancié **par shard** ; il ne partage pas d'état mutable.
- Les agrégations globales (compteurs, top N) sont faites en SQL à la lecture, pas en mémoire.
- Les analyseurs sont rangés en crates par groupe (ADR-034), `netsift-analyze-<groupe>`, groupes canoniques
  ci-dessus ; `traffic` porte aussi le `core` (séries, hôtes, flux) et les identifiants des protocoles sans
  analyseur propre (FTP, mail, LDAP, SNMP). Chaque groupe définit son enum d'enregistrements (`WebRecord`...)
  et ses réglages (`WebConfig`...) ; un analyseur implémente `Analyzer<WebRecord>`. Le registre
  (`netsift-analyze`) assemble `Record` (une variante par groupe) et enveloppe chaque analyseur par `lift`
  en `Analyzer<Record>`, ce que le moteur exécute. Côté analyse, un nouveau protocole n'édite que sa crate
  de groupe (module, variantes de l'enum du groupe, réglages), plus une ligne triée dans le registre et une
  dans les réexports de `netsift-analyze` ; sa migration SQL reste dans le store et sa traduction dans l'engine
  (liste des points d'assemblage : `docs/GIT_WORKFLOW.md`).
- Les groupes ne dépendent jamais l'un de l'autre : ce qu'ils partagent est dans `netsift-analyze-core`
  (NTLMSSP pour SMB et HTTP, reconnaissance MIME pour HTTP et FTP, aides des identifiants).
- Les sous-analyseurs de credentials sont émis par chaque protocole (variante `Credential` de l'enum de son
  groupe, type `Credential` du socle), l'onglet Credentials ne fait qu'agréger.
- Les bornes mémoire globales partagées entre shards (ADR-023) sont calculées par les réglages de chaque
  analyseur concerné (`for_import`), appelés par celui de leur groupe, lui-même appelé par le moteur via
  `AnalyzerConfig::for_import`.

## Stockage

Répertoire de données de l'application (`dirs::data_local_dir()/NetSift`, local et non itinérant sous Windows,
ou `.data/` en mode dev) :

```
sessions/<session_id>/
  session.db          SQLite, WAL, page_size 8192, synchronous=NORMAL pendant l'import
  reanalyze-<pid>.db  base d'une réanalyse en cours, substituée à `session.db` à la fin (ADR-069)
  blobs/ab/abcdef...  objets extraits (images, documents, certificats DER), SHA-256, dédupliqués ; écrits dans un
                      `.tmp`, `fsync`, puis renommés (dossiers synchronisés en fin de shard, P7.2)
  thumbs/ab/...       miniatures PNG générées côté Rust (crate `image`, décodeurs purs Rust)
  ranges/*.db         tables des vues agrégées par plage temporelle, 4 dernières plages et 2 Gio au
                      plus pour toutes les sessions (ADR-030 ; dossier temporaire du processus pour un serveur `--read-only`, créé à la première
                      plage, nouvel essai après un échec de création, supprimé à l'arrêt du serveur)
catalog.db            liste des sessions (nom, chemins sources, état, tailles)
exports/              fichiers exportés (seul dossier que l'UI desktop peut ouvrir), listés et supprimables
                      depuis « Paramètres > Fichiers exportés » (ADR-047)
geoip/                base GeoIP facultative (téléchargée ou importée depuis l'app), prioritaire sur celle du bundle,
                      et mois DB-IP du dernier téléchargement (`dbip-country-lite.month`)
settings.json         réglages côté serveur : vérifications en ligne, bandeaux masqués (ADR-025)
update-download.json  destination et PID du téléchargement de mise à jour en cours (ADR-047)
```

Fichiers temporaires laissés par un arrêt brutal (ADR-047), supprimés au démarrage d'un serveur non `--read-only` :
`.part` des exports, des rapports et des images du graphe, `.tmp` de l'installation GeoIP et, sur des threads de fond, `.part` d'un
téléchargement de mise à jour (d'après `update-download.json`, dans le dossier choisi), `.tmp` des objets et
miniatures des sessions et bases de réanalyse (`reanalyze-<pid>.db` et leurs `-wal`, `-shm`, `-journal`, ADR-069).
Seuls des fichiers réguliers aux noms exacts de ces temporaires, jamais un fichier de ce processus ;
ceux des mises à jour, objets, miniatures et réanalyses seulement s'ils n'ont pas changé depuis 5 minutes.

Les captures sources ne sont **jamais copiées** : la session référence les chemins des chunks
(+ taille, mtime, empreinte des 64 premiers Kio pour détecter une modification).
L'export « Save PCAP » (session, flux ou plage temporelle) relit uniquement les chunks dont la plage
temporelle intersecte la demande, avec le lecteur de l'import (`ChunkSetSource`), après avoir vérifié
qu'ils n'ont pas changé, et écrit un pcapng (`netsift_capture::writer`) dans `exports/` (ADR-021,
`docs/specs/export-pcap.md`).

Tables principales (chaque analyseur ajoute les siennes via sa migration) :

| Table | Contenu |
|---|---|
| `meta` | version du schéma, options d'import, statistiques globales |
| `chunks` | chemin, n° de séquence, format, linktypes, premier/dernier ts, paquets, octets, anomalies |
| `anomalies` | trous temporels, numéros manquants, chevauchements, paquets tronqués, doublons |
| `timeseries` | `(bucket_s, proto) -> bytes, packets` (bucket 1 s ; l'API rééchantillonne) |
| `hosts` | IP, MAC, noms (DNS/NBNS/DHCP), pays, catégorie (privé/public/multicast...) |
| `flows` | 5-tuple, premier/dernier ts, octets/paquets par sens, protocole applicatif, état TCP |
| `dns_*`, `http_*`, `tls_*`, `smb_*`, `eth_*`, `credentials`, `objects`, `servers`, ... | par analyseur |

Règles : index sur toutes les colonnes filtrables/triables par l'UI ; FTS5 pour la recherche
texte (noms DNS, URL, en-têtes) ; pagination par **keyset** (pas d'OFFSET sur grosses tables) ;
toute requête d'une vue doit répondre en < 300 ms sur une session de 10 M paquets (exception : première
requête d'une vue agrégée sous plage temporelle, ADR-030).

Le schéma est réparti par groupe d'onglets (ADR-036) : toutes les migrations vivent dans
`crates/netsift-store-core/migrations/` (découvertes par son `build.rs`), chaque table est écrite et lue par la
crate du store de son groupe, et chaque étape de fin d'import est déclarée dans le module de ses tables puis
listée, dans l'ordre d'exécution, dans `netsift_store::finalize::SESSION_FINALIZERS`.

Une session terminée créée par une version antérieure reçoit les migrations manquantes à sa première
ouverture par l'API (sauf serveur `--read-only`, qui répond 409) ; les tables ainsi créées sont vides et leurs modules apparaissent « non analysés »
(ADR-013). Ce qui lui manque (modules jamais analysés, analyses des migrations notées `-- reanalyze:`, génération
des analyseurs) est exposé par `SessionSummary.outdated`, et une **réanalyse** relit tous ses chunks dans une
nouvelle base substituée à l'ancienne sous le même identifiant et le même nom (ADR-069).

## API HTTP (axum)

- Liaison `127.0.0.1:<port aléatoire>` + en-tête `Authorization: Bearer <jeton aléatoire>`
  (en desktop, Tauri transmet URL et jeton au frontend par une commande `get_api_endpoint`).
- Mode dev conteneur : `netsift serve --bind 0.0.0.0:7878 --token-file ...` ; le port n'est
  publié que sur `127.0.0.1` de l'hôte ; le proxy Vite ajoute le jeton.
- Préfixe `/api/v1`. Réponses JSON, erreurs `application/problem+json`.
- Listes : `?limit=&cursor=&sort=&q=&filters...` -> `{ items, next_cursor, total_estimate }`.
- Filtre temporel global : `from_us` / `to_us` (µs, bornes incluses) sur les routes de données d'une session,
  même plage pour une liste et ses statistiques (ADR-030, `docs/specs/time-filter.md`).
- Graphiques : endpoints dédiés qui renvoient des données **déjà agrégées et bornées**
  (top N + « autres », séries rééchantillonnées ≤ 2 000 points).
- Import : `POST /sessions/import { path }` -> id ; progression via SSE `GET /sessions/{id}/events`.
  Ajout de chunks à une session prête ou incomplète : `POST /sessions/{id}/append { path }`, même flux
  (index de trame et chunks qui reprennent où la session s'arrêtait, étapes de fin d'import rejouées, ADR-040 ;
  celles qui le peuvent ne traitent que les lignes de l'ajout, et un petit ajout garde les index, ADR-055).
  Surveillance d'un dossier en cours d'écriture : `POST /sessions/{id}/watch { path, interval_s? }` /
  `DELETE`, ou `watch` dans la requête d'import, et `POST /sessions/{id}/watch/finish` pour ajouter les derniers
  chunks puis arrêter (ADR-054) ; un thread par surveillance liste le dossier toutes les 5 s
  (métadonnées seulement), ne lit jamais les fichiers que l'outil de capture peut écrire (le plus récent par
  date et le dernier par nom) ni un fichier qui vient de changer, et ajoute
  les nouveaux chunks fermés ensemble, au plus une fois par intervalle ; état dans `SessionSummary.watch`,
  progression sur le même flux, arrêt avec le serveur, pas de reprise au lancement suivant (ADR-041).
- Réanalyse d'une session analysée par une version antérieure : `POST /sessions/{id}/reanalyze` (ADR-069) ; refus
  409 avant tout (`reanalyze-sources` avec les noms des chunks absents ou modifiés, `-busy`, `-watching`,
  `-not-finished`, `-no-chunk`, `-chunk-ids`), sinon job du registre des imports (progression et fin sur le flux SSE de la
  session, annulation par `/cancel`, la session reste consultable) ; tous les chunks notés relus dans
  `reanalyze-<pid>.db`, puis base substituée quand plus aucune connexion n'est ouverte (essais courts : sortie du mode
  WAL, verrou d'écriture du catalogue le temps du cycle, entrée du catalogue et fin de l'ancienne base comparées de nouveau, renommage,
  tout le cycle repris si le renommage échoue), `ranges/` supprimé ; ajout, surveillance, suppression, rapport, Save
  PCAP et image du graphe refusés pendant ce temps.
- Save PCAP : `POST /sessions/{id}/exports/pcap` -> job (202), polling `GET /exports/{job}`,
  annulation `POST /exports/{job}/cancel`, fichier `GET /exports/{job}/file` (web) ; le fichier est
  écrit par un thread dédié dans `<données>/exports/` sous un nom choisi par le serveur (ADR-021).
- Image du graphe Network (ADR-068) : `POST /sessions/{id}/exports/graph?format=png|svg`, corps = l'image dessinée
  par l'UI (16 Mio au plus, PNG par sa signature, SVG limité aux éléments et attributs que l'UI écrit), écrite dans
  `<données>/exports/` sous un nom choisi par le serveur (`netsift-<session>-graph-<aléa>.png|svg`, `.part` puis
  renommage) ; refusée en `--read-only` ; jamais rendue dans la webview.
- Fichiers du dossier d'exports (ADR-047) : `GET /export-files` (fichiers `netsift-*.pcapng|html|pdf|png|svg` réguliers, du
  plus récent au plus ancien), `GET /export-files/{name}` (pièce jointe), `DELETE /export-files/{name}` (refusé en
  `--read-only` et pour le fichier d'un job en cours) ; nom validé strictement, aucun lien suivi. Un job annulé ou
  en échec ne laisse aucun fichier à lui.
- Rapports : `POST /sessions/{id}/reports { kind, lang, format?, sections?, from_us?, to_us?, show_credentials? }`
  -> job (202), même cycle que Save PCAP (`/reports/{job}`, `/cancel`, `/file`), fichier HTML autonome ou PDF
  (`format`) écrit dans `<données>/exports/` (ADR-045, ADR-046, `docs/specs/reports.md`) ; jamais rendu dans la
  webview.
- Blobs : `GET /sessions/{id}/objects/{sha256}` en pièce jointe `application/octet-stream` avec
  `Content-Security-Policy: sandbox` ; la webview n'affiche que les PNG ré-encodés par le backend
  (`.../thumb`, `.../preview`), jamais l'original (ADR-016).
- En mode dev web, la sélection de dossier passe par `GET /fs/browse?path=` limité aux racines
  autorisées (`/captures` monté en lecture seule). En desktop : dialogue natif Tauri.

## Desktop (Tauri 2)

- `apps/desktop` démarre dans `setup` : répertoire de données (créé au premier lancement, avec `exports/`),
  `recover_interrupted`, base GeoIP, API dans le runtime tokio de Tauri, **puis** la fenêtre
  (`create: false`) sur `ui/dist`. Si une étape échoue, un dialogue natif l'explique, car une release
  Windows n'a pas de console (ADR-012).
- Instance unique : un second lancement ramène la fenêtre existante au premier plan et quitte ; lancé pendant
  l'arrêt de l'instance précédente (`<données>/desktop-stopping`), il attend d'abord sa fin (ADR-012).
- Catalogue endommagé : le dialogue natif de démarrage propose de le reconstruire à partir des dossiers `sessions/`,
  lus seulement, puis de mettre l'ancien de côté (`catalog.db.damaged-*`) (`netsift_api::rebuild_catalog`, ADR-012).
- Fermeture (fenêtre ou Cmd+Q sous macOS) : si un import, une réanalyse, une surveillance de dossier, un export
  PCAP ou un rapport tourne, un dialogue natif demande confirmation (ADR-047, ADR-069).
  À la sortie, l'API arrête les surveillances de dossiers, annule les imports, les réanalyses, les exports et les
  rapports, et attend leur fin pendant au plus `STOP_LIMIT` (16 s) ; les sessions dont l'import est annulé
  passent `incomplete`, celles dont la réanalyse est annulée restent inchangées, les exports et rapports annulés
  ne laissent aucun fichier.
- Plugins : `dialog` (choix de dossier ou de fichier, `nativePicker()` côté UI ; enregistrement d'un
  installateur de mise à jour, `nativeSavePicker()`), `opener` (limité au dossier `<données>/exports`).
  Capabilities minimales, sans `core:default` (plus `core:path:allow-resolve-directory` pour ouvrir le
  dialogue d'enregistrement dans le dossier Téléchargements).
- GeoIP : `<données>/geoip/dbip-country-lite.mmdb` si présent et lisible, sinon la base du bundle
  (`resources/geoip/`, jamais écrite). L'état est visible dans « Paramètres > À propos » (`GET /server-info`),
  d'où l'utilisateur peut télécharger la dernière base ou importer un fichier : la copie de `<données>/geoip/`
  est alors remplacée atomiquement et rechargée à chaud par l'API (ADR-015).
- CSP stricte : `default-src 'self'; connect-src http://127.0.0.1:*; img-src 'self' http://127.0.0.1:* data:`,
  plus `style-src 'self' 'unsafe-inline'` pour le SVG d'ECharts et des directives fermées (détail : ADR-006).
- Aucune autre fenêtre, aucun accès réseau sortant, sauf, toujours par l'API Rust et non par la webview,
  avec le client partagé `netsift-api-online/src/outbound.rs` (HTTPS, hôtes en liste blanche revérifiée à chaque
  redirection, délais et tailles bornés, `User-Agent` générique) : le téléchargement de la base GeoIP sur
  clic (ADR-015), et, sur option désactivée par défaut, les vérifications au démarrage d'une nouvelle base
  DB-IP (ADR-026) et d'une nouvelle release GitHub, la seconde aussi sur clic, avec téléchargement d'un
  artefact seulement sur clic vers un chemin choisi dans le dialogue natif (ADR-025, ADR-027) : l'installateur
  du système et du format installé (type de bundle inscrit par Tauri, passé par `Server::with_install_format`), vérifié contre le
  `SHA256SUMS.txt` de la release avant renommage, jamais installé automatiquement. Hôtes : `api.github.com`
  (vérification), `github.com` et son stockage d'assets (téléchargement).
- Réglages côté serveur : `<données>/settings.json` (vérifications en ligne, bandeaux masqués), lu au
  démarrage de l'API champ par champ (un champ invalide garde seul son défaut, ADR-047), défauts sûrs si absent ou
  invalide, écriture atomique, `GET`/`PUT /settings`.
  Les vérifications au démarrage sont lancées par l'API (`netsift_api_online` : `checks::STARTUP_CHECKS`, jamais en
  `--read-only`) : même comportement en desktop et en mode web dev. Leurs résultats s'affichent dans
  des bandeaux discrets sous l'en-tête (`ui/src/notices/`), masquables jusqu'au changement de leur clé.
- Bundles publiés par `release.yml` sur tag `vX.Y.Z` (ADR-011, procédure dans `docs/GIT_WORKFLOW.md`) :
  Linux `.AppImage`, `.deb`, `.rpm` (Ubuntu 22.04 pour la compatibilité glibc), Windows NSIS + MSI
  (`windows-latest`), macOS `.dmg` universel Apple Silicon + Intel (`macos-15`, macOS 11 minimum),
  plus `SHA256SUMS.txt`. Non signés (signature ad hoc sur macOS, sans notarisation). En local,
  `./x.sh desktop` construit AppImage + .deb dans le conteneur.
- Licences : NetSift est sous Apache-2.0 ; `LICENSE`, `NOTICE` et `THIRD_PARTY_LICENSES` (logiciels
  tiers embarqués, généré par `./x.sh licenses`) sont des ressources du bundle (`licenses/`) ; la même liste est
  consultable dans « Paramètres > À propos » (`docs/LICENSES.md`).
- Version : celle de `[workspace.package]` dans `Cargo.toml`, lue par Tauri (pas de `version` dans
  `tauri.conf.json`) ; `scripts/check-version.sh` la compare à l'UI, à `Cargo.lock` et au tag.

## GeoIP et classification

- Base pays **DB-IP IP to Country Lite** (format mmdb, licence CC BY 4.0, attribution dans « À propos »).
  Téléchargée par `./x.sh geoip` en dev (`./x.sh desktop` la copie dans le bundle) et par `release.yml`
  pour les bundles (`scripts/ci/geoip.sh`). L'application fonctionne sans (pays inconnu).
- Mise à jour depuis l'application (ADR-015) : `POST /geoip/download` (DB-IP, mois courant puis précédent,
  HTTPS, tailles bornées) ou `POST /geoip/import { path }` ; validation (`netsift_geo::install`) puis
  renommage atomique dans `<données>/geoip/` et rechargement à chaud. Les sessions déjà importées gardent
  leurs pays (ADR-009).
- Fraîcheur (`GET /geoip/status`, `netsift-api-online/src/geoip/freshness.rs`, ADR-026) : vérification locale, sans
  réseau, du mois de la base utilisée (copie utilisateur, sinon bundle) contre le mois courant UTC : mois DB-IP
  du dernier téléchargement (`<données>/geoip/dbip-country-lite.month`, ou celui écrit à côté de la base du bundle
  par `scripts/ci/geoip.sh`) tant qu'il correspond au fichier, sinon mois du `build_epoch` ; base absente ou illisible -> bandeau « Télécharger », mois antérieur
  -> « Mettre à jour » (bandeau `geoip`, masqué jusqu'au mois suivant, qui lance le téléchargement d'ADR-015 ;
  masqué aussi par le serveur quand un téléchargement n'apporte rien de plus récent). Rien en `--read-only`.
- Vérification en ligne au démarrage (ADR-025, ADR-026) : si l'utilisateur l'a activée dans « Paramètres > En ligne »
  (désactivée par défaut) et que la base n'est pas du mois, une requête `HEAD` vers `download.db-ip.com`
  (fichier du mois courant, puis du précédent sur 404, comme le téléchargement) confirme qu'une base plus
  récente est publiée, sinon le bandeau n'est pas affiché ; échec silencieux (bandeau selon la vérification
  locale). Le téléchargement reste celui d'ADR-015, sur clic. Avec les releases GitHub (ADR-025, ADR-027), ce sont les
  seules requêtes réseau sortantes de l'application.
- Classification d'adresses : privée (RFC 1918 / ULA), publique, broadcast, multicast, link-local, loopback,
  CGNAT. Utilisée pour les filtres et légendes (LAN / Public / Broadcast / Multicast / Link-local / Loopback).

## Performance (cibles à mesurer en phase 4)

- Ingestion ≥ 80 Mo/s sur 4 cœurs pour du trafic mixte ; 5 Go de chunks en < 2 min.
- Mémoire résidente < 1,5 Go quelle que soit la taille de la session (tout est borné).
- Bornes par défaut (configurables) : 16 Mio par flux et 256 Mio pour l'ensemble des flux pour le
  réassemblage TCP, 64 Mio max pour un objet extrait, 128 Mio de corps HTTP retenus, timeout de flux
  TCP 300 s / UDP 60 s en temps paquet, 2 M flux actifs max (LRU), 64 lecteurs et 256 Mio (pire cas de
  leur codec) pour les lecteurs ouverts d'une fusion k-voies (ADR-059), 128 Mio de données FTP et autant
  pour SMB, 4 096 sessions et 1 024 flux de données FTP suivis, 64 Mio de transcriptions Telnet en cours.
  Les bornes globales sont partagées entre les shards (ADR-023) : part fixe par shard ou compteur atomique
  commun (`netsift_analyze_core::bounds`), le second quand le trafic peut se concentrer dans un shard.
- Mesures, outillage (`./x.sh bench`) et suivis : `docs/PERFORMANCE.md`.
