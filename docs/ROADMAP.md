# Feuille de route

Chaque tâche indique sa **branche** (= nom du worktree), ses dépendances et peut être confiée
à un agent `implementer`. Les tâches d'une même « vague » sont indépendantes et se lancent
en parallèle (skill `parallel`). Seul l'orchestrateur coche les cases, sur `main`, après fusion.

Légende : `[ ]` à faire, `[~]` en cours (branche ouverte), `[x]` fusionné dans `main`, `[-]` abandonné.

---

## Phase 0 — Amorçage (séquentiel, un seul agent)

Objectif : un squelette qui compile, se teste, se lance en local et se construit en CI.

- [x] **P0.1** `chore/toolchain` — Construire l'image (`./x.sh image`), vérifier `./x.sh cargo --version`,
      `./x.sh npm --version`, `./x.sh shell`. Corriger `docker/Dockerfile` / `x.sh` si besoin.
- [x] **P0.2** `chore/workspace` — Workspace Cargo (resolver 3, édition 2024, `[workspace.lints]` :
      `unsafe_code = "forbid"` hors desktop, `clippy::pedantic` en warn ciblé, `unwrap_used`/`expect_used`/
      `indexing_slicing`/`panic` = deny dans `netsift-dissect`), toutes les crates de `ARCHITECTURE.md`
      créées vides avec un test fumée, `exclude = [".worktrees", "fuzz"]`. `./x.sh check` vert.
- [x] **P0.3** `chore/ui-shell` — `ui/` : Vite + React + TS strict + Tailwind 4 + ESLint + Vitest + Playwright
      (version épinglée identique à `PLAYWRIGHT_VERSION` du Dockerfile). **Utiliser les versions de
      `docs/STACK_VERSIONS.md`** (combinaison testée : install + tsc + build OK). Tailwind 4 via
      `@tailwindcss/vite` + `@theme` (pas de `tailwind.config.js`). Code-splitting des vues et des graphes
      dès le départ (bundle echarts+sigma > 500 Kio sinon). AppShell + Sidebar avec toutes
      les entrées (onglets futurs inclus, désactivés), routes vides, thèmes clair/sombre, i18n en/fr,
      composants communs de base (`Card`, `Chart`, `DataTable`, `EmptyState`, `FilterBar`, `Toggle`, `Badge`).
- [x] **P0.4** `chore/dev-loop` — `netsift serve` minimal (axum, `/api/v1/health`), `./x.sh dev`
      (backend + Vite avec proxy et jeton), `./x.sh shots` avec les assertions de `UI_GUIDELINES.md`
      sur la page d'accueil. L'utilisateur peut ouvrir http://localhost:5173.
- [x] **P0.5** `chore/desktop` — `apps/desktop` Tauri 2 qui démarre l'API embarquée et affiche l'UI ;
      `./x.sh desktop` produit AppImage + .deb dans `dist/` ; icônes provisoires sobres.
- [x] **P0.6** `ci/github-actions` — Rendre `.github/workflows/ci.yml` et `release.yml` cohérents avec la
      structure réelle (chemins Tauri, cache). Vérification : pousser la branche, l'utilisateur confirme
      le statut vert dans GitHub (pas de `gh`).

Sortie de phase : `./x.sh check`, `./x.sh dev`, `./x.sh shots`, `./x.sh desktop` fonctionnent.

Suivis : voir phase 6.

---

## Phase 1 — Moteur d'ingestion

### Vague 1.A (parallèle)

- [x] **P1.1** `feat/capture-reader` — `netsift-capture` : pcap (µs/ns, 2 endianness), pcapng (SHB multiples,
      IDB multiples, EPB/SPB/PB, blocs inconnus), `.gz`, détection par magic, lecture en streaming,
      tolérance au dernier paquet tronqué. Dép. : P0.2.
- [x] **P1.2** `feat/chunk-sets` — Inventaire de dossier, regroupement, tri numérique, contrôles de continuité,
      fusion k-voies, rapport d'anomalies (`docs/CHUNKED_CAPTURES.md`). Dép. : P0.2 (interface du lecteur
      définie d'un commun accord : trait `PacketSource`, mock en attendant P1.1).
- [x] **P1.3** `feat/dissect-l2-l4` — `netsift-dissect` : Ethernet, VLAN/QinQ, Linux SLL/SLL2, raw IPv4/IPv6,
      loopback/null, **radiotap + 802.11** (trames data -> LLC/SNAP -> IP ; trames mgmt décodées en en-tête),
      IPv4/IPv6/ICMP/TCP/UDP via `etherparse`. Dép. : P0.2.
- [x] **P1.4** `feat/store-core` — `netsift-store` : catalogue, ouverture de session, migrations versionnées,
      writer par lots sur thread dédié, tables `meta`, `chunks`, `anomalies`, `timeseries`, `hosts`, `flows`.
      Dép. : P0.2.
- [x] **P1.5** `feat/fixtures` — `netsift-fixtures` : constructeur de scénarios (DNS, HTTP avec image, TLS
      ClientHello/ServerHello/certificat auto-signé, NBNS, SMB browser announce, SNMP community, FTP login),
      écrivain pcap/pcapng/gz, découpeur en chunks par taille et par durée avec les 4 conventions de nommage.
      Dép. : P0.2.

Suivis : voir phase 6.

### Vague 1.B (après 1.A)

- [x] **P1.6** `feat/flow-table` — `netsift-flow` : défragmentation IP bornée, table de flux, réassemblage TCP
      (hors ordre, retransmissions, chevauchements, bornes mémoire), expiration en temps paquet.
- [x] **P1.7** `feat/engine-pipeline` — `netsift-engine` : threads lecteur/décodeur/shards/writer, trait
      `Analyzer` **figé** (voir ARCHITECTURE), classification applicative pour `timeseries`, progression,
      annulation. CLI `netsift ingest <dossier|fichier> --out <dir>`. Test d'acceptation « fichier unique
      vs chunks = mêmes tables ».

Sortie de phase : ingestion d'un dossier de chunks synthétiques de 1 Go en CLI avec rapport.
Atteinte le 2026-11-08 : 11 chunks dumpcap de 100 Mo, 1 872 000 paquets, 192 004 flux, 0 anomalie, 6,65 s
(152 Mio/s, 20 shards sur 22 cœurs). Test d'acceptation vert : `timeseries`, `hosts` et `flows` identiques
entre fichier unique et découpages (dumpcap, tcpdump `-C`, nametimenum, formats mélangés + gz) et pour
1, 4 et 7 shards.

Suivis : voir phase 6.

---

## Phase 2 — API, application et premières vues

### Vague 2.A (parallèle)

- [x] **P2.1** `feat/api-sessions` — Routes sessions (liste, import, SSE progression, suppression), `fs/browse`,
      génération des types ts-rs, client API typé côté UI.
- [x] **P2.2** `feat/geoip` — `netsift-geo` : lecture mmdb, cache LRU, classification d'adresses ;
      `./x.sh geoip` ; attribution DB-IP dans « À propos ».
- [x] **P2.3** `feat/ui-captures` — Vue Captures : liste des sessions, import (dialogue natif desktop /
      navigateur de dossiers en dev), progression, frise des chunks et anomalies. Spec : `specs/captures.md`.

Suivis : voir phase 6.

### Vague 2.B

- [x] **P2.4** `feat/ui-overview` — Vue Overview (`specs/overview.md`) : série temporelle par protocole,
      cartes de modules avec compteurs, résumé de session.
- [x] **P2.5** `feat/desktop-integration` — Dialogue de dossier natif, jeton API, CSP, répertoire de données,
      fermeture propre pendant un import.

Sortie de phase : importer un dossier depuis l'app desktop et voir l'Overview. **À vérifier par
l'utilisateur** sur un bundle installé (liste des 11 vérifications manuelles dans l'ADR-012).

Suivis : voir phase 6.

---

## Phase 3 — Analyseurs et onglets (une branche = analyseur + API + vue + tests)

### Vague 3.A (parallèle, indépendantes) — terminée le 2026-11-08

- [x] **P3.1** `feat/dns` — DNS + mDNS + NBNS (+ LLMNR) : transactions, codes réponse, types. `specs/dns.md`.
- [x] **P3.2** `feat/http` — HTTP/1.x : transactions, en-têtes, corps bornés, décompression gzip/deflate/br,
      chunked ; vues HTTP et HTTP Headers. `specs/http.md`, `specs/http-headers.md`.
- [x] **P3.3** `feat/tls` — TLS : ClientHello/ServerHello, versions, suites, SNI, ALPN, JA3/JA4 (client),
      certificats X.509 (export DER/PEM). `specs/tls.md`.
- [x] **P3.4** `feat/connections-ports` — Agrégats de flux, ports ouverts (SYN-ACK / réponses UDP), table
      IANA des services embarquée. `specs/connections.md`, `specs/open-ports.md`.
- [x] **P3.5** `feat/smb-netbios` — Annonces NetBIOS browser (OS, types), SMB1/2 négociation, NTLMSSP
      (v1/v2 -> lignes hashcat 5500/5600). `specs/smb.md`.

Suivis : voir phase 6.

Hors vague (demande utilisateur du 2026-11-08) :

- [x] **G1** `feat/geoip-update` — Mise à jour de la base GeoIP depuis l'application (Paramètres > À
      propos) : téléchargement de la dernière DB-IP Country Lite côté Rust, sur clic uniquement, et import
      d'un fichier `.mmdb` ; validation avant remplacement atomique, rechargement à chaud. Seule exception
      à « aucun appel réseau sortant » (ADR-015).

### Vague 3.B (dépend de 3.A) — terminée le 2026-11-14

- [x] **P3.6** `feat/pictures` — Extraction d'objets HTTP (images), dédup SHA-256, miniatures Rust. Dép. P3.2.
      `specs/pictures.md`.
- [x] **P3.7** `feat/credentials` — Agrégation + émetteurs : HTTP Basic/formulaires, FTP, POP3, IMAP,
      SMTP AUTH, SNMP v1/v2c, LDAP simple bind, NTLM (depuis P3.5). Export hashcat. `specs/credentials.md`.
- [x] **P3.8** `feat/servers` — Rôles DNS / DHCP / LDAP (+ NTP, Kerberos, SMB) avec preuves. `specs/servers.md`.
- [x] **P3.9** `feat/network-map` — Graphe des communications (sigma.js), filtres protocoles, agrégation
      par pays. `specs/network.md`.

---

## Phase 4 — Durcissement et version 0.1

- [x] **P4.1** `test/fuzzing` — cibles cargo-fuzz : lecteurs pcap/pcapng, dissect L2-L4, DNS, HTTP, TLS,
      NTLMSSP, SNMP ; corpus depuis les fixtures ; 0 crash sur 30 min par cible.
- [x] **P4.2** `perf/large-sessions` — Bench 5 Go (fixtures `--big`), profilage, index SQL, cibles d'ARCHITECTURE.
      Inclut (revue P2.4) : `resample` lit une ligne par seconde et par libellé (7 jours ≈ 6 M lignes,
      plusieurs secondes) et `traffic_totals` somme toute la table à chaque `summary` -> table cumulée par
      minute/heure écrite en fin d'import + `stats.bytes` dans `meta` (prévoir la mise à niveau des sessions
      existantes) ; mesurer l'affichage Overview (< 500 ms) côté UI ; zoom Overview avec refetch serveur
      (`from_us`/`to_us`) avec le filtre global de phase 5.
- [x] **P4.3** `feat/export-pcap` — « Save PCAP » : export d'un flux, d'une plage temporelle ou de la session
      fusionnée (pcapng).
- [x] **P4.4** `feat/i18n-fr` — Traduction française complète, formats de nombres/dates localisés.
- [x] **P4.5** `chore/release-0.1` — Icônes définitives, à propos/licences tierces, tag `v0.1.0`. Préparation
      fusionnée le 2026-11-15. `v0.1.0` taguée le 2026-11-15 mais bundles Windows et macOS en échec (deux modules
      `ServerMap.tsx` / `serverMap.ts` confondus par les systèmes de fichiers insensibles à la casse ; corrigé, test
      `ui/scripts/case-collisions.test.ts`) : release `v0.1.0` publiée par l'utilisateur sans bundles (code source).
      **`v0.1.1` publiée le 2026-11-15** avec tous les bundles (AppImage, .deb, .rpm, NSIS, MSI, .dmg universel,
      `SHA256SUMS.txt`). À vérifier sur la prochaine release : la recherche de mise à jour de P4.10 depuis 0.1.1.
- [x] **P4.7** `fix/flow-id-collision` — `FlowId::derive(key, first_ts)` (`netsift-flow/src/api.rs`) donne le même
      id à deux flux successifs de même 5-tuple et même premier horodatage (flux fermé puis nouveau SYN, éviction
      LRU, capture à horodatages constants ou hostile) : `flows` fusionne les compteurs par max (octets perdus),
      `http_transactions` rejette le second flux (`UNIQUE (flow_id, seq)`), TLS l'ignore (`DO NOTHING`), SMB
      fusionne les sessions, sans erreur visible. Piste : faire entrer l'index de trame global du premier paquet,
      identique entre fichier unique et chunks (test d'équivalence) ; test synthétique : deux connexions HTTP
      même 5-tuple, ts constant. Trouvé par la revue de P4.1.
- [x] **P4.8** `perf/followups` — Reste de P4.2 (chiffres dans `docs/PERFORMANCE.md`) : affichage Overview 616 ms
      pour 500 visés (réponses ≈ 130 ms, ≈ 480 ms de rendu ECharts SVG de 13 séries ; mesurer aussi dans WebKitGTK) ;
      fin d'import de 44 s sans progression (index 19 s, DNS 11,5 s, FTS HTTP 7,7 s, réseau 2,6 s) -> phase dédiée
      dans `Progress` ; requêtes > 300 ms : `/servers` 571 ms (rang précalculé sans filtre), `/connections?category=`
      483 ms et `/open-ports?category=` 343 ms (comptes par catégorie ou total estimé), `/http/transactions?q=` 343 ms
      (régression de P4.2, 212 ms avant) ; requêtes entre 150 et 300 ms (`/connections/stats`, `/dns/stats`, `/dns/messages?q=`
      court) ; writer pendant la lecture (`tls_sessions`, `conversations`, `hosts`).
- [x] **P4.11** `feat/outbound-base` — Socle commun de P4.9 et P4.10, à fusionner avant elles (qui se font ensuite en
      parallèle) : client HTTP sortant partagé extrait de `netsift-api/src/geoip/download.rs` (HTTPS seul, redirections,
      délais et tailles bornés, `.part` puis renommage, User-Agent générique) ; réglages persistants « vérifications en
      ligne » (GeoIP, mises à jour), désactivés par défaut, lus au démarrage ; composant de bandeau de notification
      discret et masquable (UI_GUIDELINES) et son point d'insertion dans l'en-tête ; nouvel ADR (ADR-015 inchangé) qui
      crée les exceptions DB-IP (vérification sur option) et GitHub releases (vérification sur option, téléchargement
      sur clic), reprises dans `CLAUDE.md` / `ARCHITECTURE.md`. Pas de logique propre à GeoIP ni aux mises à jour.
      Fusionné le 2026-11-15 (ADR-025). Suivis : voir phase 6.
- [x] **P4.9** `feat/geoip-prompt` — Proposer la base GeoIP au démarrage. Vérification locale, sans réseau :
      date de la base installée (métadonnées mmdb `build_epoch`) comparée au mois courant ; base absente ou antérieure
      au mois -> bandeau discret « Télécharger » / « Mettre à jour » (masquable jusqu'au mois suivant), qui lance le
      téléchargement existant (ADR-015). Réglage « Vérifier en ligne au démarrage », désactivé par défaut : activé, une
      requête HEAD vers l'URL DB-IP du mois confirme la disponibilité (échec réseau silencieux, aucun bandeau d'erreur) ;
      Exception DB-IP, client HTTP, réglages et bandeau fournis par P4.11 (dépendance). Demandé par l'utilisateur le
      2026-11-15, à livrer avant la publication de 0.1.0.
      Fusionné le 2026-11-15 (ADR-026 : mois DB-IP enregistré au téléchargement dans `dbip-country-lite.month`,
      masquage du mois par le serveur quand rien de plus récent). Suivis : voir phase 6.
- [x] **P4.10** `feat/update-check` — Nouvelle version depuis les releases GitHub du dépôt. Bouton « Rechercher une
      mise à jour » dans « À propos » et réglage « Vérifier les mises à jour au démarrage », désactivé par défaut ;
      requête faite par l'API Rust (jamais la webview) vers la dernière release publiée (`releases/latest`, URL du dépôt
      fixée au build, HTTPS, tailles et redirections bornées, échec réseau silencieux au démarrage). Version plus récente
      -> bandeau discret avec le numéro et les notes (texte brut). Rien n'est téléchargé sans clic : « Télécharger »
      ouvre d'abord le dialogue natif d'enregistrement (plugin `dialog`), placé par défaut dans le dossier Téléchargements
      de l'utilisateur avec le nom de l'artefact adapté à la plateforme et au format installé (AppImage, .deb, .rpm,
      NSIS/MSI, .dmg) ; l'API Rust télécharge alors vers le chemin choisi (`.part` puis renommage), vérifie
      `SHA256SUMS.txt` (fichier supprimé si l'empreinte diffère) et affiche le chemin enregistré ; annulation du dialogue
      = aucun téléchargement. Installation manuelle par l'utilisateur (pas d'auto-installation ni de plugin updater,
      bundles non signés, ADR-011 ; confirmé par l'utilisateur). Mode web dev :
      lien en texte vers la page de la release. Exception GitHub, client HTTP, réglages et bandeau fournis par P4.11
      (dépendance) ; en parallèle de P4.9, avant la publication de 0.1.0. Demandé par l'utilisateur le 2026-11-15.
      Fusionné le 2026-11-15 (ADR-027). À vérifier sur la première release publiée après 0.1.0 : hôte réel de
      redirection des assets GitHub, détection du format installé (`bundle_type()`, AppImage/.deb/.rpm, NSIS/MSI),
      dialogue d'enregistrement et `downloadDir()` sur les trois systèmes. Suivis : voir phase 6.
- [x] **P4.12** `feat/release-title` — Titre de release : `scripts/release.sh X.Y.Z --title "..."` (message du tag
      annoté), repris par `release.yml` dans le nom de la release GitHub ; le bandeau de mise à jour affiche ce titre
      au lieu d'un extrait du changelog (notes complètes derrière « Notes de version »). Demandé par l'utilisateur
      le 2026-11-15 après la publication de 0.1.1.
      Fusionné le 2026-11-16 (ADR-028). Le job `create` de `release.yml` ne sera vérifié qu'à la prochaine release ;
      shellcheck du nouveau `scripts/ci/release-name.sh` à vérifier dans `ci.yml` (désactivée pour l'instant).
- [x] **P4.6** `ci/release-pipeline` — Releases GitHub publiées par la CI sur tag `vX.Y.Z` : notes
      générées depuis l'historique des commits (Conventional Commits), bundles Linux (AppImage, .deb, .rpm),
      Windows (NSIS .exe, MSI) et macOS (.dmg), sommes SHA-256 ; version unique (workspace, Tauri, UI)
      vérifiée contre le tag ; script de préparation de version. Avancée hors vague, à la demande.

---

## Phase 5 — Onglets suivants

Découpage validé par l'utilisateur le 2026-11-15. Captures de référence fournies le même jour (non publiées, `docs/reference/private/`) pour Documents,
FTP, Telnet, SSDP, SIP, ARP, Ethernet et WiFi (aucune pour Hosts). Chaque branche d'onglet commence par
écrire sa spec (`docs/specs/<onglet>.md`, gabarit de `docs/specs/README.md`) à partir de ces captures, en
reprenant les fonctionnalités et non le style (graphes illisibles, emoji, bulles ombrées, bouton « To Details »).
Au plus 4 agents en parallèle ; les ajouts voisins (navigation, routes, i18n, `shots.spec.ts`) se résolvent
en gardant les deux côtés.
Ajouts de l'utilisateur le 2026-11-22 : MQTT et protocoles associés (P5.15 à P5.17, sans référence) et rapports
pour lecteurs techniques et non techniques (vague 5.E). Pour une vue sans référence, la spec propose la
disposition et est soumise à l'utilisateur avant d'implémenter la vue.

### Vague 5.0 — Socle commun (séquentiel, avant les nouveaux onglets)

- [x] **P5.1** `refactor/views-harmonize` — Tâche transverse notée après la vague 3.B : composant `Endpoint`
      commun, `CopyButton` partagé (16 px, cible 32 px), helper unique de barres horizontales avec valeurs,
      format d'heure, filtres dans l'en-tête de carte, tableaux en cartes sous `md`.
      Fusionné le 2026-11-22 : `Endpoint` (4 modes, point d'extension `hostLink.ts` pour P5.12), `CopyButton` et
      `lib/clipboard.ts`, `BarList` en HTML à la place des barres ECharts (pas d'ADR : CSSOM déjà permis par
      ADR-006, règle dans `UI_GUIDELINES.md`), `Timestamp`, bande `filters` de `Card` et `SearchInput`, mode
      `cards` de `DataTable`. Suivis : voir phase 6.
- [x] **P5.2a** `feat/time-filter` — Filtre temporel global : la plage choisie dans la Vue d'ensemble s'applique à
      toutes les vues (`from_us`/`to_us` dans l'API et l'URL, refetch serveur du zoom Overview, suivi de P4.2).
      Spec `docs/specs/time-filter.md`, ADR-030. Scindée le 2026-11-22 après mesure sur le banc 5 Go, choix validés
      par l'utilisateur : socle API (`TimeRange`, `point`/`overlap`) et UI (search params conservés entre onglets,
      `useTimeRange`, registre `timeFilterViews.ts`, pastille d'en-tête), index couvrants et migrations, `/summary`
      (objet `range`, compteurs `scope`), zoom implicite de l'Overview (plage après 400 ms, série redemandée au
      serveur, Dézoomer / Plage... / Toute la session), Save PCAP prérempli, vues DNS, HTTP, HTTP Headers, TLS, SMB,
      Credentials, Pictures. Compteurs d'éléments repliés gardés à leur valeur de session avec la mention
      « session entière » dans l'en-tête de colonne sous plage. Sources non filtrée.
      Fusionné le 2026-11-22 (b03e24e) : 20 routes filtrées, aucune requête > 300 ms sur le banc 8,9 M paquets
      (pire : `/http/stats` 293 ms à 6 jours, `docs/PERFORMANCE.md`), migrations 7,2 s à la première ouverture d'une
      session existante ; garde `useRangeGuard` qui retire la plage en changeant de session. Suivis : voir phase 6.
- [x] **P5.2b** `feat/time-filter-aggregates` — Plage appliquée aux vues agrégées (Connections, Open Ports,
      Servers, Network) et à leurs compteurs de modules : tables dérivées calculées à la première requête d'une
      plage (code des étapes de fin d'import paramétré), base annexe `sessions/<id>/ranges.db` des 4 dernières
      plages. Attente simple validée par l'utilisateur (pas de 202) : exception écrite aux 300 ms pour la première
      requête d'une plage. Après P5.2a.
      Fusionné le 2026-11-22 (3eb9645) : un fichier SQLite par plage (`sessions/<id>/ranges/`, publié par renommage,
      LRU 4, empreinte migrations + étapes + stats), construit par une lecture des flux actifs agrégée en Rust par
      passes (mémoire bornée, pic 223 Mio à 6 jours), une construction par plage et 2 au plus, annulée quand le
      client part ; `/summary` n'attend plus (compteurs agrégés `pending`, route `/modules` à part, demandée par
      l'utilisateur) ; test d'équivalence des 17 tables sur sessions importées. Banc au repos : première requête
      0,6 s (1 h), 2,4 s (24 h), 11 s (6 jours), suivantes < 130 ms. Suivis : voir phase 6.

### Vague 5.A — Couche 2 et protocoles simples (parallèle, après 5.0)

- [x] **P5.3** `feat/arp` — Référence `private/arp.png`. Requêtes, réponses, ARP gratuits (compteurs et filtres),
      table IP <-> MAC dans le temps, conflits (une IP pour plusieurs MAC) et signes d'usurpation expliqués ;
      graphe lisible (réutiliser sigma de Network) ou tableau.
      Fusionné le 2026-11-22 (a4997d3) : types request/reply/gratuitous/probe/other, réponses non sollicitées (fenêtre
      10 s, état borné avec hystérésis, tout l'ARP au shard 0, test d'équivalence chunks et 1/4/7 shards), table
      `arp_bindings` en upsert commutatif, conflits et signes calculés à la lecture et expliqués, tableaux plutôt
      que graphe, plage ADR-030. Suivis : voir phase 6.
- [x] **P5.4** `feat/ethernet` — Référence `private/ethernet.png`. Adresses MAC, constructeur d'après l'OUI (registre
      IEEE, licence et mode de mise à jour à vérifier, pas de fichier GPL), broadcast/multicast, VLAN, EtherTypes,
      volumes ; paires source -> cibles. Barres des constructeurs à la place des bulles.
      Fusionné le 2026-11-22 (94ece65, ADR-031) : listes publiques IEEE RA (MA-L, MA-M, MA-S, IAB) en TSV commité
      (59 099 entrées, 1,8 Mo, `scripts/gen-ieee-oui.py`, mise à jour manuelle), constructeur résolu à l'import ;
      agrégats par adresse, paire, EtherType et pile VLAN en deltas additifs (16 plus petites valeurs dans un ordre
      total, test d'équivalence chunks et shards) ; plage ADR-030 par chevauchement, trames et octets de session.
      **À faire par l'utilisateur avant la prochaine release** : lire la page de conditions de l'IEEE RA (citée de
      seconde main via le paquet Debian `ieee-data`, page bloquée pour un client automatique). Suivis : voir phase 6.
- [x] **P5.5** `feat/ssdp` — Référence `private/ssdp.png`. Messages NOTIFY / M-SEARCH / réponses, appareils UPnP (USN,
      types NT/ST, `SERVER`, `LOCATION`), émetteurs ; message brut dépliable. Le graphe de la référence est
      illisible : tableau groupé par appareil, graphe facultatif borné.
      Fusionné le 2026-11-22 (3727d68) : parseur borné (8 Kio, 64 en-têtes, champs 512 o, brut 2 Kio nettoyé) dans la
      cible de fuzz `udp_services`, appareils repliés par (uuid, adresse) sans les M-SEARCH, plage ADR-030 (messages
      ponctuels, appareils par chevauchement avec mention « session entière »), < 200 ms sur 500 000 messages,
      pas de graphe. Suivis : voir phase 6.
- [x] **P5.20** `refactor/view-shared-parts` — Suivis transverses de la vague 5.A, avant les onglets SIP, FTP et
      Telnet : composant commun d'en-tête de colonne repliée sous plage (en-tête court + ligne « Session entière »)
      appliqué à SMB, ARP, Ethernet, SSDP et aux autres usages ; `ExpandableList`, `FilterChip` et `useDebounced`
      (deux copies) remontés dans `ui/src/components/` ; `MacAddress` partagé entre ARP et Ethernet.
      Fusionné le 2026-11-23 (74f3d92) : `WholeSessionHeader` / `WholeSessionLine` (variante `inline`) /
      `wholeSessionHeader()` pour `DataTable`, `ExpandableList` (identifiants de détail par index, clés texte
      permises), `FilterChip`, `lib/useDebounced`, `MacAddress` / `MacText` (i18n `macAddress.*`) ; compteurs
      Ethernet à 112 px sous plage. Suivis : voir phase 6.
- [x] **P5.6** `feat/sip` — Référence `private/sip.png`. Méthodes (graphe), dialogues et appels (INVITE -> BYE, durée,
      statut), REGISTER, user-agents (scanners comme `friendly-scanner`), messages bruts dépliables, flux RTP
      associés sans lecture audio, identifiants SIP Digest vers Credentials.
      Fusionné le 2026-11-23 (44e5982) : parseur SIP/SDP borné (cible `udp_services`), UDP et TCP 5060 (découpage par
      `Content-Length`, lots de 64 messages), étape de fin d'import `sip` (dialogues par Call-ID dans un ordre total,
      états, durées, étapes datées) et jointure des médias aux flux UDP qui chevauchent l'offre (linéaire : table
      d'extrémités, sommes préfixes ; appel vu en cours de route couvert), scanners par user-agent, test
      d'équivalence chunks et 1/4/7 shards ; en-têtes d'authentification et mots de passe d'URI masqués dans le
      brut avant stockage ; identifiants Digest en `sip-digest` `metadata-only` (sans nonce ni réponse).
      Pas de ligne hashcat pour SIP Digest (décision utilisateur du 2026-11-23).
      Suivis : voir phase 6.
- [x] **P5.7** `feat/compressed-captures` — Lecture `.zst` et `.lz4` (`netsift-capture`), comme `.gz` ; en
      parallèle de n'importe quelle vague.
      Fusionné le 2026-11-22 (ADR-029 : `ruzstd`, blocs `lz4_flex` et couche frame LZ4 écrite d'après la spec,
      fenêtre zstd bornée à 32 Mio, détection par magic). Suivis : voir phase 6.

### Vague 5.B — Protocoles à flux et fichiers (parallèle, après 5.A)

- [x] **P5.8** `feat/ftp` — Référence `private/ftp.png`. Sessions de contrôle en transcription (commandes, réponses,
      arguments mis en évidence, `PASS` masqué par défaut comme dans Credentials), canal de données associé
      (PORT/PASV/EPRT/EPSV), fichiers transférés extraits dans `objects` (taille, sens, nom).
      Fusionné le 2026-11-23 (555b1a4, ADR-032) : contrôle et canal de données appariés par l'analyseur sans routage
      spécial (`shard_hash` ignore les ports, même paire d'adresses exigée, attentes expirées à 60 s), FXP et hôte
      tiers jamais associés, test d'équivalence chunks et 1/4/7 shards ; transcription bornée, `PASS`/`ACCT` secrets
      (aussi ligne non reconnue après 331/332) ; fichiers complets dans `objects` (`objects.source`, budget 128 Mio
      partagé), visibles dans Pictures ; `/objects` sous plage plus rapide qu'avant (`IN (… UNION ALL …)`).
      Suivis : voir phase 6.
- [x] **P5.9** `feat/telnet` — Référence `private/telnet.png`. Sessions en transcription (négociation d'options retirée,
      échos fusionnés, bornée), identifiants login/password vers Credentials (masqués).
      Fusionné le 2026-11-23 (3043b07) : décodeur IAC incrémental borné (cible de fuzz `telnet`), transcription
      bornée (64 Kio, 2 000 lignes, budget de 32 Mio par shard imputé au maximum atteint), échos fusionnés,
      identifiants par invite (en, fr, de, es, pt, nl) et par saisie sans écho sous `WILL ECHO` jugée sur la réponse
      du serveur ; mot de passe jamais dans le texte stocké (colonne `secrets`, recomposé par le détail seul), y
      compris après un trou de réassemblage. Suivis : voir phase 6.
- [x] **P5.10** `feat/wifi` — **Reprise le 2026-12-09, périmètre réduit**. Abandonnée le 2026-12-02 (garde-fou
      Opus sur la partie handshakes WPA / hc22000) ; reprise tentée avec un agent **Sonnet** le 2026-12-09, mais les
      garde-fous « cyber » de Sonnet 5.5 l'ont aussi arrêtée (`[cyber]`, AUP) — ces garde-fous jugent le contenu, pas
      la formulation, et couvrent la conversation de l'orchestrateur. **Décision utilisateur du 2026-12-09** : on
      implémente seulement les **4 sous-onglets d'inventaire 802.11** (Access Points, Broadcast, Client To Client,
      Probe Requests) ; le sous-onglet **WPA Handshakes et l'export hc22000 sont retirés du périmètre** (ni EAPOL, ni
      nonce, ni MIC, ni PMKID, ni export de clé). Même nature que les onglets ARP/Ethernet/SSDP. Spec réécrite :
      `docs/specs/wifi.md`. Dissection : seulement le corps des trames de gestion (SSID, canal, chiffrement annoncé).
      Références `private/wifi-2`..`wifi-5-*.png`, OUI de P5.4, décodage 802.11/radiotap existant
      (`netsift_dissect::wifi`). Entrée désactivée de la barre latérale à activer. Note : si le Cyber Verification
      Program / Defense Access est obtenu plus tard, le sous-onglet handshakes pourra être ajouté (suivi hors P5.10).
      Fusionnée le 2026-12-19 (migration 1700 ; trames à FCS invalide ou en-tête tronqué ignorées). Suivis : SSID tronqué
      à 768 px alors qu'il reste de la place ; liste de chiffrement sans libellé visible à 375 px (« All ») ; libellé
      « Destination » décalé de 5 px à 375 px (Client to client) ; barre d'onglets dont la largeur varie de 3 px selon
      l'onglet actif (composant `Tabs` commun).
- [x] **P5.15a** `feat/mqtt` — Sans référence ; spec `specs/mqtt.md` validée le 2026-11-23 avec les recommandations
      de ses questions ouvertes (extrait de 512 octets, 10 000 paquets stockés par connexion, broker public d'après la
      catégorie d'adresse, seuil de 5 refus, `mqtt` pour TCP 1883). MQTT 3.1, 3.1.1 et 5.0 sur TCP (1883 et détection
      heuristique sur tout port, CONNECT valide en premier paquet) : CONNECT (client id, version, keepalive, clean
      session, will), CONNACK (codes de retour, raisons 5.0), identifiants `username`/`password` vers Credentials
      (masqués), SUBSCRIBE/UNSUBSCRIBE (filtres, QoS), PUBLISH (topic, QoS, retain, dup, taille, extrait de charge utile
      borné et affiché en texte/hexa échappé), PING, DISCONNECT ; clients, brokers, arbre des topics avec volumes,
      signalements (connexions sans authentification, brokers publics...). Migrations 1600-1699. Spec : OASIS MQTT 3.1.1
      et 5.0.
      Fusionné le 2026-11-23 (42a9576) : parseur `netsift_dissect::mqtt` (préfixe de 64 Kio, propriétés 5.0), moteur de
      connexion indépendant du transport (point d'entrée de P5.15b), détection 1883 / CONNECT strict ailleurs / prise en
      cours sur 1883, accusés rattachés, alias par sens, 10 000 paquets stockés par connexion ; budgets de tampons
      (64 Mio), d'état (128 Mio, part fixe de 1,4 Kio par connexion) et de sonde (32 Mio) répartis entre shards (ADR-023),
      refus comptés (`state_dropped`, `mqtt.connections_unfollowed`, au moins) ; mot de passe dans `mqtt_connect_secrets`
      lu par la seule route de détail ; étape `mqtt` (arbre des topics, repli au-delà d'1 M) ; vue Connexions, Clients,
      Brokers, Topics, Messages et signalements ; test d'équivalence chunks et 1/4/7 shards, cible de fuzz `mqtt`.
      Suivis : voir phase 6.
      Avis RUSTSEC-2026-0594 (`cookie` 0.18.2, tiré par tauri/wry), publié après la CI précédente, a fait échouer le job
      « Licences et avis de sécurité » de 42a9576 : corrigé par `cookie` 0.18.3 (97e6958, `fix/cookie-advisory`).
- [x] **P5.21** `refactor/api-split` — Demande de l'utilisateur le 2026-11-23 : `netsift-api` (environ 28 000 lignes
      dont 12 000 de tests, 33 modules) se compile d'un bloc sur un seul cœur et chaque worktree la recompile en entier.
      Découpage en crates : `netsift-api-core` (erreurs, extracteurs, authentification, garde, plages et filtre temporel,
      pagination, DTO communs), `netsift-api-online` (outbound, mises à jour, GeoIP, réglages, vérifications en ligne),
      crates de vues par groupe d'onglets, `netsift-api` réduite à l'assemblage du routeur, aux sessions, imports et
      exports ; aides de test partagées dans une crate de support (dev-dependency). Objectif aussi : qu'un nouvel onglet
      n'édite que sa crate de vues, plus une ligne dans l'assemblage du routeur (pas de liste centrale à modifier ailleurs). Mesure `cargo build --timings` et
      durée de `./x.sh check` avant/après dans `docs/PERFORMANCE.md`, ADR pour les règles de dépendances
      (`docs/ARCHITECTURE.md`), types ts-rs inchangés, aucune route modifiée. Après P5.15a, avant P5.22.
      Fusionné le 2026-11-30 (41edd18, ADR-033) : `netsift-api-core` (erreurs, extracteurs, jeton, garde, plages,
      `AppState`, `app()` qui pose les couches), `netsift-api-online` (seule à tirer reqwest et rustls), crates de vues
      `local`, `web`, `files`, `messaging`, `traffic`, `netsift-api` réduite à l'assemblage, aux sessions, imports et
      exports, `netsift-api-testkit` ; mêmes 100 routes et mêmes couches, 223 types ts-rs identiques, 276 tests
      déplacés sans perte, `export_bindings` sur tout le workspace. Après modification d'une vue (`docs/perf/build.md`) :
      lib de l'API 5,6 -> 1,8 s, tests de la vue 9,1 -> 1,9 s, `./x.sh check` 274 -> 196 s.
      Suivis : voir phase 6.
      Avis RUSTSEC-2026-0596 (`etherparse` 0.21.0, itération des extensions IPv6 d'un paquet lu en mode « lax »),
      publié après la CI précédente, a fait échouer le job « Licences et avis de sécurité » de 41edd18 : NetSift n'est pas
      touché (extensions parcourues par `netsift-dissect/src/ipext.rs`), corrigé par `etherparse` 0.21.1 dans les deux
      lockfiles (842096a, `fix/etherparse-advisory`).
- [x] **P5.22** `refactor/store-split` — Demande de l'utilisateur le 2026-11-23, après P5.21 : même découpage pour
      `netsift-store` (environ 28 000 lignes dont 9 000 de tests ; toute modification recompile aussi l'API). Socle
      (connexion, pragmas, migrations et plages de `schema.rs`, writer par lots, `meta`, étapes de fin d'import, plages
      ADR-030, keyset) dans une crate, requêtes et étapes de fin d'import par groupe d'onglets dans des crates alignées
      sur les groupes de vues de P5.21 (une crate de vues de l'API ne dépend que du socle et de son groupe du store).
      Schéma, migrations et contenu des sessions inchangés (une session existante s'ouvre à l'identique), test
      d'équivalence d'import inchangé. Mesure avant/après dans `docs/PERFORMANCE.md`, ADR et `docs/ARCHITECTURE.md`
      mis à jour. Avant P5.15b, P5.16 et P5.17.
      Fusionné le 2026-12-03 (c25f54b, ADR-036) : `netsift-store-core` (connexion, `Session`, catalogue, toutes les
      migrations et leur découverte, writer générique, étapes de fin d'import, plages, keyset), crates
      `netsift-store-{local,web,files,messaging,traffic}` (tables, requêtes et étapes de leurs onglets), `netsift-store`
      réduite à l'assemblage (réexports une ligne par module, `store_records!`, `SESSION_FINALIZERS`, `ASSEMBLY`). Schéma,
      migrations, étapes et `StoreRecord` identiques, aucun test perdu. Les index secondaires d'un import sont supprimés au
      démarrage du writer (testé). Après modification d'une requête d'ARP : 6 crates recompilées au lieu de 10,
      `./x.sh check` 492 -> 337 s sous charge.
      Suivis : voir phase 6.
- [x] **P5.23** `refactor/analyze-split` — Demande de l'utilisateur le 2026-11-23 : même découpage pour
      `netsift-analyze` (environ 23 000 lignes dont 5 500 de tests). Socle (trait `Analyzer`, `PacketCtx`/`StreamCtx`,
      bornes partagées entre shards, classification, services et ports connus, aides de test) dans une crate, analyseurs
      par groupe de protocoles dans des crates alignées sur les groupes de P5.21, `netsift-analyze` réduite au registre
      et aux réexports utilisés par `netsift-engine` et `fuzz/`. Point à trancher dans l'ADR : l'enum `Record`, dont
      chaque protocole ajoute des variantes, ne doit pas forcer la recompilation de tous les analyseurs à chaque ajout
      (types d'enregistrement par groupe, enum assemblé dans la crate du registre). Sorties identiques (snapshots
      `insta`, test d'équivalence d'import, cibles de fuzz inchangées). Mesure avant/après dans `docs/PERFORMANCE.md`.
      Périmètre disjoint de P5.21 et P5.22 (`netsift-store` ne dépend pas d'`analyze`) : peut tourner en parallèle de
      P5.21 ; avant P5.15b, P5.16 et P5.17.
      Fusionné le 2026-12-03 (56b74b1, ADR-034) : `netsift-analyze-core` (trait `Analyzer<R>`, `RecordSink<R>`, contextes,
      bornes, classification, services, `Credential` commun) et crates `netsift-analyze-{local,web,files,messaging,traffic}`
      avec un enum d'enregistrements par groupe emboîté dans `Record` (`lift` dans le registre), un `for_import` par
      réglage d'analyseur ; `netsift-analyze` réduite au registre et aux réexports (une ligne par module). Mêmes 16
      analyseurs, instantanés identiques, aucun test perdu. Après modification d'ARP (`docs/perf/build.md`, sous forte
      charge) : lib `netsift-engine` 4,9-8,0 -> 1,8 s, tests de l'analyseur 5,1 -> 1,1 s.
      Suivis : voir phase 6.
- [x] **P5.24** `refactor/parallel-friendly` — Demande de l'utilisateur le 2026-11-23 : pouvoir paralléliser les
      tâches sans conflits. Chaque vague 5.A/5.B a buté sur les mêmes listes partagées, éditées par toutes les branches :
      `ui/src/app/nav.ts` et le routeur, `ui/tests/visual/shots.spec.ts` (985 lignes), `ui/src/i18n/` (`en.ts`, `fr.ts`,
      `credentials.ts`), `crates/netsift-cli/src/demo.rs`, `crates/netsift-engine/tests/ingest.rs`,
      `fuzz/examples/gen_corpus.rs`, la table des plages de `crates/netsift-store/src/schema.rs`, les `mod` de `lib.rs`,
      `docs/PERFORMANCE.md`, `docs/FUZZING.md`, `docs/specs/README.md`. Règle visée : ajouter un onglet ou un protocole
      = ajouter des fichiers, plus au plus une ligne triée dans une liste d'assemblage. Moyens : un fichier de captures
      par vue (`ui/tests/visual/views/<vue>.spec.ts`, aides communes à part), un module de démo et un fichier de test
      d'équivalence par protocole, graines de fuzz par protocole, entrées de navigation et dictionnaires i18n par vue
      collectés au même endroit, mesures de performance et notes de fuzzing par protocole (`docs/perf/<proto>.md` ou
      sections dans les specs). Comportement, captures, chaînes et tests inchangés (mêmes vues capturées, mêmes
      assertions). `docs/GIT_WORKFLOW.md` et le skill `parallel` mis à jour (liste des points d'assemblage restants et
      façon de les résoudre). Périmètre surtout UI, tests et docs : parallèle de P5.21 et P5.23 ; les fichiers Rust
      partagés avec elles (`lib.rs`, `schema.rs`) sont touchés par la branche fusionnée en second.
      Fusionné le 2026-11-30 (bb6a153, ADR-035) : migrations découvertes depuis leurs fichiers par `build.rs` (mêmes
      versions, noms et ordre, toujours `include_str!`, fichiers cachés ignorés), une vue = un dossier avec son
      manifeste (`<id>.view.ts` : navigation, chargement, `timeRange`) et son dictionnaire `<id>.i18n.ts`, captures par
      vue (`ui/tests/visual/views/`, mêmes 75 captures), démo, tests d'équivalence d'import et graines de fuzz par
      protocole, mesures dans `docs/perf/<sujet>.md` ; points d'assemblage restants listés dans `docs/GIT_WORKFLOW.md`.
      Suivis : voir phase 6.
- [x] **P5.15b** `feat/mqtt-ws-tls` — Après P5.15a, en parallèle de P5.16 et P5.17. MQTT sur WebSocket (Upgrade HTTP,
      sous-protocole `mqtt`, trames WebSocket RFC 6455 démasquées dans l'analyseur HTTP existant et confiées au moteur
      MQTT, ADR à écrire ; `permessage-deflate` en métadonnées seulement). MQTT sur TLS (8883) : pas de déchiffrement,
      sessions TLS du port ou d'ALPN `mqtt` reprises de l'onglet TLS (SNI, JA3/JA4, certificat) et listées dans le
      sous-onglet « Chiffré ». `specs/mqtt.md`.
      Fusionné le 2026-12-06 (3df949d, ADR-044) : l'analyseur `mqtt` lit lui-même l'Upgrade WebSocket de toute connexion
      dont le client commence par `GET ` (décodeur RFC 6455 `netsift_dissect::websocket`, démasquage par morceaux, têtes
      et détection bornées, `permessage-deflate` en métadonnées, perte = arrêt du sens), transport et chemin affichés
      dans MQTT ; MQTT chiffré (8883, ALPN `mqtt`/`x-amzn-mqtt-ca`) par index partiel `tls_sessions_mqtt` (migration 1601),
      sous-onglet « Chiffré » et 7e carte ; lien vers IBM MQ ; cible de fuzz `websocket`. Limites : pas de resynchronisation
      des trames après une perte, HTTP/2 et WebSocket chiffré non reconnus.

Après P5.15a (MQTT-SN en sous-onglet de MQTT, IBM MQ en onglet séparé, en parallèle l'une de l'autre et de P5.15b) :

- [x] **P5.16** `feat/mqtt-sn` — MQTT-SN 1.2 sur UDP (1883/1884, détection heuristique) dans l'onglet MQTT :
      CONNECT, REGISTER (topic id -> nom, table par client), PUBLISH par topic id résolu, topics prédéfinis et courts,
      SEARCHGW/GWINFO/ADVERTISE (passerelles), mode veille. Spec : MQTT-SN v1.2 (publication OASIS / IBM).
      Phase 1 fusionnée le 2026-12-03 (8c08611) : spec `specs/mqtt-sn.md` (décisions retenues : sous-onglet à sections,
      fins de session résolues à la fin de l'import pour un résultat identique quel que soit le nombre de shards, ADR-038
      réservé), parseur `netsift_dissect::mqtt_sn`, fixtures, cible de fuzz. Reste la phase 2 (analyseur, store, API, vue).
      Phase 2 fusionnée le 2026-12-06 (44ed0c8, ADR-038) : analyseur `mqtt_sn` (sessions gardées par shard au-delà du
      flux UDP, index par client, échéances et fenêtre d'héritage d'une heure en temps paquet, entrées héritées non
      recopiées), migration 1800 et étape `mqttsn` (fins résolues contre la fin de capture, rejouable après un ajout),
      routes `/mqtt/sn/...`, sous-onglet MQTT-SN à cinq sections, démo, équivalence 1/4/7 shards (réveil, borne d'une
      heure, candidates concurrentes), fuzz. `MODULE_EXTRAS` unifie les comptes additionnels de MQTT-SN et IBM MQ.
      Suivis : voir phase 6.
- [x] **P5.17** `feat/ibm-mq` — MQSeries / IBM MQ (TCP 1414 et détection sur l'en-tête `TSH`) : canaux, gestionnaire
      de files, files, utilisateur annoncé (vers Credentials s'il est présent), opérations (CONNECT, OPEN, PUT, GET),
      tailles de messages, version et plateforme. Risque : pas de RFC, format documenté seulement en partie par IBM
      (structures MQMD, MQOD, TSH, ID) ; aucun portage du dissecteur GPL de Wireshark. La branche commence par
      vérifier la documentation publique disponible et réduit le périmètre en conséquence (l'écrire dans la spec).
      Phase 1 fusionnée le 2026-12-03 (40895aa) : revue de la documentation publique (IBM, modules Metasploit BSD-3 lus
      comme description de format, aucun code GPL), spec `specs/ibm-mq.md` avec hypothèses non publiées, parseur
      `netsift_dissect::ibm_mq` (TSH/TSHM, ID, UID, appels MQI, MQOD/MQMD/MQPMO/MQGMO), fixtures, cible de fuzz ; ADR-037
      réservé (provenance des formats sans RFC). Reste la phase 2. Validation sur une capture réelle recommandée.
      Phase 2 fusionnée le 2026-12-06 (0d278ed, ADR-037) : analyseur `ibm_mq` (groupe messaging : détection 1414 ou donnée
      initiale stricte, segments bornés avec resynchronisation, appariement par conversation, descripteurs, messages
      continués, identifiants masqués, libellés et canal SNI calculés à l'import), migrations 1900/1901 (`mq_*`,
      `tls_sessions.mq_channel`), 9 routes, vue « IBM MQ » (décodage partiel, 5 sous-onglets dont Chiffré), démo,
      équivalence 1/4/7 shards, fuzz. Suivis : voir phase 6.

### Vague 5.C — Vues d'agrégation (après 5.A et 5.B)

- [x] **P5.11** `feat/documents` — Référence `private/documents.png`. Objets hors images (PDF, Office, archives,
      exécutables) venus d'HTTP, SMB et FTP : liste avec type, taille, origine, empreinte ; téléchargement
      seulement, jamais rendus dans la webview (ADR-016).
      Fusionné le 2026-12-06 (225f3a6, ADR-039) : HTTP retient aussi les PDF, RTF, ZIP, OLE, archives et exécutables
      (PE vérifié jusqu'à `PE\0\0`) avec le budget des images ; classement à la fin de l'import (étape `objects` v2, par
      lots, lectures bornées sans décompression : format, catégorie, nom trompeur), migration 2000 ; vue Documents
      (filtres, statistiques, détail, téléchargement en pièce jointe seulement, `.bin` ajouté aux exécutables, HTML, SVG,
      XML et Office à macros) ; démo et fixtures. SMB non couvert : tâche P5.25.
      Suivis : voir phase 6.
- [x] **P5.25** `feat/smb-files` — Noté par P5.11 le 2026-12-06 : extraction des fichiers transférés par SMB2/3
      (CREATE, READ, WRITE, CLOSE, recollage par identifiant de fichier, bornes de réassemblage et budget des objets
      ADR-016/ADR-023) vers la table `objects` (`source = 'smb'`), visibles dans Pictures et Documents. SMB1 hors périmètre
      sauf avis contraire. Après P5.11.
      Fusionné le 2026-12-06 (972f482, ADR-042) : parseurs SMB2 (`netsift_dissect::smb2`), analyseur qui suit
      TREE_CONNECT, CREATE, READ, WRITE, SET_INFO et CLOSE (PDU lues en flux au-delà de 64 Kio, recalage en place,
      requêtes composées, STATUS_PENDING), recollage par fichier et par sens (dernière écriture retenue, première
      lecture), fichier stocké seulement si `[0, taille)` est couvert, tubes nommés ignorés ; migration 2300
      (`smb_files`, `smb_sessions.encrypted`), origine SMB dans Documents et Pictures, sessions SMB3 chiffrées signalées.
      Bornes : 64 Mio par objet, 128 Mio partagés (capacité débitée), 4 096 fichiers ouverts. Hors périmètre : SMB1,
      SMB 3.1.1 compressé, multicanal.
- [x] **P5.12** `feat/hosts` — Sans référence. Fiche par hôte agrégeant tout (noms, MAC et constructeur, pays,
      flux, DNS, services, identifiants, fichiers) ; le composant `Endpoint` ouvre la fiche partout.
      Fusionné le 2026-12-06 (7618bfc, ADR-043) : liste des hôtes (recherche, catégorie, pays, tris) et fiche
      `/hosts/{ip}` en 8 sections repliables, chacune servie par la crate de vues du groupe qui possède ses tables
      (modules `host_<groupe>` du store) ; `HostLinkContext` posé une fois, adresses en texte dans les éléments
      interactifs (`NoHostLink`, filet automatique) ; migration 2400 (index couvrants des flux par adresse à la place de
      `flows_src_ip`/`flows_dst_ip`, index client HTTP, TLS et DNS, `INDEXED BY` vérifié avec repli). Suivis : voir
      phase 6.

### Vague 5.D — Moteur (indépendante des onglets)

- [x] **P5.13** `feat/append-chunks` — Ajout de chunks à une session existante : l'index de trame et donc les
      FlowId reprennent où ils s'étaient arrêtés (ADR-022), étapes de fin d'import rejouées (ADR-014, ADR-023).
      Fusionné le 2026-12-06 (055d16e, ADR-040) : `POST /sessions/{id}/append`, `netsift ingest --append`, action « Ajouter
      des chunks » de la vue Captures ; sessions `ready` ou `incomplete` seulement, chunks déjà présents ignorés, refus 409
      avant écriture des données (`earlier`, `overlap`, `modified`, `linktype`, `nothing-new`, `not-appendable`) ; trames
      et FlowId reprennent après `meta.import.next_frame` (plancher reconstruit après plantage) ; flux à cheval scindés
      en deux, anomalies de jonction comme un import unique ; toutes les étapes rejouées, bases de plages supprimées,
      compteurs additifs cumulés ; drapeau `import.append_running` qui empêche une ouverture concurrente de lancer les
      étapes, comparaison sur l'entrée du catalogue lue. Équivalence « A puis B » / « A+B » testée table par table.
      Suivis : voir phase 6.
- [x] **P5.14** `feat/watch-folder` — Surveillance d'un dossier en direct, après P5.13.
      Fusionné le 2026-12-06 (8cf3097, ADR-041) : sondage du dossier toutes les 5 s (sans notification système, borné à
      100 000 entrées), les deux fichiers de capture les plus récents (par date et par nom) jamais lus, un fichier lu
      seulement après deux listings identiques, ajouts regroupés au plus une fois par intervalle (60 s par défaut) par la
      mécanique d'ADR-040 ; `POST`/`DELETE /sessions/{id}/watch`, option `watch` de l'import, `netsift watch`, carte
      « Surveillance de dossiers » de la vue Captures, confirmation de fermeture du desktop ; arrêt sur erreur visible,
      aucune persistance au redémarrage. Limites : dernier chunk d'une capture terminée à ajouter à la main, noms
      réutilisés (`tcpdump -C -W`) et compression après rotation non gérés.

### Vague 5.E — Rapports (après 5.C)

- [x] **P5.18** `feat/reports` — Deux rapports générés depuis une session (ou une plage temporelle, filtre de P5.2),
      en `en` ou `fr`, écrits dans `<données>/exports/` par un job comme Save PCAP (progression, annulation), aussi par
      la CLI (`netsift report`) :
      **synthèse non technique** (1 à 2 pages : période, volume, ce qui a été observé, risques classés en langage
      clair, recommandations) et **rapport technique** (sources et intégrité des chunks, anomalies, hôtes, flux et
      serveurs principaux, DNS, HTTP, TLS, SMB, MQTT et autres onglets analysés, indicateurs IP/domaines/empreintes,
      identifiants masqués par défaut, annexes). Constats de risque issus de règles explicites et testées
      (identifiants en clair, TLS obsolète, scanners, ports inhabituels, brokers sans authentification...), chacun
      relié à ses preuves (n° de trame, flux). Format HTML autonome : aucune ressource externe ni script, CSP `meta`
      restrictive, tout contenu de capture échappé, graphiques SVG générés côté Rust, mise en page imprimable ; jamais
      rendu dans la webview (ouvert par `opener` comme les exports). Section « Rapports » dans l'UI (choix du rapport,
      de la langue, des sections, option « afficher les identifiants » explicite). ADR pour le modèle de rapport.
      Fusionné le 2026-12-06 (aeea985, ADR-045) : crate `netsift-report` en trois étages (modèle borné et sérialisable,
      document neutre traduit en/fr, rendu HTML avec CSP par hash de la feuille de style, SVG générés en Rust, impression
      A4), 14 règles de risque testées et reliées à leurs preuves, synthèse de 2 pages et rapport technique ; jobs
      `POST /sessions/{id}/reports` (2 simultanés, annulation avec `sqlite3_interrupt`, refus en lecture seule),
      `netsift report`, vue « Rapports ». 5 s et 16 Mio pour le rapport technique d'une session de 5 Go. Suivis : voir
      phase 6.
- [x] **P5.19** `feat/reports-pdf` — PDF natif des deux rapports, généré côté Rust depuis le même modèle que P5.18
      (crate pure Rust à licence permissive à choisir et justifier dans un ADR : polices embarquées, tableaux,
      graphiques vectoriels, taille du binaire). Après P5.18.
      Fusionné le 2026-12-06 (8553136, ADR-046), publié dans v0.4.0 : krilla sans ses fonctions par défaut, polices
      IBM Plex Sans et Mono embarquées (SIL OFL 1.1, environ 590 Kio, listées dans les licences tierces), texte glyphe
      par glyphe (caractère absent des polices écrit `[U+XXXX]`), mise en page A4 propre au PDF (tableaux sur plusieurs
      pages, en-têtes répétés, sommaire et « Page n sur N ») ; choix HTML ou PDF dans la vue Rapports et `netsift report`.
      Rendu PDF 5 à 32 ms en plus de la collecte, 26 à 85 Kio (`docs/perf/reports.md`).

Ordre suggéré : 5.0, puis 5.A (+ P5.7), puis 5.B (FTP, Telnet, WiFi, MQTT, puis MQTT-SN et IBM MQ), puis 5.C,
puis 5.E (rapports), puis P5.13 et P5.14.

---

## Phase 6 — Suivis et consolidation

Découpage validé par l'utilisateur le 2026-12-09, à partir de l'inventaire des « Suivis » des phases 0 à 5 (environ
150 notes de revue). Aucune nouvelle vue : robustesse, outillage, performance, compléments des onglets existants et
finition de l'UI. Au plus 4 agents en parallèle (2 pour la vague 6.B, dont les mesures se gênent).
Release 0.5.0 après 6.A et 6.C ; 6.B et 6.D peuvent sortir dans une 0.5.x.

Constats vérifiés dans le code le 2026-12-09 (encore ouverts) : `./x.sh check` ne bloque pas sur un avis de sécurité
(`cargo deny check || true`) alors que la CI bloque ; rapports sans fichiers SMB ni MQTT chiffré ; brokers MQTT absents
de Servers et Open Ports ; `exports/` jamais purgé ; pas de traitement commun des caractères bidi et invisibles dans
l'UI (seuls SSDP, `SecretValue` et quelques vues) ; `x.ps1` sans `clean` ; pas de test de collision des vues et des
clés i18n. Déjà réglés : entrée WiFi retirée de la barre latérale, `[bans]` de reqwest dans `deny.toml`, filtre d'hôte
de Credentials, phase `finalizing` de la progression.

À faire par l'utilisateur (aucun agent ne le peut) : les 11 vérifications manuelles d'ADR-012 sur un bundle installé,
plus le téléchargement DER/PEM de TLS, « Ouvrir le dossier » des exports et le téléchargement d'une mise à jour sur
les trois systèmes ; lire les conditions de l'IEEE RA (P5.4) ; clore l'alerte Dependabot `glib` comme risque
tolérable (GTK3 de Tauri, vague 3.A). Hors périmètre sauf demande : identifiants Kerberos (hashcat 7500/18200).

### Vague 6.0 — Tri (séquentiel, avant les autres vagues)

- [x] **P6.0** `docs/followups-triage` — Vérifier dans le code chaque suivi des phases 0 à 5 (sections « Suivis »,
      « Suivis de revue », « Limites », « À vérifier ») : réglé -> retiré ; ouvert -> rattaché à une tâche de la
      phase 6 (ajouté à sa description) ou listé dans un reliquat « non planifié » en fin de phase, avec sa source
      (tâche et date). Les blocs « Suivis » des phases 0 à 5 sont ensuite remplacés par un renvoi vers la phase 6, les
      descriptions de tâches fusionnées restent intactes. Documentation seulement, aucun code. Livrable relu par
      l'orchestrateur avant de lancer 6.A.
      Fait le 2026-12-10 : 302 suivis vérifiés dans le code, 79 retirés (réglés, abandonnés par décision documentée ou
      simples informations), 99 rattachés (54 déjà dans une tâche de la phase 6 ou dans « À faire par l'utilisateur »,
      45 ajoutés aux descriptions ci-dessous), 124 non planifiés (reliquat en fin de phase). Retiré aussi de P6.3 : le
      fichier temporaire de `settings.json` a déjà un nom unique.

### Vague 6.A — Robustesse et outillage (parallèle, après 6.0)

- [x] **P6.1** `fix/invisible-chars` — Caractères bidi (U+202A-202E, U+2066-2069, U+200E/F), de largeur nulle et de
      contrôle dans tout texte venu d'une capture (HTTP, DNS, SSDP, SIP, TLS, FTP, Telnet, MQTT, IBM MQ, SMB) :
      composant ou fonction commune d'affichage côté UI qui les rend visibles (`[U+XXXX]` ou marque discrète) et
      empêche un nom ou une URL de s'afficher autrement que sa valeur, sur le modèle de `netsift-report/src/text.rs`
      (ADR-045) ; copie de la valeur brute inchangée. Recensement des vues, tests UI, captures `shots` des vues
      touchées. Inclut la copie d'URL de la visionneuse de Pictures, qui copie la valeur nettoyée au lieu de la brute
      (`PictureViewer.tsx`, P3.6, 2026-11-09).
- [x] **P6.2** `chore/gate-parity` — `./x.sh check` échoue sur un avis de sécurité comme la CI (licences et avis) et
      rafraîchit l'index pour voir les crates retirées ; `scripts/ct/*.sh` dans la liste shellcheck de la CI ; `clean`
      (et `.origin`) dans `x.ps1` ; test de collision dans `ui/src/views/registry.test.ts` (vue nommée comme une clé
      i18n hors vue, type d'identifiant déclaré par deux protocoles) ; `scripts/ct/shots.sh` qui affiche l'erreur de
      compilation au lieu de « Vue inconnue ». Aussi : durée de la partie UI du gate bornée (un Vitest s'est bloqué
      sous forte charge, vague 2.A, 2026-11-08) ; actions tierces de `ci.yml` épinglées par SHA comme dans
      `release.yml` (P4.1, 2026-11-15) ; décider si `wt.sh merge` lance `shots` (ou le test de fumée desktop) pour les
      branches qui touchent l'UI, la CI le fait et le gate local non (vague 2.B, 2026-11-08).
- [x] **P6.3** `feat/exports-housekeeping` — Liste et suppression des fichiers de `<données>/exports/` depuis l'UI
      (PCAP et rapports), purge des fichiers d'un job annulé ou en échec ; confirmation de fermeture du desktop pendant
      un export ou un rapport ; nettoyage des `.part` orphelins (téléchargements GeoIP et mises à jour, dont celui d'une
      mise à jour arrêtée entre sa création et la prise du garde, P5.21, 2026-11-30) et des `.tmp` de blobs et de
      miniatures laissés par un plantage (P3.3, 2026-11-08) ; `settings.json` lu champ par champ (un champ mal typé de
      `online` remet encore tout à défaut) ; `ExportJob.path` exposé mais inutilisé par l'UI de Save PCAP, à utiliser ou
      retirer (P4.3, 2026-11-15).
- [x] **P6.4** `test/fuzz-gaps` — Cible de fuzz du classement des documents (P5.11, sans dépendre du store depuis
      `fuzz/` : extraire la partie pure) ; fuzz de l'appariement contrôle/données FTP et des budgets (P5.8) ; campagne
      longue `capture` pour les `panic!` internes de ruzstd (P5.7), résultats dans `docs/FUZZING.md`. Aussi : tests
      des blocs LZ4 non compressés en mode chaîné et de l'erreur `content size mismatch` (P5.7, 2026-11-22) ; chemins
      « budget atteint » d'IBM MQ non testés (P5.17, 2026-12-06) ; campagnes `analyzers` et `pipeline` à prolonger
      (P4.1, 2026-11-15).
      Fusionné le 2026-12-10 (ff67ee5, ADR-049) sans les campagnes longues : l'agent a été arrêté par un garde-fou
      avant de les lancer, et l'utilisateur a choisi de fusionner l'existant. Classement pur des documents déplacé
      dans `netsift_dissect::documents` (arête `dissect` <- `store-files`), cibles `documents` et `ftp` (60 s chacune
      sans plantage à la revue), tests LZ4 chaîné et `content size mismatch`, chemins « budget atteint » d'IBM MQ.
      Campagnes longues reportées dans « Non planifié ».

### Vague 6.B — Performance (2 en parallèle au plus, après 6.A)

Préalable (orchestrateur) : fait le 2026-12-11 sur `89d9ce1` (`docs/PERFORMANCE.md`, « Mesure préalable à la
vague 6.B ») : import de 5 Go en 114,5 s ; 3 requêtes au-delà de 300 ms, toutes à 6 jours (`/dns/servers` 1 325 ms,
`/summary` 651 ms, `/objects/stats` 408 ms) ; le banc ne couvre pas MQTT, MQTT-SN, IBM MQ, SIP, SSDP, FTP, ARP,
Documents ni Hosts (chiffres de `docs/perf/<sujet>.md`, jeux dédiés). P6.6 est scindée en P6.6a et P6.6b au vu
de sa taille. Ordre : P6.5 et P6.6b en parallèle, puis P6.6a, puis P6.7.

- [x] **P6.5** `perf/messaging-ranges` — Sous une plage de la moitié de la session : `/mqtt/stats` (environ 720 ms) et
      racine de l'arbre des topics (environ 640 ms) par la base des plages (P5.2b) ; passerelles MQTT-SN (206-396 ms) ;
      gestionnaires (260-480 ms) et files (410 ms) d'IBM MQ ; `/sip/stats` linéaire (agrégats précalculés).
      Hors banc : remesurer avec la méthode des pages `docs/perf/{mqtt,mqtt-sn,ibm-mq,sip}.md` et les compléter.
- [x] **P6.6a** `perf/files-local` — Groupes `files` et `local` : `/objects/stats` à 6 jours (408 ms) et `/objects`
      (246 ms, trié par `o.id` sous plage alors que `first_ts` est celui de la plage, P5.2a, 2026-11-22) ; statistiques
      de Documents sous large plage ; index par adresse sur `objects` pour la fiche hôte (P5.12, 2026-12-06) ;
      statistiques des sessions FTP ; SSDP (`/ssdp/devices` en N+1, `/stats` sous réflexion) ; inondation de MAC
      aléatoires dans Ethernet (`count(DISTINCT)`, `q LIKE` ; le banc mixte est sous 150 ms, le pire cas forgé n'est
      pas mesuré, P5.4, 2026-11-22) ; ARP jamais mesuré sur le banc, `top_senders` environ 500 ms dans le pire cas
      forgé (P5.3, 2026-11-22).
      Fusionnée le 2026-12-19 (migration 2700, aucune requête visée au-delà de 300 ms sur le banc). Suivis : préfiltre
      `instr` des ensembles JSON d'Ethernet qui suppose un encodage identique serde_json / `json_group_array` (à commenter
      ou à tester avec une valeur à point) ; cas `total == 0` de `rare_filter` (plan seulement).
- [x] **P6.6b** `perf/web-traffic-ranges` — Groupes `web` et `traffic` sous plage : `/dns/servers` à 6 jours
      (1 325 ms, 166 ms à 24 h) ; `/summary` à 6 jours (651 ms, 200 ms à 24 h) ; `/http/stats` (286 ms à 6 jours),
      `/tls/stats`, `/dns/stats` et `/dns/pairs` (264 à 276 ms à 6 jours), `/tls/certificates` (218 ms à 24 h) ;
      coût de `RANGE_PAIRS` (paires DNS) sur un gros LAN mDNS/LLMNR (P5.2a, 2026-11-22) ; tables du graphe
      construites à la première requête Network sous plage (environ 2,4 s) et index des conversations à la demande
      (P5.2b, 2026-11-22) ; serveur à 200 000 transactions HTTP au-delà de 300 ms dans la fiche hôte (P5.12,
      2026-12-06).
- [x] **P6.7** `perf/incremental-append` — Un ajout de chunks (ADR-040) ne rejoue plus toutes les étapes de fin
      d'import sur toute la session : étapes incrémentales quand c'est possible, budget des objets qui ne repart plus
      de zéro ; équivalence « A puis B » / « A+B » conservée table par table. Après P6.5, P6.6a et P6.6b. Aussi : très courte
      fenêtre entre le dernier contrôle du drapeau `import.append_running` dans `upgrade` et le lancement des étapes ;
      pas de test moteur d'un échec avant la première écriture (P5.13, 2026-12-06). Aussi : `defer`
      (`netsift-store-core/src/deferred.rs`) garde la définition déjà notée pour un nom d'index ; une session interrompue
      par un ancien build avant son étape `indexes` puis complétée par un ajout recréerait l'ancienne définition (revue
      P6.6a, 2026-12-19, performance seulement).
      Fusionnée le 2026-12-20 (ADR-055) : ajout de 27,5 Mo à la session du banc (8,9 M paquets) de 109 s à 8,6 s.
      Suivis : étapes restées globales (servers, network, connections, ports, objects, sip, mqtt...), environ 5 s sur
      la session du banc, `network` surtout ; ids des paires DNS créées par un ajout dans l'ordre d'arrivée.

### Vague 6.C — Compléments fonctionnels (parallèle, après 6.A)

- [x] **P6.8** `feat/report-coverage` — Rapports (ADR-045, ADR-046) : fichiers SMB (P5.25), MQTT chiffré (P5.15b),
      MQTT-SN et IBM MQ, avec règles de risque testées si besoin ; aide de l'étendue qui répète « Toute la session ».
      Fusionnée le 2026-12-19. Limite notée dans la spec : extension lue dans les 16 derniers caractères du chemin,
      flux alternatifs `a.exe:flux` non vus.
- [x] **P6.9** `feat/servers-brokers` — Brokers MQTT et gestionnaires IBM MQ dans Servers (rôle et preuves, ADR-017) et
      Open Ports ; serveur DHCP pirate signalé (incohérence option 54 / adresse source, P3.8).
      Fusionnée le 2026-12-19 (ADR-053, migration 2800). Suivis : `signals_total` approximatif quand le filtre de
      catégorie écarte des lignes au-delà des 200 lues ; mesurer l'auto-jointure des réponses DHCP sur une famine DHCP
      (millions d'OFFER, `./x.sh bench`) ; au-delà de 100 signalements, une paire concurrente non listée compte deux fois.
- [x] **P6.10** `feat/watch-rotation` — Surveillance de dossier (ADR-041) : noms réutilisés (`tcpdump -C -W`),
      compression après rotation, action « Terminer la surveillance » qui ajoute les derniers chunks fermés.
      Fusionnée le 2026-12-19 (ADR-054, trois tours de revue sur la protection du fichier en cours d'écriture). Suivis :
      conseil `tcpdump -U` dans l'aide de l'assistant (cas résiduel : surveillance démarrée quand le plus petit nom existe
      déjà et ne grossit pas) ; fichier copié daté dans le futur et nommé après la capture (`z-old.pcap`) ; fausses
      anomalies `MissingSequence` d'un `-G` sans séparateur (`cap%M`, vu comme `-C`, cosmétique) ; import simple (sans
      surveillance) d'un dossier en anneau qui a déjà rebouclé, ordonné par numéro.
- [x] **P6.11** `feat/protocol-detection` — Détection hors port connu de FTP et SIP (heuristique stricte, comme MQTT) ;
      STARTTLS (SMTP, IMAP, POP3, FTP) vu comme passage en TLS dans la session et l'onglet TLS. Aussi : les émetteurs
      d'identifiants (FTP, POP3, IMAP, SMTP, LDAP, SNMP) ne reconnaissent leur protocole que par port connu (P3.7,
      2026-11-14).
      Fusionnée le 2026-12-20 (ADR-056, migration 3100, trois tours de revue sur les bornes mémoire et CPU des flux en
      attente). Suivis : connexion prise en cours non reconnue hors port ; StartTLS de LDAP non suivi ; pas de rôle
      FTP, SIP ou messagerie dans Servers ; aucune session STARTTLS dans la démo (champ hors des shots).

### Vague 6.D — Finition de l'UI (après 6.A, relue par `ui-reviewer`)

- [x] **P6.12** `fix/ui-mobile` — Défauts à 375 et 768 px relevés par les revues : défilements imbriqués, tableaux
      faits main (DNS, Open Ports, Servers, SMB, Credentials) en mode cartes de `DataTable`, frise des chunks lisible et
      trou d'un fichier manquant visible, détails qui défilent dans la liste (SSDP, SIP), placeholders et badges coupés.
      Relevés précis : tableau des conversations sans indice de défilement à 375/768 px (P3.4, 2026-11-08) ; IP/port
      tronqués dans les chemins Credentials à 768 px, placeholder de recherche TLS coupé à 375 px (P4.4, 2026-11-15) ;
      segmenté des versions TLS sur deux lignes à 375 px, cartes mobiles hautes (Conversations, Sources), règle « pas de
      tri sous `md` en mode cartes » à écrire dans `UI_GUIDELINES.md` (P5.1, 2026-11-22) ; indicateur d'import à côté
      de la pastille de plage jamais capturé à 375 px, colonne Rôles SMB étroite à 768 px (P5.2a, 2026-11-22) ;
      StatCards sur 2 colonnes à 375 px (P5.4, 2026-11-22) ; `<pre>` brut de SSDP encore en `max-h` (défilement
      imbriqué, P5.6, 2026-11-23).
      Fusionnée le 2026-12-20 : indice de défilement horizontal des tableaux, cartes compactes sans tri sous md, SMB et
      hôtes d'Open Ports sur `DataTable`, détails sans défilement imbriqué, frise des chunks à trous raccourcis et
      fichier manquant visible, contrôle automatique des placeholders dans les captures. Écartés : StatCards sur
      2 colonnes à 375 px (exception écrite) ; paires DNS, Servers et chemins Credentials restés faits main (lignes
      dépliables). Suivis : liste de cartes qui passe dans une boîte à défilement au-delà de 200 cartes sous md (perte
      de position, virtualiser contre `#main`) ; `ExpandableList` virtualisée à 768 px et plus (au-delà de 25 lignes)
      encore défilée dans son panneau.
- [x] **P6.13** `fix/ui-consistency` — Une seule forme de la mention « Session entière » (y compris Credentials et
      Open Ports) ; pastille de `Badge` visible sur une rangée dépliée ; couleurs distinctes SMB/NetBIOS et DNS/DHCP ;
      voile des dialogues visible en sombre ; « Captures » hors de l'intitulé « Session » de la barre latérale ;
      alignement des cartes de Paramètres ; libellé de `StatCard` tronqué avec infobulle. Après P6.12.
      Relevés de la revue visuelle de P5.1 (2026-11-22) : couleur des barres `BarList` sans logique entre vues ;
      bandes de filtres de Network (bascules), Pictures (deux `select`) et Servers (pas de recherche) ; légendes des
      catégories d'adresses différentes entre Connections et Network ; flèche `→` en caractère dans SMB ; IP du titre
      du panneau des flux (Connections) hors `Endpoint` ; donut SMB sans total ; couleur de `Timestamp` inégale ;
      drapeau en double dans `NodePanel` ; cellule « smb, tcp, tls » collée au bord et nom de certificat très court
      dans TLS à 1280 px. Aussi : badge « Auto-signé » coupé à 1280 px (P4.4, 2026-11-15) ; colonne Source de
      Credentials très large à 1920 px (P3.7, 2026-11-14) ; badges de méthode SIP en couleur d'accent (P5.6,
      2026-11-23) ; « Session entière » sur deux lignes dans le détail SMB de Servers à 1280 px (P5.20, 2026-11-23) et
      rognée d'un caractère dans les colonnes Paires d'Ethernet à 768 px (P5.4, 2026-11-22). Revues du 2026-12-19 :
      colonne « Last seen » de Servers hors de la plage (P6.9) ; entrée active de la barre latérale non défilée en vue
      pour les vues du bas de la liste ; « Administrées localement » au pluriel sous une seule MAC
      (`ui/src/i18n/macAddress.ts`, `ethernet.i18n.ts`) ; lignes avec badge « Local » plus hautes d'environ 4 px (P5.10).
      Fusionnée le 2026-12-20 : palette commune (familles de teintes, `rankColor`, jamais deux séries de même couleur),
      légende d'adresses partagée, forme unique « Session entière », total des donuts, recherche `q` de Servers (API) et
      dates des preuves coupées à la plage, entrée active de la barre latérale défilée en vue. Écarté : listes natives
      de Pictures (motif documenté). Suivis : pliage de casse ASCII de la recherche Servers et Hosts (`lower()` SQLite)
      et recherche sur le JSON brut des noms ; message « aucun résultat » de Servers générique ; nom de certificat
      encore court dans TLS à 1280 px ; nom et période tronqués dans Captures à 1280 px (fr) ; commentaire SMB tronqué
      sous plage ; `WholeSessionHeader` centré au-dessus de valeurs alignées ; commit 73a9ad2 qui ne compile pas seul.

### Non planifié (reliquat du tri P6.0)

Suivis encore ouverts au 2026-12-10, sans tâche de la phase 6 adaptée ou trop petits pour en justifier une ; à reprendre
à la demande ou dans une tâche voisine. Source entre parenthèses. Repris en phase 7 (2026-12-20) : chaque tâche de la
phase 7 cite les points qu'elle traite ; un point traité est retiré d'ici à la fusion de sa tâche.

Performance hors vague 6.B :

- Premier `setOption` ECharts environ 90 ms et mesures dans WebKitGTK (P4.8, 2026-11-15) ; plan Probe/Lookup choisi
  sur la catégorie seule (P4.8, 2026-11-15) ; suivis de P7.6 dans `docs/PERFORMANCE.md` (construction des 211 index,
  requêtes entre 150 et 300 ms à remesurer au repos, repliage de l'étape réseau, aperçus HTTP hors de
  `http_transactions`, écritures pendant la lecture).

Compléments d'analyse (laissés par P7.8, 2026-12-26, pistes dans les specs) :

- SIP sur WebSocket, octets RTP au compte exact (P5.6). Save PCAP : flux de même 5-tuple aux fenêtres qui se
  recouvrent exportés ensemble, fichier unique relu depuis le début (pas d'index d'offsets) (P4.3). IBM MQ :
  validation sur une capture réelle (P5.17). `expire` de la file de Save PCAP suit l'ordre de création des
  datagrammes retenus, pas leurs horodatages (rétention seulement, la borne mémoire n'en dépend pas).

UI et vues (laissés par P7.7, 2026-12-26, pistes dans les specs) :

- Raisons `read_error`/`skipped_record` envoyées en anglais par le moteur (codes stables à traduire par l'UI) (P4.4).
- `DataTable` virtualisé sans `scrollMargin` pour l'en-tête collant, redimensionnement des colonnes au clavier,
  refonte des listes virtualisées (phase 0).
- Connections : cartes choroplèthes (top 5 pays) (P3.4). Network : export PNG/SVG du graphe (P3.9).

Outillage, release et dépendances :

- Passe de dépendances avant 1.0.0 (2026-12-26, `chore/deps-update`) : versions compatibles seulement ; majeures
  laissées dans `docs/STACK_VERSIONS.md` (Rust : pcap-file 3, rusqlite 0.44, maxminddb 0.34, lz4_flex 1, tower-http
  0.7 ; UI : vite 8, TypeScript 7, react-table 9, sigma 4, lucide-react 1.x, jest-dom 8...). rustls 0.23.48 déprécie
  le fournisseur `ring` (sans échange de clés post-quantique) : `#[expect(deprecated)]` dans `outbound.rs` ; passage
  à aws-lc-rs à trancher par un ADR (licence, toolchain C sous Windows).
- Campagnes de fuzz longues (plusieurs heures par cible) : P7.9 n'a fait qu'une campagne bornée de 20 min par cible,
  sans crash (`docs/FUZZING.md`, 2026-12-20).
- Hook `.claude/hooks/guard-toolchain.sh` qui découpe la commande sans tenir compte des guillemets (commandes passées
  au conteneur, heredocs) : modification réservée à l'utilisateur (phase 0, 2026-11-07).
- `netsift-engine` et `netsift-api-files` recompilés à chaque modification d'un groupe, `ModuleRows` liste centrale
  du socle, `Assembly::CORE_ONLY` réservé aux tests (P5.22, 2026-12-03).
- Script de mois GeoIP (`scripts/lib/geoip.sh`, `grep -obaF`) testé sous Linux seulement : vérifier la ligne
  « GeoIP: mois … » des jobs macOS et Windows à la prochaine release (P7.9, 2026-12-20).
- Regroupement `-G` + `-C` : sans lecture complète des fichiers (import, surveillance), deux interfaces capturées en
  même temps et de même forme de nom sont réunies, avec une anomalie de chevauchement (P7.9, 2026-12-20).

Vérifications manuelles hors de la liste « À faire par l'utilisateur » :

- Sur un bundle : téléchargements `<a download>` de Pictures, Documents et des exports d'identifiants (P3.6,
  2026-11-09) ; téléchargement réel de la base GeoIP (G1, 2026-11-08) et réponse de DB-IP au `HEAD` (P4.9,
  2026-11-15) ; export Save PCAP de plusieurs Go, progression et annulation (P4.3, 2026-11-15).

## Phase 7 — Reliquat (tri du 2026-12-20)

Reprise de la section « Non planifié » ci-dessus, par vagues aux périmètres disjoints. Numéros réservés : ADR-057 à
ADR-062 dans l'ordre des tâches, migrations par centaine (P7.1 3200, P7.2 3300, P7.3 3400, P7.4 3500, P7.5 3600,
P7.6 3700).

### Vague 7.A — Robustesse et secrets (parallèle) — terminée le 2026-12-20

- [x] **P7.1** `fix/secret-masking` — Points « Secrets » du reliquat : chaîne de requête des URI HTTP (`?password=`)
      masquée dans `http_transactions` et son FTS (ou décision écrite de la garder), test d'absence des secrets dans
      les journaux étendu aux routes de l'API, jeton passé en nom d'utilisateur MQTT, clé Digest SIP non token et mot
      de passe d'URI coupé par une borne dans le brut, `Debug` d'IBM MQ (`Side.buf`, `Probe.data`) ; fuites Telnet
      documentées dans la spec.
      Fusionnée le 2026-12-20 (ADR-057, migration 3200) : URI, en-têtes à URI, `ws_path` et autorisateur MQTT masqués
      avant stockage par une règle partagée (`netsift_analyze_core::credential::uri`, noms par mot entier et camelCase,
      userinfo, `;`), en-têtes porteurs de clé masqués dans l'UI, test des journaux étendu aux routes, Digest et URI SIP
      malformés, `Debug` d'IBM MQ ; démo `mqtt-token` et `http-masked`. Limites écrites dans `docs/specs/http.md`.
      Suivis dans P7.5 : aperçus JSON et formulaires sans `Content-Type`, réponses OAuth, `looks_like_token` sur l'hexa.
- [x] **P7.2** `fix/session-robustness` — Points « Sessions et API » du reliquat (sauf chemins UNC) : `Stats::read`,
      `SessionGate` et schéma trop récent, Connections et Open Ports « non analysé » sur une session migrée, messages
      d'erreur des vues, identifiants de conversations après un import interrompu, `OnceLock` du dossier temporaire en
      `--read-only`, `useSessions` et `truncated`, coût de `GET /sessions?limit=1000`, borne de plage seule dans l'UI,
      objet classé sans blob reclassé ; plus blobs écrits avec `fsync` et sémaphore de décodage pris avant la lecture
      de l'original.
      Fusionnée le 2026-12-20 (migration 3300, compléments d'ADR-013 et ADR-030) : `SessionSummary.problem` et
      `SessionProblemCard` (relecture automatique pour `session-busy`), « Non analysé » pour Connections et Open Ports,
      `ErrorState` avec détails techniques repliés, identifiants négatifs stables (`absent_id`) des conversations
      absentes, borne de plage seule refusée (400), liste tronquée signalée, blobs avec `fsync`. Suivis dans P7.4
      (arrêt forcé `--read-only` pendant une construction de plage) et P7.6 (cache des résumés de sessions, 3,5 ms par
      session).
- [x] **P7.3** `fix/capture-hardening` — Points « Lecture compressée » et « Fixtures » du reliquat, lien symbolique
      suivi par l'inventaire d'un dossier, budget mémoire global des lecteurs en fusion k-voies, trous et
      chevauchements publiés pendant la lecture ; codec exposé par l'API et affiché dans Sources.
      Fusionnée le 2026-12-20 (ADR-059, migration 3400) : `ChunkInfo.codec` remplace `compressed` (rupture d'API), codec
      dans Sources et le rapport, liens confinés au dossier, budget global des lecteurs de la fusion k-voies (64 lecteurs,
      256 Mio), tailles zstd vérifiées. Suivis : espace après l'ellipse de `MiddleTruncate` (P7.7) ; pas de chunk zstd dans
      la démo et nommage `-G` + `-C` (P7.9).

### Vague 7.B — Bornes, analyse et performance (parallèle, après 7.A) — terminée le 2026-12-20

- [x] **P7.4** `fix/global-bounds` — Bornes par shard de Telnet et FTP rendues globales (ADR-023), plafond disque des
      bases de plages, points « Desktop » et « GeoIP hors Unix » du reliquat, chemins UNC Windows.
      Fusionnée le 2026-12-20 (compléments d'ADR-012, 015, 023, 030, 032, 059) : `SharedBudget`/`Lease` (Telnet 64 Mio,
      FTP 4 096 contrôles et 1 024 flux de données, double restitution détectée), plafond de 2 Gio des bases de plages
      (`--range-cache-mib`), arrêt qui attend les constructions, réparation d'un `catalog.db` corrompu depuis les dossiers
      de sessions (bascule reprise au lancement), marqueur `desktop-stopping`, empreinte GeoIP par hachage, chemins
      verbatim/UNC, périphériques et noms réservés refusés ; job CI `windows-check`. Gardé : session `importing` au-delà
      de `STOP_LIMIT` récupérée au lancement suivant. À vérifier à la main sur un bundle : dialogue de réparation du
      catalogue et second lancement pendant l'arrêt.
- [x] **P7.5** `feat/http-credentials` — Compléments HTTP (aperçu de 64 Kio, plusieurs `Content-Encoding`, compteurs
      de méthodes sous recherche, connexion prise en cours) et Credentials (formulaires JSON, HTTP Digest, SASL
      NTLM/GSS dans LDAP et SMTP, littéraux IMAP, APOP, SNMP Set distinct). Après P7.1.
      Fusionnée le 2026-12-20 : `Content-Encoding` empilés (3 au plus, bombes arrêtées), aperçus de 64 Kio bornés sur
      disque (`ByteBudget` de 1 Gio par import, puis 4 Kio ; au plus 64 fois les octets reçus), aperçus masqués par
      leur forme quel que soit le type (JSON avec BOM, anti-XSSI, JSONP, formulaires, XML/SOAP/CDATA, GraphQL, texte
      libre), jetons OAuth émis et masqués, compteurs de méthodes sous recherche, connexion prise en cours réorientée ;
      Credentials : formulaires JSON, HTTP Digest en `metadata-only` comme SIP (ni réponse ni nonce), SASL NTLM et
      Kerberos en métadonnées, littéraux IMAP, APOP, accès SNMP distinct. Aucun nouveau format de cassage. Suivis :
      `Authorization` stocké tel quel dans `http_headers` et son FTS (ADR-057) ; limites de masquage écrites dans
      `docs/specs/http.md` (attribut XML sans guillemets, YAML, valeur multi-ligne, `<input value>`).
- [x] **P7.6** `perf/import-tail` — Points « Performance hors vague 6.B » du reliquat : fin d'import, requêtes entre
      150 et 300 ms, phase des miniatures, repli `server_evidence_source`, pic disque du WAL, étape réseau au-delà de
      2 M conversations, coût de `lift`, migration 2400, recherche Telnet.
      Fusionnée le 2026-12-20 (migration 3700) : étapes hors index 24,5 -> 17,5 s (DNS, FTS, réseau), `GET /sessions`
      en cache (3,5 s -> 34 ms pour 1 000), `/open-ports/stats` en un parcours, étape `thumbnails`, repli
      `server_evidence_source` 0,6 s, WAL de fin d'import 596 -> 167 Mo, recherche courte non ASCII par `GLOB` plié,
      `ROLLBACK` sur échec de `COMMIT`, `netsift bench steps`. Suivis dans `docs/PERFORMANCE.md`.

### Vague 7.C — Interface et protocoles (parallèle, après 7.B) — terminée le 2026-12-26

- [x] **P7.7** `feat/views-followups` — Points « UI et vues » du reliquat (Connections, Network, DNS, SSDP, SMB,
      Credentials, Pictures, SIP, Telnet, composants) et i18n, plus les suivis de P6.12 et P6.13. Après P7.5 (vue
      Credentials).
      Fusionnée le 2026-12-26 : badges de la barre latérale alimentés (session entière, vues à 0 estompées), filtres
      protocole et catégorie et tri des conversations de Connections, SIP « en attente », recherche des noms au-delà de
      l'ASCII, rôles « non analysés » de Network (formes de nœud retirées de la spec), recherche et liste tronquée
      signalée de SMB, Telnet (session unique ouverte, transcription tronquée signalée), libellé accessible de
      `BarList`, suivis i18n, captures des états de Credentials et du mode Countries. Laissés, avec une piste dans les
      specs : codes de raison stables du moteur, refonte de `DataTable` et des listes virtualisées, cartes
      choroplèthes, export d'image du graphe.
- [x] **P7.8** `feat/protocol-followups` — Points « Compléments d'analyse » restants : DTLS et plusieurs sessions TLS par
      flux, MQTT sur WebSocket, SMB1, DHCPv6 et options, FTP `LPRT`/`LPSV`, SSDP, SIP, ARP, IBM MQ, libellés stockés,
      limites de Save PCAP.
      Fusionnée le 2026-12-26 (ADR-064) : DTLS 1.0, 1.2 et 1.3 et plusieurs sessions TLS par flux, resynchronisation des
      trames WebSocket de MQTT, HTTP/2 en clair reconnu par son contenu, dialecte, signature et GUID SMB1, DHCPv6,
      options DHCP longues et NTP broadcast, FTP `LPRT`/`LPSV`, réponses SSDP hors port 1900, raison SIP de la dernière
      réponse, conflits ARP jugés sur des messages proches, segments IBM MQ de continuation sans tampon, Save PCAP avec
      fragments précoces, erreurs ICMP et snaplen par interface. Contre-relectures des bornes : réassemblage DTLS
      compté au coût réel, données des blocs pcapng copiées quand le bloc les dépasse nettement (import et export),
      file de Save PCAP bornée par un invariant (test d'entrelacements à graines fixes). Laissés, avec une piste
      dans les specs : SIP sur WebSocket, octets RTP au compte exact, flux de même 5-tuple aux fenêtres qui se
      recouvrent, relecture d'un fichier unique depuis le début ; exclus : WebSocket chiffré (pas de déchiffrement),
      NTLM de SMB1 sans sécurité étendue.
- [x] **P7.9** `chore/tooling-followups` — Points « Outillage, release et dépendances » du reliquat (sauf le hook, réservé
      à l'utilisateur) et campagnes de fuzz longues. Tests instables vus pendant la vague 7.A : capture
      `overview-import-range` (dialogue de progression encore ouvert après Échap, 1920 px), `netsift-engine::watch
      stop_ends_the_watch_and_cancel_cancels_the_append`, `netsift-api-online outbound::tests::network_errors_never_carry_the_url`.
      Fusionnée le 2026-12-20 : panique du décodeur zstd rapportée comme flux corrompu, tcpdump `-G` + `-C` lu comme un
      seul jeu, mois DB-IP de la base du bundle, `release.sh` (tag local), licences des seules crates embarquées,
      `tokio` en dev-dependency, override `minimatch` retiré, borne propre au téléchargement de mise à jour, pièges
      dans `GIT_WORKFLOW.md`, campagne de fuzz de 20 min par cible sans crash, trois tests instables corrigés.

### Vague 7.D — Avant la 1.0.0 : rapports, SIP et composants (parallèle, après 7.C) — terminée

Demandée le 2026-12-26 avant la publication de la 1.0.0. Numéros réservés : ADR-066 (P7.10), ADR-067 (P7.11),
ADR-068 (P7.12), ADR-069 (P7.13) ; migrations 4100 (P7.10), 4200 (P7.11), 4300 (P7.12), 4400 (P7.13).

- [x] **P7.10** `feat/report-charts` — Rapports HTML et PDF avec de vrais graphiques, lisibles dans les deux formats :
      trafic dans le temps par protocole, répartition des protocoles, principaux hôtes et conversations, pays,
      constats par gravité et dans le temps, graphiques des sections par protocole ; axes, unités, légendes, palette
      lisible en impression et pour les daltoniens, graphiques jamais coupés par une page. Relecture visuelle des
      deux rapports rendus (en et fr, HTML et PDF).
      Fait : une géométrie commune (`chart.rs`) dessinée en SVG pour le HTML et par krilla pour le PDF ; une couleur
      par protocole dans tout le rapport, reprise des familles de l'application et réglée pour rester distincte en
      niveaux de gris ; légendes complètes en grille, preuves proches groupées sous un repère compté ; synthèse
      sur 2 pages en PDF et en HTML imprimé ; `./x.sh report-shots` rend les rapports, y compris les pages PDF en
      PNG couleur et gris (`poppler-utils` dans l'image). Retouches (`fix/report-touchups`, ADR-070) : « Secret en
      clair » pour les jetons, constat des identifiants en clair qui compte les jetons d'accès, aucun jeton imprimé
      même avec l'option (liste fermée des types : un type inconnu n'est jamais imprimé), tableaux du HTML en cartes
      sous 600 px, aucun mot coupé dans les tableaux du PDF, marques de la frise des preuves dégagées des bords.
- [x] **P7.11** `feat/sip-websocket-oauth` — SIP sur WebSocket (RFC 7118) ; authentification SIP par jeton OAuth 2.0
      délivré par un fournisseur OIDC comme Keycloak (RFC 8898 : défi `Bearer` avec `authz_server`, `Authorization:
      Bearer`), revendications non secrètes du JWT, jeton masqué comme les autres secrets (ADR-057), lien vers les
      échanges avec le fournisseur (HTTP en clair, sinon SNI TLS) ; octets RTP au compte exact par appel.
      Fait : SIP sur WebSocket en clair et après TLS, messages fragmentés recollés ; défis et jetons Bearer, deux
      identifiants quand une requête porte Digest et Bearer ; toute copie du jeton et tout JWT masqués dans le
      message brut et dans les champs des défis, y compris encodés en pourcent, en temps linéaire ; `aud` lu au
      premier niveau seulement ; index partiel des sessions TLS SIP ; vue SIP et Identifiants (« non vérifié »).
- [x] **P7.12** `feat/ui-foundations` — Codes de raison stables envoyés par le moteur et traduits par l'UI, refonte de
      `DataTable` (en-tête collant des listes virtualisées, redimensionnement des colonnes au clavier), cartes
      choroplèthes des pays (Connections), export PNG/SVG du graphe Network.
      Fait : `ReadReason` exhaustif et traduit ; poignées de redimensionnement nommées par le libellé traduit de leur
      colonne (contrôlé sur toutes les captures) ; choroplèthe à quatre paliers logarithmiques distincts de « sans
      trafic » ; image du graphe écrite par le serveur dans `exports/` après contrôle strict du SVG (références,
      espace de noms) et du PNG (IHDR, côtés bornés) ; `meta.wrap` des cartes de `DataTable`.
- [x] **P7.13** `feat/session-reanalyze` — Sessions créées par une version antérieure (constaté par l'utilisateur de 0.4.0
      à 0.5.0) : aujourd'hui seules les migrations sont appliquées (ADR-013), les modules ajoutés depuis restent
      « non analysés » et les compléments des analyseurs existants vides, sans autre recours qu'un nouvel import à la
      main. Version de l'application qui a analysé la session enregistrée, bandeau « analysée par une version
      antérieure » avec la liste de ce qui manque, action « Réanalyser » qui relit les chunks sources (vérifiés
      inchangés) dans une nouvelle base puis la substitue à l'ancienne sous le même identifiant et le même nom,
      l'ancienne restant intacte jusqu'au succès ; progression, annulation, arrêt de l'application.
      Fait (ADR-069) : `meta` note le schéma, la génération d'analyseurs et un `run_id` de l'import ; ce qui manque =
      tables ajoutées après l'import + migrations postérieures marquées `-- reanalyze: <code>` (libellé en/fr exigé
      par un test) ; bandeau, marque et état « Réanalyse » dans la liste ; `POST /sessions/{id}/reanalyze` relit
      tous les chunks enregistrés dans une base temporaire, puis substitution sous verrou : sortie du WAL, comparaison
      du catalogue et de la fin de l'ancienne base, verrou d'écriture du catalogue le temps d'un cycle, renommage,
      `ranges/` purgé ; un ajout d'un autre processus pendant la réanalyse la fait échouer sans perte ; rapports,
      Save PCAP et image du graphe refusés pendant une réanalyse. Pas de réanalyse automatique à l'ouverture.

