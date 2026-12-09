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

Suivis issus des revues de la phase 0 (à traiter dans la tâche indiquée) :

- P2.1 : progression SSE lue via `fetch` (jamais `EventSource`, qui ne peut pas envoyer `Authorization`) ;
  avant la première route mutante (`POST /sessions/import`), refuser les `Origin` hors liste et
  `Sec-Fetch-Site: cross-site` (le proxy Vite ajoute le jeton à toute requête `/api`) ; arrêt gracieux
  de `netsift serve` borné dans le temps (connexions SSE ouvertes).
- P2.5 : dialogue d'erreur si l'API embarquée ne démarre pas (pas de console en release Windows) ;
  attendre la fin réelle de l'API (writer SQLite) à la fermeture, avec délai maximal ; scope du plugin
  `opener` sur le dossier d'export ; vérifier `freezePrototype` avec ECharts et sigma ; créer la fenêtre
  dans `setup` après démarrage de l'API (`create: false`).
- P2.4 / P3.x : `DataTable` virtualisé : `scrollMargin` de l'en-tête collant, redimensionnement des
  colonnes au clavier.
- Outillage : le hook `.claude/hooks/guard-toolchain.sh` bloque à tort les commandes passées au conteneur
  entre guillemets (`./x.sh run '...; ...'`) et certaines lignes de heredoc ; la règle de permission
  `Read(./.artifacts/**)` empêche l'agent `ui-reviewer` de relire les captures produites par `./x.sh shots`.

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

Suivis non bloquants de la vague 1.A (à intégrer à la tâche qui en a besoin) :

- Fixtures, pour P1.6 : faire varier l'IP ID (0 partout aujourd'hui) et ajouter un scénario de
  fragmentation IPv4/IPv6 ; tester les checksums IPv4/TCP/UDP générés.
- Fixtures : `checked_mul` dans la conversion `if_tsresol` (`writer.rs:79`, panique au-delà de 10^-21) ;
  `ServerKeyExchange` pour la suite ECDHE (onglet TLS, P3.3) ; nommages tcpdump `-W` et `-G` ;
  documenter que `SplitBy::Size` ne dépasse jamais la limite (comme tcpdump `-C`, contrairement à dumpcap).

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

Suivis de la phase 1 :

- P2.1 / P2.5 : appeler `recover_interrupted()` au démarrage de l'API embarquée (desktop), comme le fait
  déjà `netsift serve` (sessions restées `importing` après un arrêt brutal -> `incomplete`).
- P4.2 : mesurer le pic de mémoire résidente (non mesuré en P1.7 : pas de GNU `time` dans l'image) ;
  supprimer le double décodage (décodeur puis `FlowTable`) si le profilage le justifie ; borne globale
  des tampons TCP tous flux confondus (les bornes actuelles sont par flux et par table).
- Phase 3 : le trait `Analyzer` est figé (`netsift-analyze`) ; chaque analyseur ajoute une ligne triée
  dans `Registry::BUILTIN`, ses variantes de `Record`, sa traduction dans `netsift-engine/src/translate.rs`,
  sa sous-structure dans `AnalyzerConfig` et sa migration dans sa plage réservée.

---

## Phase 2 — API, application et premières vues

### Vague 2.A (parallèle)

- [x] **P2.1** `feat/api-sessions` — Routes sessions (liste, import, SSE progression, suppression), `fs/browse`,
      génération des types ts-rs, client API typé côté UI.
- [x] **P2.2** `feat/geoip` — `netsift-geo` : lecture mmdb, cache LRU, classification d'adresses ;
      `./x.sh geoip` ; attribution DB-IP dans « À propos ».
- [x] **P2.3** `feat/ui-captures` — Vue Captures : liste des sessions, import (dialogue natif desktop /
      navigateur de dossiers en dev), progression, frise des chunks et anomalies. Spec : `specs/captures.md`.

Suivis de la vague 2.A :

- P2.5 : passer `geoip_path` vers la base du bundle (`apps/desktop/resources/geoip/`) ; exposer l'état
  de la base GeoIP (présente / absente) par l'API pour l'afficher dans « À propos ».
- Avant le premier onglet qui affiche des catégories d'adresses (Hosts, Network) : exporter
  `AddressCategory` via ts-rs et indexer `ADDRESS_CATEGORIES` de `ui/src/charts/palette.ts` par les
  libellés backend (`private`, `link_local`, `cgnat`, `unspecified`, `reserved`…), libellés affichés via
  l'i18n ; séparer le rôle « serveur » des catégories d'adresses.
- Fixtures : ajouter des hôtes à adresses publiques (aujourd'hui plages de documentation uniquement),
  pour que la démo montre pays et carte ; `crates/netsift-store/tests/writer.rs` utilise encore
  `"link-local"` comme exemple.
- [x] P2.1 : anomalies publiées pendant l'import et id de session fourni par `Progress`
  (`feat/engine-live-progress`, fusionnée le 2026-11-08 ; trous et chevauchements restent publiés en fin
  de lecture, `analyzer_panicked` seulement en base).
- [x] Outillage, hygiène du cache (`chore/cache-hygiene`, fusionnée le 2026-11-08) : `./x.sh clean`,
  nettoyage automatique dans `wt.sh`, sccache à 5 GiB, dépendances sans debuginfo en dev (-37 %).
  Reste : `x.ps1` sans `.origin` ni `clean` (les targets grossissent sous Windows).
- [x] Tests UI instables (`test/ui-flaky`, fusionnée le 2026-11-08) : préchargement des routes, user-event
  sans délai, délais 5 s / 20 s, 4 workers ; 6/6 sous charge ~100. Reste : au-delà d'une charge ~150-200 des
  dépassements restent possibles ; un Vitest s'est bloqué indéfiniment sous charge sur l'ancien main
  (soupçon : `src/test/freezePrototype.test.ts`) -> borner la durée du gate UI et vérifier ce test.
- P2.1 : `fs/browse` et inventaire : traiter explicitement les liens symboliques qui sortent de la racine
  autorisée ; mesurer le coût de `GET /sessions?limit=1000` sur un gros catalogue.
- P2.5 : `ApiConfig::max_imports` et `allow_any_path: true` à renseigner dans `apps/desktop`.
- P2.3, frise des chunks : lisible à 375 px (largeur minimale par chunk plus grande, défilement
  interne) ; rendre visible le trou d'un fichier manquant (aujourd'hui ~3 px sous la ligne pointillée).
- P2.3 : `useSessions` ignore le drapeau `truncated` (liste coupée à 5 000 sans avertissement) ; les shots
  Sources supposent une session démo `ready` avec chunks.
- P2.3 : à 375 px, les tableaux Anomalies et Chunks de Sources défilent horizontalement (State, Time,
  Detail hors champ) : passer en cartes sous `md`, comme la liste des sessions.
- P2.4 : sous-titre d'Overview avec le nom de la session, comme Sources.
- Settings : aligner les valeurs entre cartes, largeur maximale des formulaires à 1920 px.
- Sidebar : « Captures » est rangé sous l'intitulé « Session » alors que la vue est globale.
- Relecture visuelle : `.artifacts/screens/` est lisible depuis le 2026-11-08 ; la phase 0 (Overview,
  Settings) a été relue avec P2.3.

### Vague 2.B

- [x] **P2.4** `feat/ui-overview` — Vue Overview (`specs/overview.md`) : série temporelle par protocole,
      cartes de modules avec compteurs, résumé de session.
- [x] **P2.5** `feat/desktop-integration` — Dialogue de dossier natif, jeton API, CSP, répertoire de données,
      fermeture propre pendant un import.

Sortie de phase : importer un dossier depuis l'app desktop et voir l'Overview. **À vérifier par
l'utilisateur** sur un bundle installé (liste des 11 vérifications manuelles dans l'ADR-012).

Suivis de la vague 2.B :

- Desktop : une session reste `importing` si le writer dépasse `STOP_LIMIT` à la sortie (récupérée au
  lancement suivant) ; démarrage refusé si `catalog.db` est corrompu, sans réparation possible dans l'app ;
  un second lancement pendant l'arrêt de l'API (~15 s) quitte sans fenêtre.
- GeoIP : le cache de `/server-info` peut rester périmé si la base est remplacée dans la même seconde avec
  la même taille.
- [x] Desktop : crash à l'ouverture d'une session (ECharts 6 `Scheduler.mockMethods` affecte `constructor`
  sous `Object.prototype` gelé) corrigé par un plugin Vite (`fix/desktop-readonly`, 2026-11-08) ; écran
  d'erreur de route maison avec « Copier les détails » ; test de fumée desktop WebKit + Chromium dans
  `./x.sh shots`. La CI était rouge (shots Overview) de dd76c05 à cdfc665 : le gate local ne lance pas les
  shots -> envisager `shots` (ou le test de fumée desktop) dans `wt.sh merge` pour les branches UI.
- Vue Network (sigma) : l'ajouter au test de fumée desktop (`ui/tests/desktop/desktop.spec.ts`) sous gel.
- Outillage : `scripts/ct/shots.sh` et `scripts/ct/webkit.sh` absents de la liste shellcheck de la CI.
- Overview : performance au-delà de 24 h et zoom avec refetch, reportés dans P4.2.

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

Suivis de la vague 3.A :

- P3.4 (fusionnée le 2026-11-08) : cartes choroplèthes de Connections absentes (top 5 pays à la place ;
  réutiliser le composant carte du monde extrait par P3.1) ; routes `/open-ports*` au lieu de `/ports*`
  de la spec ; conversations orientées par l'initiateur ; pas de sélecteur de tri ni de filtre
  protocole/catégorie dans l'UI (l'API les propose) ; étiquettes du chord masquées en haut du cercle
  (collision sur boîtes alignées, adapter le contrôle de chevauchement des shots avant de passer aux
  boîtes tournées) ; tableau des conversations sans indice de défilement à 375/768 px ; badges de la
  sidebar non alimentés (`AppShell` ne transmet aucun compteur) ; P4.2 : `hosts_page` (deux
  `count(DISTINCT)` par hôte), `HOSTS_FROM` ré-agrégé à chaque page, `count_conversations` en scan.
- P3.3 (fusionnée le 2026-11-08) : téléchargement DER/PEM en desktop non vérifié (`<a download>` sur URL
  blob, aucun `on_download` dans `apps/desktop`) -> à tester sur un bundle, sinon écrire dans
  `<données>/exports` et ouvrir avec `opener` ; tableau des sessions sans cartes sous `md` (SNI invisible à
  375 px) ; `Endpoint` local à migrer vers le composant commun ; DTLS et STARTTLS non traités, une session
  TLS par flux ; P4.2 : filtres SQL `?n IS NULL OR col = ?n` qui neutralisent les index (aussi HTTP),
  recherche `LIKE` et `count(*)` filtré ; blobs sans fsync ni balayage des `.tmp` laissés par un crash.
- [x] `fix/session-migrate-on-open` (fusionnée le 2026-11-08, ADR-013) : migrations appliquées à l'ouverture
  des sessions `ready`/`incomplete`. Reste : vues Connections/Open Ports vides au lieu de « non analysé »
  sur une session migrée, messages d'erreur génériques hors Overview, `SessionGate` laisse passer une
  session trop récente, `Stats::read` avale les erreurs.
- P3.2 (fusionnée le 2026-11-08) : corps HTTP jamais écrits sur disque (`HttpConfig::store_bodies = false`,
  à activer par P3.6 avec ses règles de sélection) ; aperçu de corps 4 Kio au lieu de 64 ; un seul
  `Content-Encoding` décodé ; compteurs de méthodes globaux (ignorent la recherche) ; connexion prise en
  cours de route sans SYN-ACK mal orientée ; P4.2 : budget de corps par shard (32 Mio) à rendre global,
  `WHERE` dynamique (filtres sans index), coût des deux FTS5 trigram ; P4.1 : cible de fuzz HTTP.
  Piège i18n : passer `t` en paramètre d'un helper peut faire échouer `tsc` (type trop profond) quand le
  dictionnaire grossit : passer plutôt les libellés.
- P3.1 (fusionnée le 2026-11-08, ADR-014 : étapes de fin d'import `SESSION_FINALIZERS`, rattrapées à
  l'ouverture) : pas de phase « finalisation » dédiée dans `Progress` ; carte du monde non couverte par le
  test de fumée desktop (pas de serveur localisé dans la démo, pas de GeoIP) ; Sankey optionnel non fait ;
  P4.2 : coût de la finalisation sur une session très chargée en DNS (UPDATE de `pair_id`, reconstruction
  trigram), percentiles de latence par OFFSET, `LIKE` des recherches courtes ; P4.1 : cible de fuzz DNS.
  Connections affiche désormais les noms résolus (`hosts.names` alimenté par le finaliseur DNS).
- P3.5 (fusionnée le 2026-11-08) : `Record::Credential` est un contrat en mémoire, abandonné par le moteur
  (`to_store` -> `None`) jusqu'à P3.7, qui conçoit la table `credentials` (plage 0600) et son ADR ; SMB1 sans
  extended security (défi dans la réponse NEGOTIATE), dialecte et signature SMB1 non extraits ; pas de
  filtre ni de recherche dans l'en-tête de carte ; P4.1 : cibles de fuzz NetBIOS, SMB et NTLMSSP.
  `count_rows` accepte les vues SQL et le marqueur d'ADR-013 enregistre aussi les vues.
- Sécurité : alerte Dependabot #13 (GHSA-wrw7-89jp-8q8g, `glib` 0.18.5, unsound `VariantStrIter`) non
  corrigeable : `glib` vient des liaisons GTK3 0.18 tirées par Tauri/wry/webkit2gtk sous Linux, le correctif
  exige `glib` 0.20 (liaisons GTK4). À revoir quand Tauri change de pile GTK ; alerte à clore sur GitHub
  (« risque tolérable »). Les 12 alertes npm sont corrigées par `fix/npm-audit` (vite 7.3.7, echarts 6.1.0,
  override minimatch 11, à retirer quand eslint l'acceptera).
- G1 (fusionnée le 2026-11-08, ADR-015) : test manuel du téléchargement réel à faire sur un bundle (une
  redirection DB-IP vers un autre hôte ferait échouer proprement, règle « même origine ») ; navigateur de
  fichiers web dupliqué depuis `BrowserSelect` (à factoriser) ; cible de fuzz mmdb (profondeur du décodeur
  `maxminddb`) ; pas d'identifiant de fichier hors Unix pour détecter un remplacement externe ; tests de bout
  en bout manquants (import avec la base échangée, coupure en cours de corps). `Button` : les boutons pleins
  désactivés ont désormais un fond neutre dans toute l'app.
- P3.8 (fusionnée le 2026-11-09, ADR-017 : rôles calculés à la lecture par la vue `server_evidence`, bornés
  par rôle) : serveur DHCP pirate (incohérence option 54 / `src_ip`) non signalé ; DHCPv6, option overload
  et options longues non décodées, NTP broadcast ignoré ; P4.2 : mesurer `server_evidence` et `server_roles`
  sur 10 M paquets, coût des index de 0800 sur `dns_messages` et `http_transactions` ; P4.1 : cibles de fuzz
  DHCP, NTP, Kerberos. Network (P3.9) : renseigner le champ `role` des nœuds.
- P3.6 (fusionnée le 2026-11-09, ADR-016 : seules les réponses images complètes vont sur disque, rétention
  HTTP limitée à l'aperçu pour le reste) : visionneuse non capturée par les shots ; pas de phase
  « miniatures » dans `Progress` (jusqu'à 60 s dans `finishing`) ; téléchargement desktop (`<a download>`)
  non vérifié ; l'API lit l'original avant de prendre le jeton du sémaphore de décodage ; la copie d'URL
  copie la valeur nettoyée, pas la brute ; P4.2 : budget de rétention par shard (32 Mio) à rendre global,
  filtres SQL `?n IS NULL OR`, `LIKE`, `count(*)` ; P4.1 : cible de fuzz `thumbs::render`.
- P3.9 (fusionnée le 2026-11-14, ADR-018 : graphe replié en fin d'import, mémoire bornée quel que soit le
  nombre d'hôtes, plans épinglés par `INDEXED BY`) : étape lente au-delà de 2 M conversations (33 s, lectures par
  clé hors cache de pages ; pistes : id entier par hôte, `mmap_size`) ; formes de nœud par catégorie et forme
  « serveur » reportées (la spec les cite encore), export PNG/SVG reporté ; captures sans mode Countries, ni
  nœud cluster, ni couleur Public ; rôles affichés même quand Servers est « non analysé » sur une session
  ancienne ; P4.2 : mesurer `host_roles` / `server_roles` à chaque requête de graphe (si > 300 ms, rôles au
  détail seulement ou matérialisés), ajouter `dns_messages` et le rejeu à l'ouverture au test `timings`,
  orphelins lus par masque de groupe ; `shots network` effaçait les captures `network-detail` (corrigé en P4.3 : `shots.sh` ne supprime plus que `<vue>-<chiffre>*`).
- P3.7 (fusionnée le 2026-11-14, ADR-019 : table `credentials` repliée par empreinte SHA-256 interne, id public
  aléatoire, secrets lus seulement au détail, export CSV/hashcat explicite et refusé au-delà de 10 000 entrées) :
  non émis : formulaires JSON, HTTP Digest, Kerberos (7500/18200), SASL NTLM/GSS dans LDAP/SMTP, littéraux IMAP
  `{n}`, APOP sans ligne hashcat (mode 20), Telnet et EAPOL (phase 5) ; reconnaissance par port connu seulement ;
  entrée repliée = détails de la première observation (SNMP Set non distingué de Get) ; `SecretValue` affiche la
  longueur du secret (« Hidden (6 characters) ») alors que la spec parle de points, à trancher ; badge
  « Metadata only » jamais capturé (presque identique à « Recoverable ») ; pas de capture en français, ni d'état
  vide ou « non analysé » ; colonne Source très large à 1920 px ; la vue HTTP garde les URI avec leur chaîne de
  requête (`?password=`) dans `http_transactions` et son FTS (masquer ou assumer) ; test de logs limité à
  l'import (pas les routes API) ; P4.1 : cibles de fuzz `LineFlow` (FTP/SMTP/POP3/IMAP), `BerStream` +
  ldap-parser, `snmp::parse`, `http::auth` ; P4.2 : `paths()` (GROUP BY sur toute la table) sur 10 M paquets.
- P4.4 (fusionnée le 2026-11-15, conventions dans `docs/UI_GUIDELINES.md` « Langues et formats » : IEC Kio/Mio
  en fr, heures ISO 24 h dans les deux langues, `_many` français généré depuis `_other`) : les `reason`
  d'anomalies `read_error`/`skipped_record` viennent du moteur en anglais (`netsift-engine/src/translate.rs`)
  -> codes stables côté API traduits par l'UI ; `limit` des anomalies non groupé ; `Intl.DisplayNames` recréé à
  chaque appel (`lib/countries.ts`) ; dépendance circulaire `i18n/index.ts` <-> `lib/format.ts` (aucun `t()` à
  l'évaluation) ; `hardcoded.test.ts` : faux négatifs connus (un mot dans `{'…'}`, phrases en minuscules,
  `label:` hors JSX) ; espaces insécables littérales dans `OverviewView.tsx` et `ProgressStep.tsx` ; captures
  fr en thème clair seulement ; `shots` deux fois plus long (en + fr par défaut) ; fixture Overview avec une
  période fausse (ns passées pour des µs). Défauts communs aux deux langues : IP/port tronqués dans les chemins
  Credentials à 768, placeholder TLS coupé à 375, badge « Auto-signé » coupé à 1280.
- P4.1 (fusionnée le 2026-11-15, ADR-020, `docs/FUZZING.md`) : 17 cibles, 30 min chacune sans crash ; le gate
  vérifie `fuzz/` (fmt, check `--locked`, tests de la lib) ; job CI `fuzz` (60 s par cible, `main` et à la
  demande), vert au premier passage sur GitHub ; `scripts/release.sh` met à jour `fuzz/Cargo.lock` au changement de
  version, non testé par une vraie release (le `--dry-run` ne l'exerce pas : à surveiller en P4.5) ; campagnes
  `analyzers`/`pipeline` courtes (200 à 360 exécutions/s), à prolonger ; actions tierces de `ci.yml` épinglées
  par tag et non par SHA (contrairement à `release.yml`). Piège : `./x.sh -C <worktree> check` exécute le `x.sh`
  de la racine ; une branche qui modifie le gate doit le tester avec le `x.sh` du worktree.
- P4.7 (fusionnée le 2026-11-15, ADR-022) : l'id d'un flux est l'index global de la trame qui l'a créé (plus de
  hachage, plus de collision) ; il change si l'ordre délivré change (sous-ensemble de chunks, égalités d'horodatage
  entre chunks qui se chevauchent, dépassement de `max_open`) ; phase 5 (ajout de chunks à une session) : le
  compteur de trames doit reprendre au nombre de paquets déjà importés, sinon les upserts fusionnent en silence ;
  l'id révèle la position du flux dans la capture.
- P4.3 (fusionnée le 2026-11-15, ADR-021, `docs/specs/export-pcap.md`) : jobs d'export interrogés par polling (2 au
  plus), fichiers dans `exports/` jamais purgés ni supprimables depuis l'UI ; deux flux de même 5-tuple aux fenêtres
  qui se recouvrent sont exportés ensemble (sur une session lue hors ordre, aussi un flux antérieur) ; un fichier
  unique est relu depuis le début même pour un flux tardif (pas d'index d'offsets, P4.2) ; fragments IP : clés
  jamais expirées si le dernier fragment manque (4096 max), fragment arrivé avant le premier non inclus ; erreurs
  ICMP liées au flux non incluses ; snaplen 0 hors première interface d'un chunk pcapng ; `ExportJob.path` absolu
  exposé mais inutilisé par l'UI ; à vérifier sur un bundle : « Ouvrir le dossier » (plugin opener réel) et un
  export de plusieurs Go (progression, annulation) ; la fermeture du desktop annule un export sans confirmation.
- P4.2 (fusionnée le 2026-11-15, ADR-023, `docs/PERFORMANCE.md`, `./x.sh bench`) : import 5 Go 578 s -> 95 s sur
  4 cœurs (104 Mo/s pendant la lecture, 56 Mo/s sur la durée totale), pic RSS 375 Mio (cache d'import 256 Mio par
  import simultané), requêtes de vue > 300 ms 18 -> 4 sur 76 ; index secondaires, FTS HTTP, cumuls de séries et
  rôles de serveurs construits en fin d'import, avec replis justes (mais lents) tant que l'étape n'a pas tourné ;
  les suivis « P4.2 » des phases précédentes sont traités ou repris dans P4.8. Restent hors P4.8 : repli
  `server_evidence_source` très lent sans `flows_service` (lecture seule ou étape `indexes` en échec) ; repli
  `LIKE` sans pliage de casse Unicode ; détection des définitions d'index invalides par texte d'erreur ; test
  « import sans étapes » qui retouche une base finie au lieu d'arrêter le writer ; pic disque en fin d'import
  (WAL de la taille des index) ; rapports de bench en français. Le gate `./x.sh check` laissait passer un échec
  au milieu d'une chaîne `&&` (version, `fuzz/`, bindings) : corrigé sur `main` (une commande par ligne).
- P4.8 (fusionnée le 2026-11-15, `docs/PERFORMANCE.md` « Suite P4.8 ») : 0 requête de vue > 300 ms (`/servers`
  588 -> 7 ms, mesuré avant la lecture par l'index `server_ranks_rank`, non re-mesurée ; catégories Connections
  478 -> 4 ms et Open Ports 341 -> 44 ms ; HTTP `q=` 337 -> 132 ms) ; Overview 635 -> 298 ms (délai de suspension
  React supprimé, ECharts chargé hors `React.lazy`) ; phase `finalizing` publiée (étape n/N) et Annuler désactivé
  après la lecture. Restent : fin d'import 44,5 s (index 18,5 s, DNS 11,9 s, FTS HTTP 7,6 s, réseau 2,7 s) ;
  writer pendant la lecture 41 s (`tls_sessions`, `conversations`, `http_transactions`, `hosts`) ; neuf requêtes
  entre 150 et 300 ms ; premier `setOption` ECharts ≈ 90 ms ; mesures dans WebKitGTK non faites ; miniatures
  générées sous « Finalisation 9/9 » ; plan Probe/Lookup choisi sur la catégorie seule ; boîte de progression
  d'import sans capture `shots` (pas d'import possible sur le serveur des captures).
- P4.5, préparation (fusionnée le 2026-11-15, ADR-024, `docs/LICENSES.md`) : NetSift sous Apache-2.0 seule
  (`LICENSE` officiel, `NOTICE`), `THIRD_PARTY_LICENSES` généré hors ligne par cargo-about 0.9.3 et un script npm
  (`./x.sh licenses [--check]`, gate et job CI `licenses`), dont la section des sources des 5 crates MPL-2.0
  embarquées (cssparser, cssparser-macros, selectors, dtoa-short, option-ext) ; icône « flux qui convergent » ;
  « À propos » avec liste des licences ; `release.sh` publie la version courante (0.1.0 déjà en place) et refuse
  une relance après fusion ; notes de la première version résumées (fonctionnalités et performances). Suivis :
  `release.sh` propose de pousser un tag présent seulement en local sans inviter à vérifier son commit (tag
  supprimé exprès sur origin puis rapporté par un fetch) ; bundle `.deb` non reconstruit depuis le passage à
  Apache-2.0 (ressources vérifiées par `apps/desktop/tests/bundle.rs`) ; `taiki-e/install-action` avec
  `cargo-about@0.9.3` non vérifié avant le premier passage CI (repli : compilation épinglée) ; proc-macros et
  outils de build listés sans être embarqués ; preflight Tailwind et polyfill Vite non listés.
- Transverse : harmoniser les vues après la vague (composant `Endpoint` commun, `CopyButton` partagé
  16 px / cible 32 px, helper unique de barres horizontales avec valeurs, format d'heure, filtres dans
  l'en-tête de carte, tableaux en cartes sous `md`).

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
      Fusionné le 2026-11-15 (ADR-025). Suivis : `.part` orphelins après un plantage jamais nettoyés (nouvel essai sur
      `AlreadyExists`, à traiter par P4.10, premier utilisateur de `download_to`) ; un champ mal typé de `settings.json`
      rejette tout le fichier (réglages remis à désactivé, sûr) ; `settings.json.tmp` à nom fixe ; retirer les
      `allow(dead_code)` d'`outbound.rs` / `online.rs` / `AppState::online` après P4.9 et P4.10.
- [x] **P4.9** `feat/geoip-prompt` — Proposer la base GeoIP au démarrage. Vérification locale, sans réseau :
      date de la base installée (métadonnées mmdb `build_epoch`) comparée au mois courant ; base absente ou antérieure
      au mois -> bandeau discret « Télécharger » / « Mettre à jour » (masquable jusqu'au mois suivant), qui lance le
      téléchargement existant (ADR-015). Réglage « Vérifier en ligne au démarrage », désactivé par défaut : activé, une
      requête HEAD vers l'URL DB-IP du mois confirme la disponibilité (échec réseau silencieux, aucun bandeau d'erreur) ;
      Exception DB-IP, client HTTP, réglages et bandeau fournis par P4.11 (dépendance). Demandé par l'utilisateur le
      2026-11-15, à livrer avant la publication de 0.1.0.
      Fusionné le 2026-11-15 (ADR-026 : mois DB-IP enregistré au téléchargement dans `dbip-country-lite.month`,
      masquage du mois par le serveur quand rien de plus récent). Suivis : la base du bundle n'a pas d'enregistrement de
      mois (bandeau « Mettre à jour » possible une fois si DB-IP l'a générée la veille ; `scripts/ci/geoip.sh` pourrait
      l'écrire) ; réponse réelle de DB-IP au `HEAD` non vérifiée à la main.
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
      dialogue d'enregistrement et `downloadDir()` sur les trois systèmes. Suivis mineurs : lien de release coupé au
      trait d'union (`break-all` dans `ui/src/updates/parts.tsx`, mode web) ; `wait_imports` partage une seule borne
      `IMPORT_GRACE` entre imports et téléchargement.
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
      `cards` de `DataTable`. Suivis de revue : avec un `HostLinkContext` (P5.12), `Endpoint` rendra un bouton
      dans d'autres éléments interactifs (carte Credentials, lignes cliquables) -> mode sans lien ; libellé
      accessible des lignes `BarList` sans valeur ni raison de faiblesse ; pas de tri sous `md` en mode cartes
      (à écrire dans `UI_GUIDELINES.md`) ; `docs/specs/README.md:17` (« copie » pour toute IP) à aligner sur les
      guidelines ; `shots.spec.ts` accepte une liste même à 1280 px ; tableaux faits main (DNS, Open Ports,
      Servers, SMB, Credentials) pas encore sur le mode cartes de `DataTable`. Revue visuelle : couleur des barres
      `BarList` sans logique entre vues ; placeholder de recherche TLS coupé et segmenté des versions sur deux
      lignes à 375 px ; bandes de filtres de Network (bascules d'affichage), Pictures (deux `select`) et Servers
      (pas de recherche) ; légendes de catégories d'adresses différentes entre Connections et Network ; flèche
      `→` en caractère dans SMB ; titre du panneau des flux avec IP hors `Endpoint` ; cellule « smb, tcp, tls »
      collée au bord à 1280 px ; cartes mobiles hautes (Conversations, Sources) ; donuts TLS et SMB sans total ;
      couleur de `Timestamp` inégale ; nom de certificat très court dans la colonne Certificate de TLS à 1280 px ;
      drapeau en double sur la ligne Adresse de `NodePanel`.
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
      session existante ; garde `useRangeGuard` qui retire la plage en changeant de session. Suivis : `/summary` et
      `/http/stats` proches de la cible (sinon compteurs de modules dans une route à part) ; coût de `RANGE_PAIRS`
      (sous-requêtes corrélées par paire DNS) sur un gros LAN mDNS/LLMNR ; `/objects` trié par `o.id` sous plage
      alors que `first_ts` est celui de la plage ; une borne seule acceptée par l'API mais pas par l'UI ;
      indicateur d'import à côté de la pastille à 375 px jamais capturé ; colonne Rôles SMB étroite à 768 px
      (badges tronqués avec infobulle) ; couleurs SMB/NetBIOS et DNS/DHCP identiques dans le graphique de
      l'Overview ; voile du dialogue peu visible en sombre (aussi Save PCAP).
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
      0,6 s (1 h), 2,4 s (24 h), 11 s (6 jours), suivantes < 130 ms. Suivis : tables du graphe construites à la
      première requête Network (environ 2,4 s, demande un second fichier attaché) ; index des conversations à la
      demande ; **régression `/dns/servers` sous plage sur main** (1,39 s à 6 jours, 189 ms à 24 h, cible 300 ms,
      vient de P5.2a) ; identifiants de conversations absentes après import interrompu instables ; chemins UNC
      Windows ; `OnceLock` du dossier temporaire en `--read-only` ; pas de plafond disque global des plages ;
      arrêt de l'application pendant des constructions en file (`STOP_LIMIT`).

### Vague 5.A — Couche 2 et protocoles simples (parallèle, après 5.0)

- [x] **P5.3** `feat/arp` — Référence `private/arp.png`. Requêtes, réponses, ARP gratuits (compteurs et filtres),
      table IP <-> MAC dans le temps, conflits (une IP pour plusieurs MAC) et signes d'usurpation expliqués ;
      graphe lisible (réutiliser sigma de Network) ou tableau.
      Fusionné le 2026-11-22 (a4997d3) : types request/reply/gratuitous/probe/other, réponses non sollicitées (fenêtre
      10 s, état borné avec hystérésis, tout l'ARP au shard 0, test d'équivalence chunks et 1/4/7 shards), table
      `arp_bindings` en upsert commutatif, conflits et signes calculés à la lecture et expliqués, tableaux plutôt
      que graphe, plage ADR-030. Suivis : performance estimée, non mesurée (pas d'ARP dans le banc) ; `top_senders`
      environ 500 ms dans le pire cas forgé ; signes limités aux 16 premières MAC ; « simultané » sur l'étendue
      premier-dernier message (A, B, A lu comme simultané) ; filtre `ip` sur une IP très présente (tri temporaire) ;
      deux commits intermédiaires ne compilent pas seuls (`Record::Arp` sans bras dans `translate.rs`) ; libellé de
      `StatCard` sans infobulle quand il est tronqué (composant commun).
- [x] **P5.4** `feat/ethernet` — Référence `private/ethernet.png`. Adresses MAC, constructeur d'après l'OUI (registre
      IEEE, licence et mode de mise à jour à vérifier, pas de fichier GPL), broadcast/multicast, VLAN, EtherTypes,
      volumes ; paires source -> cibles. Barres des constructeurs à la place des bulles.
      Fusionné le 2026-11-22 (94ece65, ADR-031) : listes publiques IEEE RA (MA-L, MA-M, MA-S, IAB) en TSV commité
      (59 099 entrées, 1,8 Mo, `scripts/gen-ieee-oui.py`, mise à jour manuelle), constructeur résolu à l'import ;
      agrégats par adresse, paire, EtherType et pile VLAN en deltas additifs (16 plus petites valeurs dans un ordre
      total, test d'équivalence chunks et shards) ; plage ADR-030 par chevauchement, trames et octets de session.
      **À faire par l'utilisateur avant la prochaine release** : lire la page de conditions de l'IEEE RA (citée de
      seconde main via le paquet Debian `ieee-data`, page bloquée pour un client automatique). Suivis : < 300 ms non
      mesuré sur le banc ; inondation de MAC aléatoires (`count(DISTINCT)`, `q LIKE` en parcours complet au-delà de
      10 M lignes) ; mention « session entière » des colonnes Paires rognée d'un caractère à 768 px ; StatCards sur
      2 colonnes à 375 px (composant commun) ; défilement imbriqué à 375 px ; `MacAddress` local à la vue (à
      partager avec ARP) ; pas d'IP par MAC (Hosts P5.12).
      Suivi transverse de la vague 5.A : la mention « session entière » sous plage a été bloquante dans SMB, ARP et
      Ethernet -> composant commun d'en-tête de colonne repliée (en-tête court + ligne « Session entière »), à
      utiliser par les onglets suivants.
- [x] **P5.5** `feat/ssdp` — Référence `private/ssdp.png`. Messages NOTIFY / M-SEARCH / réponses, appareils UPnP (USN,
      types NT/ST, `SERVER`, `LOCATION`), émetteurs ; message brut dépliable. Le graphe de la référence est
      illisible : tableau groupé par appareil, graphe facultatif borné.
      Fusionné le 2026-11-22 (3727d68) : parseur borné (8 Kio, 64 en-têtes, champs 512 o, brut 2 Kio nettoyé) dans la
      cible de fuzz `udp_services`, appareils repliés par (uuid, adresse) sans les M-SEARCH, plage ADR-030 (messages
      ponctuels, appareils par chevauchement avec mention « session entière »), < 200 ms sur 500 000 messages,
      pas de graphe. Suivis : caractères bidi et invisibles non filtrés (aussi HTTP et DNS, à traiter pour tout le
      projet) ; `/ssdp/devices` en N+1 (`device_targets`) ; `ExpandableList`, `FilterChip`, `useDebounced` importés de
      `views/http` (à remonter dans `components/` après la vague 5.A) ; coût linéaire sous réflexion SSDP (3 à 4 s
      pour `/stats` sur 10 M messages, environ 2 Kio stockés par message) ; réponses depuis un port autre que 1900
      non vues ; ordre des appareils à égalité selon `rowid` ; détail d'appareil coupé par la hauteur de
      `ExpandableList` à 375 px ; graphe facultatif.
- [x] **P5.20** `refactor/view-shared-parts` — Suivis transverses de la vague 5.A, avant les onglets SIP, FTP et
      Telnet : composant commun d'en-tête de colonne repliée sous plage (en-tête court + ligne « Session entière »)
      appliqué à SMB, ARP, Ethernet, SSDP et aux autres usages ; `ExpandableList`, `FilterChip` et `useDebounced`
      (deux copies) remontés dans `ui/src/components/` ; `MacAddress` partagé entre ARP et Ethernet.
      Fusionné le 2026-11-23 (74f3d92) : `WholeSessionHeader` / `WholeSessionLine` (variante `inline`) /
      `wholeSessionHeader()` pour `DataTable`, `ExpandableList` (identifiants de détail par index, clés texte
      permises), `FilterChip`, `lib/useDebounced`, `MacAddress` / `MacText` (i18n `macAddress.*`) ; compteurs
      Ethernet à 112 px sous plage. Suivis : trois formes de la mention à 375 px (note, ligne, parenthèses) ;
      « Session entière » sur deux lignes dans le détail SMB de Servers à 1280 px ; formes « (session entière) »
      de Credentials et Open Ports non converties.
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
      Suivis : `/sip/stats` linéaire (environ 280 ms à 1 M de messages, agrégats précalculés au-delà) ; clé Digest
      non token qui récupère du texte (`response=abc secret, nonce=`) et mot de passe d'URI coupé par une borne
      (malformés, en clair dans le brut) ; raison d'un statut = `min(reason)` ; vue vide si l'étape `sip` n'a pas
      tourné (indicateur « en attente » à prévoir, comme Network) ; SIP sur autre port ou WebSocket non vu ; détail
      d'un appel qui défile dans la liste à 375 px (comme SSDP) ; octets RTP en compte exact ; badges de méthode
      en couleur d'accent.
      Suivis transverses de la vague : `<pre>` brut de SSDP encore en `max-h` (défilement imbriqué, corrigé dans
      SIP et FTP) ; pastille de `Badge` invisible sur une rangée dépliée ; scratchpad partagé entre agents (noms de
      journaux uniques).
- [x] **P5.7** `feat/compressed-captures` — Lecture `.zst` et `.lz4` (`netsift-capture`), comme `.gz` ; en
      parallèle de n'importe quelle vague.
      Fusionné le 2026-11-22 (ADR-029 : `ruzstd`, blocs `lz4_flex` et couche frame LZ4 écrite d'après la spec,
      fenêtre zstd bornée à 32 Mio, détection par magic). Suivis de revue : mot de bloc LZ4 `0x80000000` lu comme
      bloc vide (la référence y voit un marqueur de fin ; entrée forgée seulement) ; tests manquants des blocs LZ4
      non compressés en mode chaîné et de l'erreur `content size mismatch` ; `skip_leading_frames` accepte un pcap
      non compressé précédé d'une trame ignorable ; taille de contenu zstd non comparée sans somme de contrôle ;
      fichier compressé sans suffixe connu sans indication dans Sources (exposer le codec dans l'API) ; `panic!`
      internes de ruzstd -> campagne `./x.sh fuzz capture` longue avant la prochaine release ; snapshot de
      déterminisme lié aux versions des encodeurs (le dire dans le test) ; budget mémoire global des lecteurs en
      fusion k-voies (64 x 32 Mio en zstd, pire cas déjà dépassé par `MAX_PACKET_LEN` x `max_open`).

### Vague 5.B — Protocoles à flux et fichiers (parallèle, après 5.A)

- [x] **P5.8** `feat/ftp` — Référence `private/ftp.png`. Sessions de contrôle en transcription (commandes, réponses,
      arguments mis en évidence, `PASS` masqué par défaut comme dans Credentials), canal de données associé
      (PORT/PASV/EPRT/EPSV), fichiers transférés extraits dans `objects` (taille, sens, nom).
      Fusionné le 2026-11-23 (555b1a4, ADR-032) : contrôle et canal de données appariés par l'analyseur sans routage
      spécial (`shard_hash` ignore les ports, même paire d'adresses exigée, attentes expirées à 60 s), FXP et hôte
      tiers jamais associés, test d'équivalence chunks et 1/4/7 shards ; transcription bornée, `PASS`/`ACCT` secrets
      (aussi ligne non reconnue après 331/332) ; fichiers complets dans `objects` (`objects.source`, budget 128 Mio
      partagé), visibles dans Pictures ; `/objects` sous plage plus rapide qu'avant (`IN (… UNION ALL …)`).
      Suivis : stats `/objects` sur une large plage 497 ms (600 ms avant) ; stats des sessions linéaires (~2 s pour
      1 M de sessions) ; bornes par shard modestes sur une paire très chargée (292 contrôles à 14 shards) ; fuzz à un
      seul flux (appariement et budget non fuzzés) ; FTP sur port non standard non détecté ; `LPRT`/`LPSV` ; Pictures
      affiche « Hôte / Type déclaré : Inconnu » pour un objet FTP et garde l'aide « URL or host » ; extension `.bin`
      des documents non image (P5.11).
- [x] **P5.9** `feat/telnet` — Référence `private/telnet.png`. Sessions en transcription (négociation d'options retirée,
      échos fusionnés, bornée), identifiants login/password vers Credentials (masqués).
      Fusionné le 2026-11-23 (3043b07) : décodeur IAC incrémental borné (cible de fuzz `telnet`), transcription
      bornée (64 Kio, 2 000 lignes, budget de 32 Mio par shard imputé au maximum atteint), échos fusionnés,
      identifiants par invite (en, fr, de, es, pt, nl) et par saisie sans écho sous `WILL ECHO` jugée sur la réponse
      du serveur ; mot de passe jamais dans le texte stocké (colonne `secrets`, recomposé par le détail seul), y
      compris après un trou de réassemblage. Suivis : fuites documentées (frappe anticipée, invite absente ou non
      reconnue sans écho négocié, mot de passe tapé à `login:`) ; budget par shard et non global (ADR-023) ;
      recherche `q` linéaire en volume de texte (FTS si besoin) ; option « déplié au départ » d'`ExpandableList` ;
      session tronquée longue à parcourir dans la liste de 640 px ; pastille de `Badge` invisible sur une rangée
      dépliée (`bg-subtle`, composant commun, aussi FTP et SIP) ; écrans plein écran non rejoués.
- [~] **P5.10** `feat/wifi` — **Reprise le 2026-12-09** à la demande de l'utilisateur. Abandonnée le 2026-12-02
      parce que l'agent (modèle Opus) était arrêté par un garde-fou trop sensible sur la partie handshakes WPA /
      hc22000 ; l'utilisateur confirme qu'un agent sous modèle **Sonnet**, cadré par une spec écrite par
      l'orchestrateur, implémente la fonctionnalité sans ce faux positif. Analyse forensique **hors ligne**
      strictement : lit ce qui est déjà dans la capture, n'ajoute aucune capacité offensive (ni capture live, ni
      injection, ni désauthentification, ni cassage) ; l'export hc22000 est un reformatage des octets du handshake
      présents dans la capture, de même nature que l'export NTLM -> hashcat 5500/5600 déjà livré. Spec écrite :
      `docs/specs/wifi.md`. Découpage en deux phases comme MQTT-SN / IBM MQ : phase 1 dissection (corps des trames de
      gestion, EAPOL/802.1X, formateur hc22000) + fixtures + fuzz ; phase 2 analyseur + store + API + vue à 5
      sous-onglets + démo + équivalence. Références `private/wifi-1-handshakes.png` à `wifi-5-probe-requests.png`,
      OUI de P5.4, décodage 802.11/radiotap existant (`netsift_dissect::wifi`). Entrée désactivée de la barre
      latérale à activer.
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
      Suivis : `/mqtt/stats` (723 ms) et racine de l'arbre des topics (633 ms) sous une plage de la moitié de la session
      (agrégats de topics relus à chaque requête ; passer par la base des plages de P5.2b) ; brokers absents des onglets
      Servers et Open Ports ; jeton passé en nom d'utilisateur affiché en clair ; ajout additif de
      `mqtt.connections_unfollowed` dans `meta` à rendre idempotent si une reprise d'import apparaît (P5.13).
      Avis RUSTSEC-2026-0594 (`cookie` 0.18.2, tiré par tauri/wry), publié après la CI précédente, a fait échouer le job
      « Licences et avis de sécurité » de 42a9576 : corrigé par `cookie` 0.18.3 (97e6958, `fix/cookie-advisory`).
      Suivi : `./x.sh check` ne fait pas échouer le gate sur un avis de sécurité alors que la CI le fait.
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
      Suivis : `tokio` en dépendance normale des crates de vues pour leurs seuls tests ; règle « reqwest seulement
      dans `api-online` » à imposer par `deny.toml` (`[bans]`, `wrappers`) ; fichier `.part` d'un téléchargement de
      mise à jour laissé dans le dossier choisi si l'arrêt tombe entre sa création et la prise du garde (déjà sur
      `main` avant le découpage, décrit dans `netsift-api-online/src/updates/tests.rs`).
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
      Suivis : `netsift-engine` et `netsift-api-files` recompilent à chaque modification d'un groupe (ils dépendent de
      l'assemblage) ; `ModuleRows` reste une liste centrale du socle ; `Assembly::CORE_ONLY` réservé aux tests ;
      `./x.sh check` ne voit pas les crates retirées (yanked) tant que l'index en cache n'est pas rafraîchi (incident
      `pin-project-lite` du 2026-12-02, 8558a9b).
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
      Suivis : mesurer le coût de `lift` au prochain `./x.sh bench` sur machine au repos (estimé < 1 %) ;
      `Credential` non boxé (environ 270 octets déplacés par enregistrement).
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
      Suivis de revue : une vue nommée comme une clé i18n hors vue (`session`, `settings`...) ou un type d'identifiant
      déclaré par deux protocoles est écrasé sans erreur (test à ajouter dans `ui/src/views/registry.test.ts`) ;
      `scripts/ct/shots.sh` affiche « Vue inconnue » sur une erreur de compilation d'un fichier de captures ; noms
      des fichiers de graines renumérotés (contenus identiques).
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
      Suivis : passerelles sous une plage de la moitié de la session au-delà de 300 ms (206-396 ms) ; libellé stocké
      `mqtt_sn` (et `ibm_mq`) au lieu du tiret de la spec.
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
      équivalence 1/4/7 shards, fuzz. Suivis : gestionnaires (260-480 ms) et files (410 ms) au-delà de 300 ms sur la
      session entière (page de 50 pour les files, index couvrant ou étape idempotente) ; `Debug` manuel de `Side.buf` et
      `Probe.data` ; segments de continuation inutilement en tampon ; chemins de budget atteint non testés ; lien « Voir
      aussi IBM MQ » dans MQTT ; validation sur une capture réelle.

### Vague 5.C — Vues d'agrégation (après 5.A et 5.B)

- [x] **P5.11** `feat/documents` — Référence `private/documents.png`. Objets hors images (PDF, Office, archives,
      exécutables) venus d'HTTP, SMB et FTP : liste avec type, taille, origine, empreinte ; téléchargement
      seulement, jamais rendus dans la webview (ADR-016).
      Fusionné le 2026-12-06 (225f3a6, ADR-039) : HTTP retient aussi les PDF, RTF, ZIP, OLE, archives et exécutables
      (PE vérifié jusqu'à `PE\0\0`) avec le budget des images ; classement à la fin de l'import (étape `objects` v2, par
      lots, lectures bornées sans décompression : format, catégorie, nom trompeur), migration 2000 ; vue Documents
      (filtres, statistiques, détail, téléchargement en pièce jointe seulement, `.bin` ajouté aux exécutables, HTML, SVG,
      XML et Office à macros) ; démo et fixtures. SMB non couvert : tâche P5.25.
      Suivis : statistiques sous une plage de la moitié de la session au-delà de 300 ms (à remesurer sur machine calme) ;
      pas de cible de fuzz pour le classeur (crate `fuzz/` sans dépendance au store) ; objet classé sans blob jamais reclassé.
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
      `flows_src_ip`/`flows_dst_ip`, index client HTTP, TLS et DNS, `INDEXED BY` vérifié avec repli). Suivis : filtre
      d'hôte complet dans Credentials ; index par adresse sur `objects` ; coût de la migration à la première ouverture
      d'une grosse session ancienne (non mesuré) ; serveur à 200 000 transactions HTTP au-delà de 300 ms.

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
      Suivis : un ajout rejoue toutes les étapes sur toute la session (coût de la phase `finalizing`) ; budget des objets
      repart à zéro à chaque ajout ; très courte fenêtre entre le dernier contrôle du drapeau dans `upgrade` et le
      lancement des étapes ; pas de test moteur d'un échec avant la première écriture.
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
      `netsift report`, vue « Rapports ». 5 s et 16 Mio pour le rapport technique d'une session de 5 Go. Suivis : le
      rapport n'expose pas encore les fichiers SMB ni MQTT chiffré ; aide de l'étendue qui répète « Toute la session ».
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

- [ ] **P6.0** `docs/followups-triage` — Vérifier dans le code chaque suivi des phases 0 à 5 (sections « Suivis »,
      « Suivis de revue », « Limites », « À vérifier ») : réglé -> retiré ; ouvert -> rattaché à une tâche de la
      phase 6 (ajouté à sa description) ou listé dans un reliquat « non planifié » en fin de phase, avec sa source
      (tâche et date). Les blocs « Suivis » des phases 0 à 5 sont ensuite remplacés par un renvoi vers la phase 6, les
      descriptions de tâches fusionnées restent intactes. Documentation seulement, aucun code. Livrable relu par
      l'orchestrateur avant de lancer 6.A.

### Vague 6.A — Robustesse et outillage (parallèle, après 6.0)

- [ ] **P6.1** `fix/invisible-chars` — Caractères bidi (U+202A-202E, U+2066-2069, U+200E/F), de largeur nulle et de
      contrôle dans tout texte venu d'une capture (HTTP, DNS, SSDP, SIP, TLS, FTP, Telnet, MQTT, IBM MQ, SMB) :
      composant ou fonction commune d'affichage côté UI qui les rend visibles (`[U+XXXX]` ou marque discrète) et
      empêche un nom ou une URL de s'afficher autrement que sa valeur, sur le modèle de `netsift-report/src/text.rs`
      (ADR-045) ; copie de la valeur brute inchangée. Recensement des vues, tests UI, captures `shots` des vues
      touchées.
- [ ] **P6.2** `chore/gate-parity` — `./x.sh check` échoue sur un avis de sécurité comme la CI (licences et avis) et
      rafraîchit l'index pour voir les crates retirées ; `scripts/ct/*.sh` dans la liste shellcheck de la CI ; `clean`
      (et `.origin`) dans `x.ps1` ; test de collision dans `ui/src/views/registry.test.ts` (vue nommée comme une clé
      i18n hors vue, type d'identifiant déclaré par deux protocoles) ; `scripts/ct/shots.sh` qui affiche l'erreur de
      compilation au lieu de « Vue inconnue ».
- [ ] **P6.3** `feat/exports-housekeeping` — Liste et suppression des fichiers de `<données>/exports/` depuis l'UI
      (PCAP et rapports), purge des fichiers d'un job annulé ou en échec ; confirmation de fermeture du desktop pendant
      un export ou un rapport ; nettoyage des `.part` orphelins (téléchargements GeoIP et mises à jour) ;
      `settings.json` lu champ par champ (un champ mal typé ne remet plus tout à défaut) et fichier temporaire à nom
      unique.
- [ ] **P6.4** `test/fuzz-gaps` — Cible de fuzz du classement des documents (P5.11, sans dépendre du store depuis
      `fuzz/` : extraire la partie pure) ; fuzz de l'appariement contrôle/données FTP et des budgets (P5.8) ; campagne
      longue `capture` pour les `panic!` internes de ruzstd (P5.7), résultats dans `docs/FUZZING.md`.

### Vague 6.B — Performance (2 en parallèle au plus, après 6.A)

Préalable (orchestrateur) : `./x.sh bench` sur machine au repos, liste à jour des requêtes au-delà de 300 ms dans
`docs/PERFORMANCE.md` ; les tâches ci-dessous sont ajustées à cette mesure.

- [ ] **P6.5** `perf/messaging-ranges` — Sous une plage de la moitié de la session : `/mqtt/stats` (environ 720 ms) et
      racine de l'arbre des topics (environ 640 ms) par la base des plages (P5.2b) ; passerelles MQTT-SN (206-396 ms) ;
      gestionnaires (260-480 ms) et files (410 ms) d'IBM MQ ; `/sip/stats` linéaire (agrégats précalculés).
- [ ] **P6.6** `perf/files-traffic` — Statistiques `/objects` et Documents sous large plage ; `/dns/servers` sous plage
      (1,39 s à 6 jours mesurée en P5.2b, à remesurer) ; SSDP (`/ssdp/devices` en N+1, `/stats` sous réflexion) ;
      inondation de MAC aléatoires dans Ethernet (`count(DISTINCT)`, `q LIKE`) ; statistiques des sessions FTP.
- [ ] **P6.7** `perf/incremental-append` — Un ajout de chunks (ADR-040) ne rejoue plus toutes les étapes de fin
      d'import sur toute la session : étapes incrémentales quand c'est possible, budget des objets qui ne repart plus
      de zéro ; équivalence « A puis B » / « A+B » conservée table par table. Après P6.5 et P6.6.

### Vague 6.C — Compléments fonctionnels (parallèle, après 6.A)

- [ ] **P6.8** `feat/report-coverage` — Rapports (ADR-045, ADR-046) : fichiers SMB (P5.25), MQTT chiffré (P5.15b),
      MQTT-SN et IBM MQ, avec règles de risque testées si besoin ; aide de l'étendue qui répète « Toute la session ».
- [ ] **P6.9** `feat/servers-brokers` — Brokers MQTT et gestionnaires IBM MQ dans Servers (rôle et preuves, ADR-017) et
      Open Ports ; serveur DHCP pirate signalé (incohérence option 54 / adresse source, P3.8).
- [ ] **P6.10** `feat/watch-rotation` — Surveillance de dossier (ADR-041) : noms réutilisés (`tcpdump -C -W`),
      compression après rotation, action « Terminer la surveillance » qui ajoute les derniers chunks fermés.
- [ ] **P6.11** `feat/protocol-detection` — Détection hors port connu de FTP et SIP (heuristique stricte, comme MQTT) ;
      STARTTLS (SMTP, IMAP, POP3, FTP) vu comme passage en TLS dans la session et l'onglet TLS.

### Vague 6.D — Finition de l'UI (après 6.A, relue par `ui-reviewer`)

- [ ] **P6.12** `fix/ui-mobile` — Défauts à 375 et 768 px relevés par les revues : défilements imbriqués, tableaux
      faits main (DNS, Open Ports, Servers, SMB, Credentials) en mode cartes de `DataTable`, frise des chunks lisible et
      trou d'un fichier manquant visible, détails qui défilent dans la liste (SSDP, SIP), placeholders et badges coupés.
- [ ] **P6.13** `fix/ui-consistency` — Une seule forme de la mention « Session entière » (y compris Credentials et
      Open Ports) ; pastille de `Badge` visible sur une rangée dépliée ; couleurs distinctes SMB/NetBIOS et DNS/DHCP ;
      voile des dialogues visible en sombre ; « Captures » hors de l'intitulé « Session » de la barre latérale ;
      alignement des cartes de Paramètres ; libellé de `StatCard` tronqué avec infobulle. Après P6.12.
