# Hosts (liste des hôtes et fiche par hôte)

Tâche ROADMAP P5.12 (`feat/hosts`). Décision : ADR-043 (où vivent les requêtes d'une fiche qui lit tous les
groupes). Complète P5.1 (composant `Endpoint`, point d'extension `ui/src/components/hostLink.ts`).

## Référence

Aucune : la plateforme d'origine n'a pas de fiche par hôte (le panneau de détail de Network en est l'ébauche).
La disposition ci-dessous est une proposition ; ses choix ouverts sont tranchés en fin de document.

## But

Répondre à « qu'a fait cet hôte et que sait-on de lui ? » sans parcourir quinze onglets : une fiche qui
réunit son identité (noms, MAC et constructeur, pays, catégorie d'adresse), son activité dans le temps et
par sens, ses pairs principaux, les services qu'il offre et les protocoles qu'il parle, ses requêtes DNS,
les identifiants et les fichiers qui le concernent, et ce que les autres onglets ont relevé à son sujet.
Toute adresse affichée dans l'application (`Endpoint`) y mène en un clic. Une liste des hôtes (recherche,
catégorie, pays, tri par volume) sert d'entrée à l'onglet.

## Données

Aucun analyseur nouveau : la fiche lit les tables existantes. Chaque section a sa route, servie par la crate
de vues du groupe qui possède ses tables (ADR-033, ADR-036, ADR-043) ; l'UI assemble les sections.

| Section | Groupe (crate de vues) | Route (`/sessions/{id}/...`) | Tables lues |
|---|---|---|---|
| Liste | `traffic` | `hosts`, `hosts/stats` | `hosts`, `host_traffic` |
| Identité, chiffres | `traffic` | `hosts/{ip}` | `hosts`, `host_traffic`, `conversations` |
| Activité dans le temps | `traffic` | `hosts/{ip}/timeline` | `flows` |
| Pairs | `traffic` | `hosts/{ip}/peers` | `conversations`, `hosts` |
| Services et protocoles | `traffic` | `hosts/{ip}/services` | `open_ports` (+ clients), `server_roles`, `conversations` |
| Identifiants | `traffic` | `credentials?host=` (route existante, filtre ajouté) | `credentials` |
| DNS et web | `web` | `hosts/{ip}/web` | `dns_messages` (+ `dns_fts`), `http_transactions`, `tls_sessions` |
| Couche liaison | `local` | `hosts/{ip}/local` | `hosts.macs`, `eth_macs`, `arp_bindings`, `ssdp_messages` |
| Fichiers | `files` | `hosts/{ip}/files` | `objects`, `smb_sessions`, `ftp_sessions` |
| Messagerie | `messaging` | `hosts/{ip}/messaging` | `mqtt_connections`, `mqttsn_sessions`, `sip_dialogs`, `telnet_sessions`, `mq_connections` |

`{ip}` : adresse IPv4 ou IPv6 (encodée dans l'URL), relue par `IpAddr` puis écrite sous sa forme canonique
(celle du stockage) ; une adresse invalide donne 400. Comme les autres routes d'analyse : 404 pour une session
inconnue, 409 pendant un import ou après un échec. Toutes acceptent la plage (`from_us`, `to_us`, ADR-030).

### Routes

- `GET /hosts?q=&category=&country=&sort=bytes|last_seen|address&limit=&cursor=` -> `Page<HostItem>` :
  adresse (`Endpoint`), MAC (au plus 16, `hosts.macs`), octets et paquets émis et reçus (`host_traffic`, 0 pour
  un hôte vu seulement en ARP), première et dernière activité. `q` : préfixe de l'adresse ou partie d'un nom
  (insensible à la casse, 1 à 256 octets) ; `category` : liste de catégories (ADR-009) ; `country` : code ISO
  alpha-2, ou `none` pour les adresses sans pays ; tri par volume total décroissant (défaut), dernière
  activité décroissante, ou adresse croissante (ordre du texte canonique). Pagination keyset, total exact.
- `GET /hosts/stats` -> `HostListStats` : nombre d'hôtes, effectifs par catégorie et par pays (pour les
  filtres), sur toute la session ou la plage, sans les autres filtres.
- `GET /hosts/{ip}` -> `HostSummary` : `Endpoint`, MAC, première et dernière activité, octets et paquets par
  sens, nombre de pairs distincts. 404 `not-found` si la session (ou la plage) ne connaît pas l'hôte.
- `GET /hosts/{ip}/timeline?points=` -> `HostTimeline` : `points` seaux (120 par défaut, 10 à 500) sur la
  période de la session, ou de la plage bornée à la session ; par seau, octets émis et reçus. Les flux de
  l'hôte (initiés ou reçus) sont lus par deux index couvrants ; le volume d'un flux est **réparti uniformément
  sur sa durée** (la base n'a pas de détail par paquet et par hôte) et seule la part dans la période compte.
  Plus le nombre de flux initiés et reçus qui chevauchent la période.
- `GET /hosts/{ip}/peers?limit=` -> `HostPeers` : nombre de pairs, et les `limit` (20 par défaut, 100 au
  plus) qui ont échangé le plus d'octets : `Endpoint`, octets par sens, protocoles des conversations.
- `GET /hosts/{ip}/services` -> `HostServices` : ports ouverts de l'hôte (au plus 200, par transport et
  port : service IANA, service détecté, bannière, clients distincts, première et dernière activité), rôles
  de serveur (vue Servers, ADR-017), protocoles de ses conversations comme client et comme serveur.
- `GET /credentials?host=<ip>&limit=` (route existante) : le filtre `host` retient les entrées dont l'hôte est
  le client ou le serveur. Jamais de secret (ADR-019) ; la fiche n'affiche que protocole, type, identité,
  état du secret, pair et nombre d'observations.
- `GET /hosts/{ip}/web` -> `HostWeb` :
  - DNS émis (`dns_messages` où l'hôte est le client, avec question) : nombre de requêtes, noms distincts,
    erreurs, les 10 noms les plus demandés (nombre, erreurs, type le plus fréquent) ;
  - noms qui résolvent vers l'adresse (réponses A, AAAA, NB dont la valeur est l'adresse), avec leur
    protocole (DNS, mDNS, LLMNR, NBNS) : trouvés par l'index plein texte des réponses (`dns_fts`), au plus les
    2 000 réponses les plus récentes examinées, 20 noms ; recherche sautée pour un hôte sans nom (l'étape `dns`
    donne à chaque hôte les noms que ses réponses résolvent) ;
  - HTTP : les 10 hôtes (`Host`) les plus demandés par l'hôte client, les 10 servis par l'hôte serveur ;
  - TLS : les 10 SNI les plus demandés comme client, les 10 servis comme serveur ;
  - `activity` : lignes d'activité (voir plus bas) DNS, HTTP, TLS.
- `GET /hosts/{ip}/local` -> `HostLocal` : adresses MAC de l'hôte (`hosts.macs` et liaisons ARP) avec leur
  classe et constructeur (`eth_macs`, ADR-031 ; à défaut, la table embarquée n'est pas relue : constructeur
  inconnu), et `activity` ARP (messages émis, liaisons) et SSDP (annonces émises).
- `GET /hosts/{ip}/files` -> `HostFiles` : nombre et taille des fichiers extraits dont l'hôte est client ou
  serveur (images, autres), les 10 plus récents (nom, format, catégorie, taille, source, sens, pair), et
  `activity` SMB et FTP (sessions comme client et comme serveur).
- `GET /hosts/{ip}/messaging` -> `HostMessaging` : `activity` MQTT (connexions comme client ou courtier), MQTT-SN
  (sessions comme client ou passerelle, détaillées par le sous-onglet de MQTT), SIP
  (dialogues), Telnet (sessions), IBM MQ (connexions comme client ou gestionnaire de files).

Ligne d'activité (`HostActivity`, type commun de `netsift-api-core`) : vue de l'application qui la détaille
(`view`, identifiant de la barre latérale), protocole, rôle de l'hôte (`client`, `server`, `sender`), nombre et
unité (`messages`, `transactions`, `sessions`, `connections`, `dialogs`, `announcements`, `bindings`),
pairs distincts, première et dernière activité. Une ligne n'est émise que si son nombre est non nul. Ce sont
les « signalements » des autres onglets : simples à compter, ils renvoient vers la vue qui les explique.

### Plage temporelle (ADR-030)

- Liste, statistiques, identité, pairs et services lisent la base de la plage (`open_view`) : hôtes actifs
  dans la plage (copie de `hosts`), trafic, conversations, ports et rôles de la plage. Un hôte inactif dans
  la plage donne 404 sur `hosts/{ip}` : la fiche l'explique (« Aucune activité de cet hôte dans la plage »)
  et propose d'effacer la plage.
- Activité dans le temps : seaux sur la plage bornée à la session, flux qui la chevauchent, part du volume
  dans la plage.
- DNS, HTTP, TLS, SSDP, ARP (messages) : enregistrements ponctuels dans la plage ; identifiants, fichiers,
  sessions et connexions (repliés) : retenus s'ils chevauchent la plage, comptés en entier ; leurs compteurs
  (observations d'un identifiant, première et dernière activité d'un port) portent la mention « Session
  entière » (`WholeSessionHeader`).
- Constructeurs et classes des MAC : non filtrés (propriétés de l'adresse).

### Index (migration `2400_hosts.sql`, plage 2400-2499)

- `flows_host_src (src_ip, first_ts, last_ts, bytes_fwd, bytes_rev)` et
  `flows_host_dst (dst_ip, first_ts, last_ts, bytes_fwd, bytes_rev)`, couvrants pour la série d'un hôte ; ils
  remplacent `flows_src_ip` et `flows_dst_ip` (préfixes), supprimés : le coût net est celui des colonnes
  ajoutées.
- `http_transactions_client (client_ip, ts)` et `tls_sessions_client (client_ip, ts)` : HTTP et TLS d'un
  client (les côtés serveur ont déjà leur index).
- `dns_messages_client (client_ip, ts, qname, qtype, rcode, server_ip) WHERE has_query = 1`, couvrant pour les
  requêtes d'un client (compteurs, noms les plus demandés, serveurs) ; nommé par la requête après vérification
  de son existence, car SQLite lui préfère sinon un parcours par saut moins bon (`docs/perf/hosts.md`).
- Les autres tables lues par l'adresse ont déjà un index qui commence par elle (`conversations`,
  `open_ports`, `dns_messages_responder`, `arp_bindings`, `ssdp_messages_src`, `mqtt_connections_pair`,
  `mq_connections_client`...) ou sont petites (identifiants repliés, objets, sessions SMB, FTP, Telnet,
  dialogues SIP) et parcourues entières.

Index différés pendant l'import (ADR-023), créés par l'étape `indexes`, et à la première ouverture d'une
session existante (mise à niveau ADR-013). Aucune table nouvelle, aucune étape de fin d'import : la vue est
analysée dès que ses tables sources le sont, sessions anciennes comprises.

### Performance

Cible : moins de 300 ms par section sur une grosse session, plage comprise (hors première construction de la
base d'une plage, ADR-030). Une requête par section plutôt qu'une requête unique : les sections se chargent en
parallèle, une section lente ne retarde pas les autres, une section repliée n'est pas demandée. Les listes
sont bornées (top 10, 20, 200) ; seule la série lit tous les flux de l'hôte, par index couvrant. Mesures :
`docs/perf/hosts.md`.

## Mise en page

### Liste (`/sessions/{id}/hosts`)

1. En-tête de page : « Hosts », nom de la session, compteur (hôtes de la session ou de la plage).
2. Une carte « Hosts » : bande de filtres (recherche adresse ou nom, catégories en `MultiSelect`, pays en
   liste déroulante avec effectifs, puces des filtres actifs), action de tri (`SegmentedControl` : Volume,
   Récents, Adresse). Tableau `DataTable` : hôte (`Endpoint`, nom et adresse empilés), catégorie, MAC (première,
   `+n`), émis, reçus (octets, paquets en infobulle), dernière activité. Ligne cliquable : ouvre la fiche
   (les adresses des lignes sont sans lien, voir plus bas). Page de 100, « Afficher plus ».
3. Filtres reflétés dans l'URL (`q`, `category`, `country`, `sort`) : le retour depuis une fiche retrouve la
   liste telle qu'elle était.

### Fiche (`/sessions/{id}/hosts/{ip}`)

En-tête : lien « Hosts » (retour à la liste), titre = premier nom, sinon l'adresse ; sous-titre = adresse
(mono, copie), drapeau et pays, badge de catégorie, badges des rôles de serveur. Ligne d'ancres vers les
sections (navigation interne, `flex-wrap`).

Sections, dans l'ordre, chacune une `Card` **repliable** (bouton chevron dans l'en-tête, `aria-expanded`) :
l'état replié est mémorisé pour toutes les fiches (préférence locale) et une section repliée n'envoie pas sa
requête.

1. **Identité** : quatre `StatCard` (émis, reçus, pairs, flux), puis une liste de définitions : adresse,
   noms (tous, repliés au-delà de 5), MAC avec constructeur et classe (`MacAddress`), première et dernière
   activité.
2. **Activité dans le temps** : aires empilées émis / reçus (ECharts SVG, 320 px), axe du temps de la
   session ; état vide si aucun flux.
3. **Pairs** : `BarList` à deux segments (émis, reçus) : libellé = `Endpoint` (lien vers la fiche du pair),
   valeur = total ; protocoles en badges sous le libellé ; « n autres pairs ».
4. **Services et protocoles** : ports ouverts en tableau (port et transport, service, détecté en ambre s'il
   diffère, clients, bannière tronquée avec infobulle), rôles de serveur, protocoles comme client et comme
   serveur (badges). Lien vers Open Ports et Servers.
5. **DNS et web** : chiffres DNS (requêtes, noms, erreurs), top des noms demandés (`BarList`), noms qui
   résolvent vers l'adresse ; hôtes HTTP et SNI TLS demandés et servis (listes classées). Liens vers DNS, HTTP,
   SSL/TLS.
6. **Identifiants** : nombre, puis jusqu'à 10 lignes (protocole, type, identité, état du secret en badge,
   rôle et pair) ; aucun secret, aucun bouton Révéler ; lien « Ouvrir Credentials ».
7. **Fichiers** : nombre et taille (images, autres fichiers), 10 plus récents (nom tronqué, format, taille,
   source, sens : « reçu de » / « envoyé à » le pair) ; liens vers Pictures et Documents. Jamais d'aperçu.
8. **Autres protocoles** : lignes d'activité de `web`, `local`, `files`, `messaging` réunies, triées par vue :
   protocole, rôle, nombre et unité, pairs, période, lien vers la vue.

État de chaque section : squelette de sa taille finale, vide explicite (« Aucun port ouvert observé »),
erreur avec « Réessayer », sans effet sur les autres sections.

### Comportement par largeur

- **375 px** : une colonne ; ancres sur plusieurs lignes ; `StatCard` en 2 x 2 ; tableaux en cartes
  (`DataTable cards`) ; libellés de `BarList` tronqués avec infobulle ; titre de fiche tronqué (infobulle) et
  adresse coupée à n'importe quel caractère (IPv6).
- **768 px** : une colonne ; `StatCard` en 4 x 1 ; tableaux en lignes.
- **1280 px** : identité et activité sur toute la largeur, puis grille de deux colonnes : Pairs | Services,
  DNS et web | Identifiants, Fichiers | Autres protocoles.
- **1920 px** : même grille (contenu limité à 1 600 px par le shell) ; les colonnes s'élargissent, aucune
  troisième colonne (les listes classées deviendraient trop étroites pour leurs libellés).

### Lien depuis les autres vues

Le layout de session pose une seule fois `HostLinkContext` : tout `Endpoint` devient un bouton qui ouvre la
fiche de son adresse dans la session courante (plage conservée par l'URL). Un `Endpoint` placé dans un
élément déjà interactif passe en **mode sans lien** (texte seul, comme avant P5.12) : prop `link={false}`, ou
le composant `NoHostLink` qui coupe le lien pour un sous-arbre. `DataTable` (lignes cliquables), `BarList`
(lignes sélectionnables) et les en-têtes de cartes dépliables des vues (Credentials, DNS...) l'appliquent ;
la fiche d'un hôte n'a pas de lien vers elle-même. Les infobulles et la copie restent inchangées.

## Améliorations

- Le panneau de Network garde son résumé et gagne un lien « Ouvrir la fiche ».
- Pas de graphe sur la fiche : les pairs en barres se lisent mieux qu'un graphe en étoile.

## Critères d'acceptation

- Store : tests sur sessions synthétiques (`netsift-fixtures`, et lignes écrites directement) pour chaque
  section : liste (filtres, tris, pagination, hôte sans trafic), résumé, série (répartition d'un flux sur
  plusieurs seaux, bornes de la plage), pairs, services, DNS (requêtes, noms résolus), HTTP et TLS par client,
  fichiers, activité de messagerie ; instantanés `insta` des sorties structurées.
- API : routes testées par crate (`netsift-api-testkit`, session importée d'un pcap synthétique), adresse
  invalide (400), hôte inconnu (404), plage disjointe (404 ou listes vides), IPv6.
- UI : tests Vitest de la liste (filtres dans l'URL), de la fiche (sections, repli, hôte absent de la plage) et
  du mode sans lien d'`Endpoint` (aucun bouton imbriqué dans un bouton).
- Captures : `ui/tests/visual/views/hosts.spec.ts` : liste, fiche, fiche sous plage, fiche d'un hôte IPv6,
  hôte au nom très long ; `./x.sh shots hosts all` vert ; `shots credentials` et `shots connections` sans
  régression.
- Mesures dans `docs/perf/hosts.md` (sections sur une session synthétique de plusieurs centaines de milliers de
  flux, session et plage).

## Questions ouvertes

1. **Chemin de la fiche** : `/hosts/{ip}` (chemin) ou `/hosts?ip=` (paramètre) ? Recommandation : le chemin,
   lisible et propre à la fiche ; le manifeste de vue gagne un champ `subPaths` (routes supplémentaires du
   même module), sans liste centrale. **Appliqué.**
2. **Où agréger** : une route par section dans la crate du groupe qui possède les tables, ou une agrégation
   dans `netsift-api` ? Recommandation : par section et par groupe (ADR-043). **Appliqué.**
3. **Volumes dans le temps** : répartir le volume des flux sur leur durée à la lecture, ou ajouter une table
   par hôte et par minute remplie en fin d'import ? Recommandation : à la lecture, avec index couvrants ; une
   table par hôte et par minute coûterait à chaque import (et à chaque ajout de chunks) pour une fiche ouverte
   de temps en temps. À revoir si la mesure dépasse 300 ms. **Appliqué.**
4. **Source de chaque nom** : `hosts.names` réunit DNS, NBNS et DHCP sans dire d'où vient un nom.
   Recommandation : ne pas changer `hosts` ; la fiche liste les noms réunis dans l'identité, et la section DNS
   dit lesquels résolvent vers l'adresse et par quel protocole. **Appliqué.**
5. **Adresses dans un élément interactif** : lien quand même (bouton imbriqué) ou texte ? Recommandation :
   texte (mode sans lien) ; la ligne ou la carte ouvre déjà un détail où l'adresse est un lien. **Appliqué.**
6. **Identifiants filtrés par hôte dans Credentials** : la fiche lit `credentials?host=`, mais la vue
   Credentials ne filtre pas encore par hôte (statistiques et chemins non filtrés). Recommandation : le lien
   ouvre Credentials sans filtre ; un filtre d'hôte complet de la vue est un suivi. **Appliqué.**
7. **Sections repliées** : état par fiche ou global ? Recommandation : global (préférence locale), section
   repliée sans requête. **Appliqué.**
8. **Hôtes sans trafic IP** (vus seulement en ARP) : dans la liste ? Recommandation : oui, volume 0, en fin de
   tri par volume. **Appliqué.**
