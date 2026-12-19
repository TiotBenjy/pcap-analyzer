# WiFi (802.11)

Groupe `local` (couche 2, à côté d'ARP, Ethernet, SSDP). Branche `feat/wifi`, tâche P5.10.

## Références

`docs/reference/private/wifi-2-access-points.png`, `wifi-3-broadcast.png`, `wifi-4-client-to-client.png`,
`wifi-5-probe-requests.png`. On reprend les **fonctionnalités**, pas le style (voir `docs/UI_GUIDELINES.md`).
Le bouton flottant « To Details » et les emoji des onglets de la référence ne sont pas repris ; les icônes
viennent de `lucide-react`.

**Périmètre réduit (décision utilisateur du 2026-12-09)** : le sous-onglet « WPA Handshakes » de la
référence (`wifi-1-handshakes.png`) et l'export hc22000 sont **hors périmètre** et ne sont pas implémentés
(les garde-fous automatiques des modèles bloquent cette partie, quel que soit le modèle). Cet onglet ne fait
donc **aucune** extraction de handshake, de nonce, de MIC, de PMKID ni d'EAPOL, et ne produit aucun export de
clé. Il se limite à l'inventaire des trames de gestion et de la topologie 802.11.

## But

À partir des trames 802.11 déjà décodées (`netsift_dissect::wifi`, radiotap + en-tête MAC), donner une vue
d'inventaire du trafic sans-fil présent dans la capture, en quatre sous-onglets :

1. **Access Points** — les BSSID vus en beacon / probe response, avec constructeur (OUI, P5.4), SSID, canal
   et chiffrement annoncé.
2. **Broadcast** — les émetteurs de trames à destination broadcast/multicast, groupés par MAC source
   (constructeur), avec compte.
3. **Client To Client** — les trames échangées directement entre deux stations non-AP, groupées par MAC.
4. **Probe Requests** — les requêtes de sonde client -> SSID recherché.

## Données

### Dissection (crate `netsift-dissect`, pur, fuzzable, sans I/O)

L'en-tête MAC 802.11 est déjà décodé (`WifiInfo` : type/sous-type, adresses, `bssid`, `protected`,
`to_ds`/`from_ds`, QoS...). À ajouter, tout borné et sans panique sur entrée hostile
(`forbid(unsafe_code)`, pas d'`unwrap`/indexation directe ; helpers `bytes.rs`) :

- **Corps des trames de gestion** `wifi::mgmt` : beacon (sous-type 8), probe response (5), probe request
  (4), association request (0). Paramètres fixes (Capabilities pour beacon/proberesp) puis éléments
  d'information (IE) à TLV `(id, len, data)` bornés. Extrais : SSID (IE id 0, longueur <= 32, octets bruts
  conservés tels quels — nettoyage bidi/invisibles côté UI, cf. P6.1), canal (DS Parameter Set, IE id 3), et
  le **chiffrement annoncé** déduit de RSN (IE id 48), WPA (vendor-specific IE id 221, OUI `00:50:F2` type 1)
  et du bit Privacy des Capabilities : `open` / `wep` / `wpa` / `wpa2` / `wpa3` (classification simple, sans
  détail des suites). Pas d'allocation proportionnelle à un champ de longueur non vérifié ; IE tronqué ignoré.

Aucune lecture d'EAPOL ni du contenu chiffré : on ne décode que les en-têtes de gestion en clair.

### Analyseur (`netsift-analyze-local`, `LocalRecord::Wifi`)

Modèle : ARP (`arp.rs`) et Ethernet (`ethernet.rs`). Les trames 802.11 sans couche IP (gestion, contrôle,
données non IP ou chiffrées) atteignent toutes le shard 0 dans l'ordre de capture (`netsift_flow::shard_hash`
= 0) ; une trame de données en clair qui porte de l'IP (LLC/SNAP) va au shard de sa paire d'adresses IP, si
bien que les deltas d'une même ligne (lien client à client, émetteur broadcast) peuvent venir de plusieurs
shards. L'état est **par shard**, chaque décision est locale à la trame et les agrégats sont additifs et
commutatifs (modèle Ethernet : deltas bornés repliés par le store) : le résultat est identique quel que soit
le nombre de shards et le découpage en chunks (test d'équivalence 1/4/7 shards obligatoire, sur une capture
qui contient aussi des trames de données IP).

Trames corrompues : une trame dont radiotap signale un FCS invalide, ou dont l'en-tête radiotap ou 802.11 ne
se décode pas (en-tête tronqué), est ignorée en entier. Ses adresses et son corps ne sont pas fiables, et une
seule trame lue de travers laisserait un SSID ou un canal fantôme durable (le store garde le maximum).

- **Access points** : repliés par BSSID (SSID, canal, chiffrement, compte de beacons/probe-resp, premier/
  dernier ts). Un SSID vide ou fait uniquement d'octets NUL est un réseau masqué (pas de nom). Si un AP
  change de nom ou de canal pendant la capture, la ligne garde le **plus grand** SSID (octets bruts) et le
  plus grand canal vus, et le chiffrement le plus fort : c'est le choix qui rend la fusion des deltas
  commutative (indépendante de l'ordre et des shards), pas le dernier vu.
- **Probe requests** : repliées par (STA, SSID), compte. Un élément SSID présent et vide est une sonde
  générique (wildcard) ; une probe request sans élément SSID, ou avec un élément tronqué ou trop long, ne
  produit pas de ligne.
- **Broadcast** : émetteurs de trames à destination broadcast/multicast (adresse 1 = `ff:ff:ff:ff:ff:ff` ou
  bit multicast) repliés par **émetteur radio** (adresse 2, transmitter), compte. Conséquences : une trame
  broadcast relayée par un AP (`from_ds`) est comptée pour l'AP, pas pour la station d'origine (adresse 3) ;
  une trame montante `to_ds` vers l'AP a pour adresse 1 le BSSID (unicast) et n'est donc pas comptée, même si
  sa destination finale (adresse 3) est broadcast.
- **Client to client** : trames data `to_ds=from_ds=0` entre deux stations dont aucune n'est le BSSID de la
  trame (adresse 3) et dont la destination n'est ni broadcast ni multicast, repliées par paire (MAC source,
  MAC cible), compte. Le critère est local à la trame (pas de « BSSID connu » global) : le résultat ne dépend
  ni de l'ordre ni du découpage.

Le constructeur (OUI) est résolu comme pour Ethernet/ARP (table IEEE de P5.4, `oui.rs`). Bornes mémoire :
nombre d'entrées en attente plafonné par carte et par shard (`WifiConfig::max_pending`, modèle Ethernet) ;
une carte pleine est vidée vers le store (deltas additifs) au lieu de perdre des entrées, rien n'est donc
abandonné ni compté dans `meta`.

### Store (`netsift-store-local`, migration `1700_wifi.sql`)

Tables (plage 1700) : `wifi_access_points`, `wifi_probe_requests`, `wifi_broadcast`, `wifi_client_links`.
Index sur toutes les colonnes filtrables/triables. Plages temporelles ADR-030 si pertinent (messages
ponctuels par chevauchement). Aucune donnée sensible (ni secret ni clé) n'est stockée.

### API (`netsift-api-local`, routes `/wifi/...`)

- `GET /sessions/{id}/wifi/access-points` — liste paginée (keyset), filtres `q` (BSSID, SSID, constructeur)
  et `encryption` (rang 0 ouvert .. 4 WPA3).
- `GET /sessions/{id}/wifi/broadcast`, `/wifi/client-links` (filtre `mac`, source ou cible),
  `/wifi/probe-requests` — listes paginées, filtre `q`, tri `sort=frames|first_seen|last_seen`.
- Paramètres invalides -> 400 avec un message propre au paramètre : `encryption` hors 0..4, `mac` qui n'est
  pas une adresse MAC (`aa:bb:..` ou `aa-bb-..`), `q` trop long. Les égalités de tri sont départagées par la
  clé naturelle (BSSID, MAC, (station, SSID), (source, cible)), jamais par l'ordre d'insertion qui dépend du
  nombre de shards ; chaque probe request porte un `id` unique (le SSID rendu en UTF-8 avec pertes ne l'est
  pas forcément).
- `GET /sessions/{id}/wifi/counts` : compteurs des 4 sous-onglets (en-têtes) ; le badge de la barre latérale
  (= somme des 4) vient de `/summary` (module `wifi`).
- Toutes les routes acceptent `from_us` / `to_us` (ADR-030) : une ligne repliée est gardée si sa période
  chevauche la plage, avec les compteurs de toute la session (colonnes « toute la session »).

DTO générés par ts-rs (`ui/src/api/types/`, ne pas éditer à la main).

## Mise en page (vue `ui/src/views/wifi/`)

En-tête de page standard (titre « WiFi », sous-titre = nom de session, compteur total). Quatre sous-onglets
dans l'ordre : **Access Points**, **Broadcast**, **Client To Client**, **Probe Requests**, chacun avec son
compteur. Tableaux en cartes sous `md` (pas de débordement horizontal à 375/768 px). Toute MAC via le
composant `MacAddress`/`MacText` partagé (P5.20) ; toute IP éventuelle via `Endpoint`.

- **Access Points** : `BSSID (constructeur), SSID=...`, canal et chiffrement.
- **Broadcast** : `MAC (constructeur)`, nombre de trames, première et dernière vue ; paginé serveur.
- **Client To Client** : une ligne par paire `source -> destination` (MAC et constructeur des deux), nombre de
  trames ; aplati plutôt que dépliable : la paire, que la référence montre en dépliant la source, est visible
  d'emblée, et un clic n'est plus nécessaire.
- **Probe Requests** : `MAC (constructeur) -> SSID`.

Filtres et sous-onglet actif reflétés dans l'URL (`tab`, `q`, `sort`, `encryption` ; valeurs par défaut
omises) ; les filtres appartiennent au sous-onglet et sont remis à zéro quand on en change. Le tri est une
liste dans l'en-tête de la carte (« Plus de trames », « Plus de requêtes » pour les probe requests, première
ou dernière vue) ; sous 768 px, le filtre de chiffrement devient une liste déroulante. Sous une plage, les
colonnes de compteurs et d'activité portent la mention « Session entière » (valeurs repliées à l'import) et,
sous 768 px, une note le dit. Entre 768 et 1280 px, la colonne « Première vue » est masquée pour que le
tableau tienne sans défilement horizontal. État vide et « non analysé » (session ancienne migrée) gérés comme
les autres vues.

## Démo, fixtures, tests, fuzz

- `netsift-fixtures` : un scénario WiFi synthétique (beacon avec SSID/canal/RSN, probe request, trames
  broadcast et client-à-client). Aucune capture réelle.
- `netsift-cli/src/demo/wifi.rs` : trafic de démonstration pour les captures Playwright.
- `netsift-engine/tests/ingest/wifi.rs` : équivalence fichier unique / chunks / 1-4-7 shards.
- `fuzz/` : cible `wifi` (dissection mgmt) ; graines dans `gen_corpus/wifi.rs`.

## Améliorations par rapport à la référence

- Constructeur (OUI) affiché partout où la référence ne le montre pas toujours.
- Chiffrement annoncé (WPA/WPA2/WPA3/WEP/Ouvert) sur les points d'accès.
- Pagination et virtualisation serveur ; responsive sans débordement ; aucun emoji.
- Caractères bidi/invisibles des SSID neutralisés à l'affichage (P6.1).

## Critères d'acceptation

1. `./x.sh -C <worktree> check` vert (fmt, clippy, tests Rust, lint/tests UI).
2. Dissection mgmt testée sur fixtures synthétiques, cible de fuzz 30 min sans crash.
3. Les 4 sous-onglets peuplés par la démo ; `./x.sh -C <worktree> shots wifi all` vert (en + fr, 4
   largeurs), captures relues (pas de débordement, pas de chevauchement).
4. Test d'équivalence import 1/4/7 shards et chunks vert.
5. Entrée WiFi de la barre latérale active (badge = somme des 4 compteurs) ; plus d'entrée désactivée.
