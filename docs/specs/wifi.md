# WiFi (802.11)

Groupe `local` (couche 2, à côté d'ARP, Ethernet, SSDP). Branche `feat/wifi`, tâche P5.10.

## Références

`docs/reference/private/wifi-1-handshakes.png` à `wifi-5-probe-requests.png` (5 sous-onglets). On
reprend les **fonctionnalités**, pas le style (voir `docs/UI_GUIDELINES.md`). Le bouton flottant
« To Details » et les emoji des onglets de la référence ne sont pas repris ; les icônes viennent de
`lucide-react`.

## But

À partir des trames 802.11 déjà décodées (`netsift_dissect::wifi`, radiotap + en-tête MAC), donner une
vue d'analyse forensique **hors ligne** du trafic sans-fil présent dans la capture :

1. **WPA Handshakes** — les handshakes WPA/WPA2 (EAPOL 4 voies) et PMKID déjà présents dans la capture,
   groupés par point d'accès puis par client, avec export dans le format hashcat **hc22000** (mode 22000,
   qui remplace l'ancien `.hccapx`) pour un audit de robustesse de mot de passe hors ligne par le
   propriétaire de la capture.
2. **Access Points** — les BSSID vus en beacon / probe response, avec constructeur (OUI, P5.4), SSID,
   canal et chiffrement annoncé.
3. **Broadcast** — les émetteurs de trames à destination broadcast/multicast, groupés par MAC source
   (constructeur), avec compte.
4. **Client To Client** — les trames échangées directement entre deux stations non-AP, groupées par MAC.
5. **Probe Requests** — les requêtes de sonde client -> SSID recherché.

### Périmètre et limites (cadrage explicite)

NetSift est un analyseur de captures **hors ligne**. Cet onglet **lit** ce qui est déjà dans le fichier
de l'utilisateur et le présente. Il **n'ajoute aucune** capacité offensive :

- pas de capture en direct, pas d'injection, pas de trames de désauthentification ni d'aucune émission ;
- pas de cassage de mot de passe, pas de dictionnaire, pas d'attaque : l'export hc22000 est un simple
  reformatage des octets du handshake présents dans la capture, dans le format texte standard de hashcat,
  exactement comme l'export NTLM -> hashcat 5500/5600 déjà livré (P3.5/P3.7) et l'export des certificats
  TLS en DER/PEM (P3.3) ;
- aucun code GPL porté (ni Wireshark ni hcxtools) : le format hc22000 est implémenté d'après sa
  **description publique** (wiki hashcat « example_hashes », format WPA mode 22000), pas depuis du code.

## Données

### Dissection (crate `netsift-dissect`, pur, fuzzable, sans I/O)

L'en-tête MAC 802.11 est déjà décodé (`WifiInfo` : type/sous-type, adresses, `bssid`, `protected`,
`to_ds`/`from_ds`, QoS...). À ajouter, tout borné et sans panique sur entrée hostile
(`forbid(unsafe_code)`, pas d'`unwrap`/indexation directe) :

- **Corps des trames de gestion** `wifi::mgmt` : beacon (sous-type 8), probe response (5), probe request
  (4), association request (0). Paramètres fixes puis éléments d'information (IE) à TLV `(id, len, data)`
  bornés : SSID (id 0, longueur <= 32, octets bruts conservés tels quels — nettoyage bidi/invisibles côté
  UI, cf. P6.1), canal (DS Parameter Set, id 3), RSN (id 48) et WPA (vendor-specific id 221, OUI
  `00:50:F2` type 1) pour déduire le chiffrement annoncé (Ouvert / WEP via le bit Privacy des
  Capabilities / WPA / WPA2 / WPA3-SAE d'après les suites AKM). On expose une structure décodée, pas
  d'allocation proportionnelle à un champ de longueur non vérifié.
- **EAPOL / 802.1X** `wifi::eapol` : les trames de données portent EAPOL via LLC/SNAP (EtherType
  `0x888E`). Décoder l'en-tête EAPOL (version, type ; type 3 = EAPOL-Key) puis le descripteur de clé
  (Key Information, Replay Counter, Key Nonce, Key MIC, Key Data length + Key Data). Depuis Key
  Information on classe la trame en M1/M2/M3/M4 du 4-way (bits Pairwise, Ack, MIC, Install, Secure) ;
  depuis Key Data on extrait le **PMKID** (RSN PMKID KDE : OUI `00:0F:AC`, type 4) s'il est présent (M1).
  Tailles bornées ; une trame tronquée est ignorée proprement.

### Formateur hc22000 (fonction pure, `netsift-analyze-local/src/wifi/hc22000.rs`)

Produit les lignes du format hashcat mode 22000 à partir du matériel extrait. **Une** ligne par
handshake exportable :

```
WPA*TYPE*HASH*MAC_AP*MAC_STA*ESSID_HEX*ANONCE_HEX*EAPOL_HEX*MESSAGEPAIR
```

- `TYPE = 01` (PMKID) : `HASH` = PMKID (16 o), `ANONCE_HEX`/`EAPOL_HEX` vides, `MESSAGEPAIR` vide ->
  `WPA*01*<pmkid>*<ap>*<sta>*<essid>***`.
- `TYPE = 02` (EAPOL) : `HASH` = Key MIC (16 o) de la trame porteuse (M2, M3 ou M4) ; `ANONCE_HEX` = nonce
  AP (M1/M3) ; `EAPOL_HEX` = octets de la trame EAPOL porteuse **avec le champ MIC remis à zéro** ;
  `MESSAGEPAIR` = 1 octet hex (quelle paire M1+M2 / M2+M3 / M3+M4 et les drapeaux, d'après la doc du
  format).
- `MAC_*` en 12 hex sans séparateur ; `ESSID_HEX` = SSID en hexadécimal (issu du beacon/probe-response du
  BSSID). Un handshake sans ESSID connu n'est pas exportable en 02 (noté « SSID manquant » dans l'UI).

Entièrement couverte par des tests (`insta` sur des lignes attendues, vecteurs construits par les
fixtures) ; jamais de log du contenu.

### Analyseur (`netsift-analyze-local`, `LocalRecord::Wifi`)

Modèle : ARP (`arp.rs`) et Ethernet (`ethernet.rs`). Les trames 802.11 n'ont pas de couche IP : elles
atteignent toutes le shard 0 dans l'ordre de capture (`netsift_flow::shard_hash` = 0). L'analyseur voit
donc toute la capture, l'état est **par shard** et le résultat est identique quel que soit le nombre de
shards et le découpage en chunks (test d'équivalence 1/4/7 shards obligatoire).

- Points d'accès : repliés par BSSID (SSID, canal, chiffrement, compte de beacons/probe-resp, premier/
  dernier ts). Agrégats additifs commutatifs (deltas bornés, modèle Ethernet) ou étape de fin d'import.
- Probe requests : repliées par (STA, SSID), compte.
- Broadcast : émetteurs de trames broadcast/multicast repliés par MAC source, compte.
- Client to client : trames `to_ds=from_ds=0` entre deux stations dont aucune n'est un BSSID connu et
  dont la destination n'est pas broadcast/multicast, repliées par paire (MAC source, MAC cible), compte.
- Handshakes : état par (BSSID, STA) bornés ; on garde ANonce (M1/M3), SNonce (M2), la trame EAPOL
  porteuse de MIC (M2/M3/M4) avec sa valeur MIC et ses octets bruts, le PMKID (M1), les drapeaux M1..M4,
  le `MESSAGEPAIR` calculé, et les références de trames (index global). ESSID joint depuis les points
  d'accès (par BSSID) à la fin de l'import. Un handshake émis dès qu'il est exploitable (PMKID seul, ou
  une paire EAPOL valide). Bornes mémoire : nombre d'états suivis plafonné (modèle ARP `MAX_PENDING`),
  octets EAPOL retenus plafonnés ; dépassement compté dans `meta` (`wifi.*_dropped`).

Le constructeur (OUI) est résolu comme pour Ethernet/ARP (table IEEE de P5.4, `oui.rs`).

### Store (`netsift-store-local`, migration `1700_wifi.sql`)

Tables (plage 1700) : `wifi_access_points`, `wifi_handshakes` (avec le matériel d'export : type, pmkid,
mic, anonce, octets EAPOL, essid, messagepair, exportable), `wifi_probe_requests`, `wifi_broadcast`,
`wifi_client_links`. Index sur toutes les colonnes filtrables/triables. Les octets bruts du handshake et
le PMKID sont **sensibles** : lus seulement par la route d'export, jamais renvoyés dans les listes, jamais
logués (`Debug` masqué, modèle `Credential`). Plages temporelles ADR-030 si pertinent (messages ponctuels
par chevauchement).

### API (`netsift-api-local`, routes `/wifi/...`)

- `GET /sessions/{id}/wifi/access-points` — liste paginée (keyset).
- `GET /sessions/{id}/wifi/handshakes` — liste groupée par AP puis client ; **sans** le matériel
  cryptographique (seulement : AP, SSID, client, type disponible PMKID/EAPOL, exportable oui/non).
- `GET /sessions/{id}/wifi/handshakes/export[?ap=&sta=]` — renvoie un fichier texte `.hc22000` en pièce
  jointe (`Content-Disposition: attachment`, `Content-Type: text/plain`, en-tête de sécurité comme les
  blobs), contenant les lignes des handshakes exportables (toutes, ou le seul couple AP/STA demandé).
  Action explicite de l'utilisateur, comme l'export hashcat des Credentials. En desktop, écrit dans
  `<données>/exports/` et ouvert par `opener`, ou téléchargé en web, selon le mécanisme existant.
- `GET /sessions/{id}/wifi/broadcast`, `/wifi/client-links`, `/wifi/probe-requests` — listes paginées.
- `GET /sessions/{id}/wifi/modules` (ou intégré au `/summary`) — compteurs des 5 sous-onglets pour le
  badge de la barre latérale (= somme des 5, comme la référence) et les en-têtes.

DTO générés par ts-rs (`ui/src/api/types/`, ne pas éditer à la main).

## Mise en page (vue `ui/src/views/wifi/`)

En-tête de page standard (titre « WiFi », sous-titre = nom de session, compteur total). Cinq sous-onglets
dans l'ordre de la référence, chacun avec son compteur : **WPA Handshakes**, **Access Points**,
**Broadcast**, **Client To Client**, **Probe Requests**. Tableaux en cartes sous `md` (pas de
débordement horizontal à 375/768 px). Toute MAC via le composant `MacAddress`/`MacText` partagé (P5.20) ;
toute IP éventuelle via `Endpoint`.

- **WPA Handshakes** : bouton « Télécharger .hc22000 » (export global) en tête ; liste groupée par AP
  (`BSSID, SSID=...`) dépliable montrant les clients ; par client, le type disponible (PMKID / EAPOL),
  l'état exportable et un bouton d'export du seul couple. Secret jamais affiché (on ne montre jamais le
  MIC, le nonce ni les octets EAPOL : seulement des métadonnées et le bouton d'export).
- **Access Points** : `BSSID (constructeur), SSID=...`, canal et chiffrement.
- **Broadcast** : `MAC (constructeur) (n)`, dépliable, paginé serveur.
- **Client To Client** : `MAC (constructeur) (n)`, dépliable.
- **Probe Requests** : `MAC (constructeur) -> SSID`.

Filtres reflétés dans l'URL. Sous-onglet actif dans l'URL. État vide et « non analysé » (session
ancienne migrée) gérés comme les autres vues.

## Démo, fixtures, tests, fuzz

- `netsift-fixtures` : un scénario WiFi synthétique (beacon avec SSID/canal/RSN, probe request, trames
  broadcast et client-à-client, et un **4-way handshake complet M1..M4 + PMKID** fabriqué de toutes
  pièces, nonces et MIC arbitraires — aucune capture réelle). Jamais de vrai mot de passe.
- `netsift-cli/src/demo/wifi.rs` : trafic de démonstration pour les captures Playwright.
- `netsift-engine/tests/ingest/wifi.rs` : équivalence fichier unique / chunks / 1-4-7 shards.
- `fuzz/` : cible `wifi` (dissection mgmt + EAPOL) ; graines dans `gen_corpus/wifi.rs`.
- `fuzz/` existant inchangé.

## Améliorations par rapport à la référence

- Format **hc22000** (hashcat actuel) au lieu de `.hccapx` obsolète.
- Constructeur (OUI) affiché partout où la référence ne le montre pas toujours.
- Chiffrement annoncé (WPA/WPA2/WPA3/WEP/Ouvert) sur les points d'accès.
- Pagination et virtualisation serveur ; responsive sans débordement ; aucun emoji.
- Caractères bidi/invisibles des SSID neutralisés à l'affichage (P6.1).

## Critères d'acceptation

1. `./x.sh -C <worktree> check` vert (fmt, clippy, tests Rust, lint/tests UI).
2. Dissection mgmt + EAPOL testée sur fixtures synthétiques, cible de fuzz 30 min sans crash.
3. Formateur hc22000 testé (`insta`) : une ligne `WPA*01*` (PMKID) et une ligne `WPA*02*` (EAPOL) exactes.
4. Les 5 sous-onglets peuplés par la démo ; `./x.sh -C <worktree> shots wifi all` vert (en + fr, 4
   largeurs), captures relues (pas de débordement, pas de chevauchement).
5. Test d'équivalence import 1/4/7 shards et chunks vert.
6. Secret (MIC, nonce, octets EAPOL, PMKID) jamais dans une liste, un log ni une capture d'écran : seul
   l'export explicite les expose, dans le fichier `.hc22000`.
7. Entrée WiFi de la barre latérale active (badge = somme des 5 compteurs) ; plus d'entrée désactivée.
