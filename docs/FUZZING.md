# Fuzzing

Les captures sont des entrées hostiles : chaque parseur et chaque analyseur est fuzzé avec
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer, AddressSanitizer,
`debug-assertions` actives, donc débordements arithmétiques compris). Le crate `fuzz/` est hors du
workspace (nightly, son propre `Cargo.lock`) ; il ne change rien à `./x.sh check`.

## Lancer

Tout passe par le conteneur. La nightly et cargo-fuzz, épinglés dans `scripts/ct/fuzz.sh`
(`NIGHTLY`, `CARGO_FUZZ_VERSION`), sont installés au premier appel dans le volume de cache
(`/cache/tools`), sans toucher à la toolchain stable de l'image.

```
./x.sh fuzz                      # liste les cibles
./x.sh fuzz corpus               # régénère les graines (fuzz/seeds/) depuis netsift-fixtures
./x.sh fuzz build                # compile toutes les cibles
./x.sh fuzz dns 600              # une cible, 10 min
./x.sh fuzz all 1800             # campagne : toutes les cibles en parallèle, 30 min chacune
./x.sh fuzz tmin dns fuzz/artifacts/dns/crash-...   # minimise une entrée qui plante
```

- `all [durée] [jobs]` lance un processus libFuzzer par cible, au plus `jobs` à la fois (par défaut
  cœurs - 2), écrit un journal par cible et un bilan (`summary.txt` : exécutions, couverture,
  statut) dans `.artifacts/fuzz/`, et échoue si une cible plante.
- Corpus vivant : `fuzz/corpus/<cible>/` (enrichi à chaque campagne), graines :
  `fuzz/seeds/<cible>/`, entrées qui plantent : `fuzz/artifacts/<cible>/`. Aucun de ces dossiers
  n'est commité (`fuzz/.gitignore`).
- Options libFuzzer fixées : `-timeout=25` (une entrée plus lente est un échec),
  `-rss_limit_mb=2048` ; variables `FUZZ_TIMEOUT`, `FUZZ_RSS_LIMIT_MB` pour les changer.
- Un dictionnaire `fuzz/dict/<cible>.dict` est passé automatiquement s'il existe (protocoles
  texte : `http`, `http_auth`, `lineproto`).
- CI : le job facultatif `fuzz` de `ci.yml` (sur `main` et à la demande) régénère les graines et
  fuzze chaque cible 60 s (`scripts/ci/fuzz.sh`, même script hors conteneur), réparties sur trois machines
  (`FUZZ_SHARD=k/3`, 4 cibles à la fois chacune). C'est assumé : une
  entrée qui plante pendant ces 60 s rend le run de `main` **rouge**, comme un test cassé ; les
  entrées et les journaux sont publiés en artefact `fuzz-<part>`, à minimiser et corriger (ci-dessous).
- Gate : `./x.sh check` et le job Rust de la CI vérifient aussi `fuzz/` sur la stable (format,
  `cargo check --locked --all-targets`, tests de `fuzz/src/lib.rs`), sans fuzzer : un changement d'API
  des crates ne casse pas les cibles en silence. Surcoût mesuré : environ 1 s sans changement, 5 s
  après une modification, 40 s à froid (target neuf, avec sccache).
- `fuzz/Cargo.lock` est commité et vérifié (`--locked`) ; `scripts/release.sh` le met à jour avec la
  version des crates `netsift-*`.

## Cibles

Chaque cible vise l'API la plus basse et pure possible ; les analyseurs sont fuzzés par leur
interface publique (`Analyzer`), comme le moteur les appelle. Les parseurs privés à leur module
sont atteints par `netsift_analyze::fuzz` (feature `fuzzing`, `#[doc(hidden)]`, jamais activée
par l'application) : l'API publique n'est pas élargie.

Une ligne par cible, triée par nom : une nouvelle cible ajoute sa ligne à sa place (et son bloc `[[bin]]`,
trié, dans `fuzz/Cargo.toml`).

| Cible | Entrée | Couvre |
|---|---|---|
| `analyzers` | protocole + ports + conversation | tous les analyseurs derrière une table de flux, trames IPv4 forgées (handshake, numéros de séquence cohérents, pertes), puis traduction en lignes du store |
| `capture` | fichier de capture | lecteurs pcap / pcapng et décompression gzip / zstd / LZ4 frame (`netsift_capture::reader`) |
| `credential_text` | texte | masquage des secrets avant stockage (`netsift_analyze_core::credential` : clés et champs JSON, noms XML / GraphQL, paires libres, formulaires, URI) |
| `dissect` | linktype + trame | Ethernet, VLAN, SLL/SLL2, raw IP, loopback, radiotap + 802.11, IPv4/IPv6 et extensions, TCP/UDP/ICMP |
| `dns` | message | DNS / mDNS / LLMNR et NBNS (`netsift_dissect::dns`) |
| `documents` | type détecté + nom + octets | classement des objets extraits (`netsift_analyze::dissect::documents`, ADR-039, ADR-049) : ZIP (répertoire central, en-têtes locaux), OLE, PE, texte, nom quelconque ; blob lu d'un bloc ou creux (tête, trou de zéros, queue : décalages loin dans un gros fichier) ; lectures bornées et dans le blob, résultat déterministe |
| `flow_table` | linktype + trames horodatées | défragmentation IP, table de flux (expiration, LRU), réassemblage TCP, bornes réduites |
| `ftp` | réglages + opérations sur plusieurs connexions | analyseur `ftp` derrière une table de flux : appariement contrôle / données (`PASV`, `EPSV`, `LPSV`, `PORT`, `EPRT`, `LPRT`, données avant la commande, hôte tiers, expiration des attentes), bornes réduites (rétention, taille d'objet, sessions, connexions de données) ; budget de rétention rendu en entier, enregistrements cohérents (une session par contrôle, ses transferts avant elle, objets des seuls transferts complets) |
| `gss` | jeton | jetons GSS-API (`netsift_analyze_core::gss` : SPNEGO, AP-REQ Kerberos, NTLMSSP) |
| `http` | conversation, port 80 | analyseur HTTP : têtes, corps (longueur, chunked, fermeture), gzip / deflate / brotli, objets, identifiants |
| `http_auth` | cible + en-têtes + corps | `http::auth` : Basic, Digest, NTLM / Negotiate, formulaires (urlencoded, JSON) et chaînes de requête (`url_decode`) en requête, réponses `200` (jetons OAuth), masquage de l'aperçu du corps |
| `ibm_mq` | sélecteur + conversation | parseur pur IBM MQ (`netsift_dissect::ibm_mq`) : détection stricte des données initiales, en-têtes `TSH ` / `TSHM` dans les deux ordres d'octets, corps des segments (données initiales, `UID`, appels MQI avec MQOD / MQMD / MQPMO / MQGMO / MQCSP, en-têtes MQXQH) si le bit 7 du sélecteur est à 1 ; bit 6 : nom de canal d'un SNI TLS (`channel_from_sni`) ; bits 7 et 6 à 0 : `on_stream` de l'analyseur `ibm_mq` (bit 0 : port 1414 ou 1415) |
| `ldap` | conversation, port 389 | `BerStream` + `ldap-parser` (simple bind) via l'analyseur credentials |
| `lineproto` | port + conversation | `LineFlow` : FTP, SMTP AUTH, POP3, IMAP via l'analyseur credentials, analyseur `tls` (passage STARTTLS) et `detect::starttls` seul ; sur le port 21, analyseur `ftp` et parseurs `netsift_dissect::ftp` ; sur un port non connu (2121), reconnaissance par contenu (`detect`, ADR-056) par les analyseurs core, ports, credentials, ftp, sip et tls |
| `mmdb` | fichier `.mmdb` ou `.mmdb.gz` | `netsift_geo` (décodage borné, décodeur `maxminddb`, recherches) |
| `mqtt` | sélecteur + conversation | parseur pur des paquets MQTT 3.1 / 3.1.1 / 5.0 (`netsift_dissect::mqtt`, en-tête fixe, propriétés, détection du CONNECT), ou analyseur `mqtt` (détection, découpage, alias, accusés, resynchronisation, chemin WebSocket), ports 1883 / 11883 |
| `mqtt_sn` | sélecteur + datagrammes | bit 7 : parseur pur des messages MQTT-SN 1.2 (`netsift_dissect::mqtt_sn` : longueurs sur 1 ou 3 octets, encapsulation de forwarder, tous les types, test strict du CONNECT) ; sinon analyseur `mqtt_sn` par une table de flux, passerelle sur 1884 ou 10000 (bit 0), l'octet de trou avance l'horloge (expiration des flux et des sessions) et change le port du client |
| `ntlmssp` | message | NTLMSSP et lignes hashcat 5500 / 5600 |
| `pipeline` | fichier de capture | lecteur, table de flux, tous les analyseurs, traduction en lignes du store (tout sauf SQLite) |
| `smb` | octets | SMB1 / SMB2 sur NBSS, datagrammes NetBIOS du navigateur (UDP 138) ; les deux sens d'une connexion SMB2 (`fuzz::connection_input` : drapeau, longueur, octets) à travers l'analyseur aux bornes réduites (messages de plusieurs Kio lus en flux, suivi et recollage des fichiers), et des insertions dans le recollage d'un fichier |
| `snmp` | datagramme | communautés SNMP v1 / v2c (`snmp-parser`) |
| `telnet` | sélecteur + conversation | décodeur `IAC` pur et sous-négociations (`netsift_dissect::telnet`), ou analyseur `telnet` (transcription, échos, identifiants), ports 23 / 2323 |
| `thumbs` | fichier image | `netsift_engine::thumbs::render` (PNG, JPEG, GIF, WebP, BMP, ICO, limites de décodage) |
| `tls` | mode + octets | pur : couche record, ClientHello / ServerHello, JA3 / JA4, X.509 ; ou analyseur TLS sur une conversation (plusieurs sessions par connexion) ; ou DTLS : parseurs purs puis analyseur sur des datagrammes UDP (P7.8) |
| `websocket` | sélecteur + conversation | bit 7 : lecteur pur WebSocket (`netsift_dissect::websocket` : têtes d'Upgrade, décodeur de trames, démasquage par morceaux, trames de contrôle, recherche d'une frontière de trame après une perte, bit 0 : `permessage-deflate`) ; sinon analyseur `mqtt` sur le port 80 (MQTT sur WebSocket, ADR-044) |
| `udp_services` | message | DHCP (dont surcharge et options longues), DHCPv6 (relais compris), NTP, Kerberos (UDP et préfixe TCP), SSDP (`ssdp::parser`), SIP et SDP (`sip`, `sdp` : datagramme et découpage TCP) |
| `wifi` | sous-type + corps | corps des trames de gestion 802.11 (`netsift_dissect::wifi::mgmt` : beacon, probe response/request, association request ; Capabilities, IE TLV, SSID, canal, chiffrement RSN / WPA) |

Formats d'entrée (`fuzz/src/lib.rs`, partagés avec le générateur de graines) :

- **conversation** (`segments`) : par segment, un octet de drapeaux (bit 0 : envoyé par le
  serveur, bit 1 : un octet de perte suit), une longueur `u16` petit-boutiste, l'octet de perte
  éventuel, puis les données. Fournie directement à `on_stream` (`StreamCtx::gap_before`), ou
  transformée en trames TCP dont les pertes sautent de l'espace de séquence (`analyzers`).
- **conversation avec en-tête** (`analyzers`) : sélecteur (bit 7 : UDP, sinon TCP ; index dans
  `TCP_PORTS` / `UDP_PORTS`), port client sur 2 octets, options (handshake, fermeture), puis segments.
- **connexions** (`ftp`, `netsift_fuzz::connections`) : par opération, un octet (bits 0-2 : connexion
  parmi 8, bit 3 : envoyée par le serveur, bits 4-6 : données, `SYN`, `FIN`, `RST` ou définition de la
  connexion, bit 7 : perte de 1 000 octets avant), un pas de temps, une longueur `u16`, puis les données ;
  les trames IPv4 sont forgées avec des numéros de séquence cohérents et lues par une table de flux.
- **document** (`documents`) : sélecteur (type détecté, blob creux, blob illisible), longueur et octets du
  nom, longueur du trou et de la tête d'un blob creux, puis les octets.
- **trames** (`flow_table`) : par trame, un pas de temps (`0..=239` : +10 ms par unité,
  `240..=254` : petit retour en arrière, `255` : +400 s, au-delà des délais d'expiration), une
  longueur `u16`, puis la trame.

## Graines

`./x.sh fuzz corpus` (`fuzz/examples/gen_corpus/`) rejoue les scénarios de `netsift-fixtures`
dans une table de flux et découpe ce qu'elle rapporte en entrées de chaque cible : fichiers pcap / pcapng /
gzip / zstd / LZ4, trames et conversations de toutes les sources (`main.rs`), puis, par protocole ou par
cible, un module (`<protocole>.rs`, une valeur `Seeds`) qui donne ses scénarios (vitrines, mélange HTTP,
galerie d'images...), découpe les flux de ses ports (charges UDP, conversations TCP avec leur sélecteur) et
écrit ses entrées à la main (messages NTLMSSP, en-têtes HTTP d'authentification, certificats, bases mmdb
écrites par `netsift_geo::test_util`, images de chaque format). Un nouveau protocole ajoute son module et une
ligne triée dans `protocols!` de `main.rs`. Rien de binaire n'est commité ; le générateur est déterministe.

## Quand une cible plante

1. Minimiser : `./x.sh fuzz tmin <cible> fuzz/artifacts/<cible>/crash-...` (écrit `....min`).
2. Corriger dans le parseur concerné (commit `fix(<scope>): ...` séparé).
3. Ajouter un test unitaire de régression avec l'entrée minimisée (octets en clair dans le test).
4. Relancer la cible, puis la campagne.

## Campagnes

Le bilan de chaque campagne est dans `.artifacts/fuzz/summary.txt` (`runs` : exécutions, `cov` :
compteurs de couverture atteints, `ft` : features libFuzzer, `corpus` : entrées retenues). Reporter
ici les campagnes longues.

### 2026-11-15 — P4.1, 30 min par cible

`./x.sh fuzz all 1800` : 17 cibles en parallèle (machine 22 cœurs), nightly-2026-11-10,
cargo-fuzz 0.13.2, ASan + `debug-assertions`, corpus vivant hérité d'une campagne de 5 min.
**Aucun crash, aucun timeout, aucun dépassement mémoire** (pic RSS : 505 Mo, cible `pipeline`).

| Cible | Exécutions | cov | ft | Corpus |
|---|---:|---:|---:|---:|
| `analyzers` | 649 795 | 13 358 | 40 265 | 3 902 |
| `capture` | 508 501 | 1 571 | 5 248 | 536 |
| `dissect` | 14 337 229 | 1 406 | 1 995 | 391 |
| `dns` | 4 257 523 | 967 | 3 959 | 834 |
| `flow_table` | 1 085 000 | 2 122 | 10 322 | 938 |
| `http` | 1 885 951 | 5 775 | 22 735 | 2 897 |
| `http_auth` | 3 116 240 | 1 496 | 8 690 | 1 869 |
| `ldap` | 5 977 963 | 1 471 | 6 770 | 1 056 |
| `lineproto` | 2 029 091 | 1 258 | 7 758 | 1 951 |
| `mmdb` | 5 197 739 | 3 581 | 9 837 | 2 287 |
| `ntlmssp` | 27 358 014 | 304 | 775 | 153 |
| `pipeline` | 354 819 | 14 385 | 50 006 | 2 906 |
| `smb` | 22 580 847 | 555 | 1 837 | 391 |
| `snmp` | 29 431 949 | 840 | 1 718 | 347 |
| `thumbs` | 618 707 | 7 243 | 22 157 | 2 076 |
| `tls` | 3 428 345 | 5 125 | 15 335 | 1 575 |
| `udp_services` | 36 288 243 | 621 | 1 809 | 689 |

Les cibles d'analyseurs (`analyzers`, `pipeline`) tournent à 200 à 360 exécutions par seconde :
30 min y restent une campagne courte, à prolonger quand la machine est libre.

### 2026-12-20 — P7.9, 20 min par cible

Campagne bornée pendant que d'autres agents travaillaient : 20 min par cible (`./x.sh fuzz <cible> 1200`),
deux cibles à la fois sous `nice -n 15`, graines neuves (`./x.sh fuzz corpus`), sans corpus vivant hérité ;
`credential_text` et `gss` (P7.5) ensuite, après leur fusion dans `main` ; nightly-2026-11-10, cargo-fuzz 0.13.2,
ASan + `debug-assertions`.
**Aucun crash, aucun timeout, aucun dépassement mémoire** (pic RSS : 614 Mo, cible `pipeline`).

| Cible | Exécutions | cov | ft | Corpus | Exéc./s |
|---|---:|---:|---:|---:|---:|
| `analyzers` | 301 661 | 19 365 | 60 166 | 5 330 | 251 |
| `capture` | 301 769 | 3 370 | 10 797 | 1 187 | 251 |
| `credential_text` | 1 622 272 | 2 356 | 12 902 | 3 245 | 1 350 |
| `documents` | 1 545 000 | 872 | 2 624 | 897 | 1 286 |
| `ftp` | 467 746 | 3 202 | 14 773 | 1 623 | 389 |
| `gss` | 18 200 728 | 671 | 1 673 | 551 | 15 154 |
| `pipeline` | 146 644 | 29 224 | 109 457 | 4 830 | 122 |

- `capture` : aucun des `panic!` internes de `ruzstd` atteint (fichiers zstd mutés compris). Ils restent
  possibles (assertions des blocs et des tables FSE de `ruzstd` 0.9) : depuis P7.9, le lecteur zstd attrape une
  panique pendant le décodage et la rapporte comme un flux corrompu (`InvalidData`, chunk `malformed`), sans
  arrêter l'import, avec un avertissement dans le journal (nom du fichier et message de la panique ; le crochet de
  panique par défaut l'affiche aussi sur stderr, car il est global au processus). Sous libFuzzer, le crochet de panique de `libfuzzer-sys` interrompt quand même le processus :
  une telle panique reste un crash de la cible, à rapporter en amont avec l'entrée minimisée.
- `analyzers` et `pipeline` dépassent la couverture de la campagne P4.1 (cov 13 358 et 14 385) : de nouveaux
  analyseurs sont arrivés depuis, et le débit (120 à 250 exécutions par seconde) reste la limite de ces cibles.
- Les corpus et graines de la campagne ont été supprimés après lecture des bilans (rien n'est commité).
