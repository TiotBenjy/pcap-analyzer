# Performance : Hosts

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Hosts (P5.12, 2026-12-06, `feat/hosts`)

Requêtes du store, une par section de la fiche (ADR-043), mode release, base en mémoire, médiane de 5 appels
après un appel de chauffe. Machine de développement partagée avec d'autres agents : charge de 18 à 25 sur
22 threads pendant les mesures, les chiffres varient du simple au double d'un passage à l'autre.

### Sections du groupe `traffic`

`hosts::tests::timings` de `netsift-store-traffic` (ignoré) :
`./x.sh cargo test --release -p netsift-store-traffic hosts::tests::timings -- --ignored --nocapture`.
Session synthétique : 50 000 hôtes (un sur cinq public, trois pays), 800 000 flux sur 7 jours (dont un sur
mille de plus de deux heures), un hôte « lourd » destinataire d'un flux sur deux (400 000 flux, 50 000 pairs,
150 ports ouverts), étapes de fin d'import exécutées, `ANALYZE`.

| Requête | Temps |
|---|---|
| liste, tri par volume (page de 100 et total) | 49 ms |
| liste, tri par dernière activité | 0,8 ms |
| liste filtrée (public, FR), page et total | 19 ms |
| liste, recherche dans les noms, page et total | 55 ms |
| statistiques des filtres | 24 ms |
| identité, hôte lourd / sur 1 h / hôte ordinaire | 58 ms / 63 ms / 0,3 ms |
| série, hôte lourd sur la session / sur 1 h / hôte ordinaire | 221 ms / 38 ms / 0,1 ms |
| pairs, hôte lourd / hôte ordinaire | 282 ms / 0,5 ms |
| services, hôte lourd (clients distincts par port) | 137 ms |
| rôles de serveur | < 0,1 ms |

Sous une plage, liste, identité, pairs et services lisent la base de la plage (ADR-030) : mêmes requêtes sur
moins de lignes, après la construction de la base, déjà mesurée par `docs/perf/time-filter.md`.

### Section « DNS et web »

`host_web::tests::timings` de `netsift-store-web` (ignoré) :
`./x.sh cargo test --release -p netsift-store-web host_web::tests::timings -- --ignored --nocapture`.
500 000 messages DNS (70 % DNS vers quatre résolveurs, mDNS, LLMNR, NBNS ; une réponse sur dix donne
93.184.216.34), dont 100 000 requêtes d'un même client, et 200 000 transactions HTTP vers 93.184.216.34, dont
50 000 du même client. Session entière / 1 h :

| Hôte | Temps |
|---|---|
| client lourd (100 000 requêtes DNS, 50 000 transactions HTTP) | 250 ms / 2,7 ms |
| serveur résolu (50 000 réponses, 200 000 transactions HTTP servies) | 318 ms / 16 ms |
| résolveur | 82 ms / 3,2 ms |
| client ordinaire | 55 ms / 2,5 ms |

Ce qui a été fait pour tenir ces chiffres (premier passage : client lourd 845 ms, résolveur 525 ms, client
ordinaire 265 ms) :

- index couvrant partiel `dns_messages_client (client_ip, ts, qname, qtype, rcode, server_ip) WHERE has_query = 1`
  (migration 2400) ; les erreurs sont écrites sur `rcode` (et non sur la colonne générée `is_error`) pour rester
  couvertes. Avec les statistiques d'une session réelle, SQLite lui préfère un parcours par saut de
  `dns_messages_responder` (peu de protocoles, peu de résolveurs) qui lit chaque ligne du client : la requête le
  nomme (`INDEXED BY`) après avoir vérifié qu'il existe (une session servie en lecture seule après un import
  interrompu peut ne pas l'avoir, ADR-023) ; 37 ms au lieu de 206 ms pour les compteurs du client lourd ;
- hôtes HTTP et noms TLS regroupés sur `+host` / `+sni` : sans cela, SQLite parcourait l'index de la valeur
  sur toute la table pour éviter un tri ;
- recherche plein texte des noms qui résolvent vers l'adresse sautée pour un hôte sans nom : l'étape `dns`
  donne à chaque hôte présent les noms que ses réponses résolvent (`hosts.names`) ; une adresse courante
  (« 10. ») coûtait 200 ms de recherche par trigrammes pour ne rien trouver.

Reste au-dessus de 300 ms, sous charge : un serveur HTTP qui a servi 200 000 transactions (hôtes servis et
dates de ses transactions lus ligne par ligne par `http_transactions_server`), cas extrême synthétique.

### Coût des index (migration 2400)

- flux : les deux index couvrants remplacent `flows_src_ip` et `flows_dst_ip` ; sur 800 000 flux, 8 323 pages
  de 4 Kio de plus (environ 43 octets par flux), soit environ 36 Mo pour les 843 955 flux du banc de 5 Go
  (session de 1 675 Mo, +2 %) ;
- DNS : `dns_messages_client` occupe 8 714 pages de 4 Kio pour 500 000 messages (environ 70 octets par message) ;
- `http_transactions_client` et `tls_sessions_client` : deux colonnes, négligeables à côté.

Index différés pendant l'import et construits par l'étape `indexes` (ADR-023), ou par la migration à la première
ouverture d'une session existante. Pour une grosse session ancienne, cette première ouverture construit les cinq
index d'un coup, dans la transaction de la migration (ADR-013) : un tri par index, soit, par extrapolation des
mesures de l'étape `indexes` (`docs/PERFORMANCE.md`, environ 5 s pour les index du filtre temporel sur le banc de
8,9 M paquets), quelques secondes de plus sur ce banc avant la réponse de la première requête ; les ouvertures
suivantes n'en paient rien. Non mesuré sur le banc lui-même.

Suivi : `objects` n'a pas d'index par adresse ; la section Fichiers parcourt la table (une ligne par contenu
distinct, petite à côté des flux sur les sessions mesurées). Un index `(client_ip)` et `(server_ip)` serait à
ajouter si une capture réelle en extrait des centaines de milliers.

### Interface

Une fiche ouverte envoie au plus neuf requêtes en parallèle (identité, série, pairs, services, DNS et web,
couche liaison, fichiers, messagerie, identifiants) ; « Autres protocoles » réutilise celles de DNS et web, de
la couche liaison et des fichiers (mêmes clés de cache). Une section repliée n'envoie pas la sienne.

## Section « DNS et web » sous index couvrants (P6.6b, 2026-12-11, `perf/web-traffic-ranges`)

Même test (`host_web::tests::timings`, même jeu synthétique), avant (main) et après la migration 2600, machine
peu chargée (charge de 1 à 4 sur 22 threads). Session entière / 1 h :

| Hôte | Avant | Après |
|---|---|---|
| client lourd (100 000 requêtes DNS, 50 000 transactions HTTP) | 242 ms / 2,8 ms | 163 ms / 3,1 ms |
| serveur résolu (50 000 réponses, 200 000 transactions HTTP servies) | 196 ms / 10,1 ms | 88 ms / 10,7 ms |
| résolveur | 52 ms / 1,4 ms | 18 ms / 1,4 ms |
| client ordinaire | 35 ms / 1,4 ms | 0,8 ms / 1,1 ms |

Le serveur de 200 000 transactions, au-delà de 300 ms sous forte charge en P5.12, passe sous 100 ms. Ce qui a
compté (migration `2600_range_queries.sql`) :

- **côté serveur, un index par adresse** : la ligne « serveur » de l'activité HTTP et TLS (nombre, pairs, dates)
  et les noms servis n'avaient pas d'index utilisable (celui des rôles est partiel) et lisaient toute la table
  pour chaque fiche, y compris celle d'un hôte qui n'a rien servi (d'où les 35 ms du client ordinaire). Index
  couvrants `http_transactions_server_host (server_ip, host, client_ip, ts)` et
  `tls_sessions_server_ip (server_ip, sni, client_ip, ts)` : les noms servis arrivent groupés dans l'ordre de
  l'index (le regroupement de 200 000 noms dans un arbre temporaire coûtait 104 ms, 28 ms après) et les clients
  triés par nom, ce qui rend leur décompte distinct bien moins cher (85 ms, environ 60 ms après) ;
- **côté client**, `http_transactions_client` et `tls_sessions_client` portent aussi l'autre extrémité et le nom
  `(client_ip, ts, server_ip, host | sni)` : l'activité et les noms demandés ne lisent plus les lignes.

Contrepartie : sous plage, le côté serveur lit toutes les entrées de l'adresse dans l'index (plus de recherche
par l'heure) ; pour le serveur de 200 000 transactions, environ 20 ms par requête, quelle que soit la plage.
Coût des index : voir `docs/perf/time-filter.md` (P6.6b), mesuré avec les autres index de la migration.

## Section « Fichiers » par adresse (P6.6a, 2026-12-19, `perf/files-local`)

Les sessions FTP et SMB, les annonces SMB et les objets d'un hôte étaient lus par un parcours de leur table pour
chaque fiche (P5.12 : « tables petites à côté des flux »). Sur le pire cas FTP forgé (1 M de sessions,
`docs/perf/ftp.md`), la section coûtait 151 à 364 ms selon la plage ; les index couvrants par adresse de la
migration 2700 (`(adresse, first_ts, last_ts, ...)`, objets par `MULTI-INDEX OR` sur le client et le serveur)
la ramènent sous 1 ms, quelle que soit la plage.
