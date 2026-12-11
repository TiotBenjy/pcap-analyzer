# Performance : filtre temporel

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Filtre temporel (P5.2a, 2026-11-22, `feat/time-filter`)

Même machine, jeu régénéré à l'identique (`./x.sh bench ingest`, 8 894 735 paquets sur 7 jours), puis
`./x.sh bench queries` : les routes filtrées (`docs/specs/time-filter.md`, ADR-030) sont mesurées sous des
plages de 1 h, 24 h et 6 jours centrées sur la session (`{r1h}`, `{r24h}`, `{r6d}` de `netsift bench queries`).

- **Première ouverture** de la session importée avant P5.2 (migrations 0003, 0101, 0202 et 0302 : index
  couvrants terminés par l'horodatage, index partiel des flux longs, heure des 992 434 lignes d'en-têtes HTTP) :
  7,2 s, une fois.
- **Aucune requête au-dessus de 300 ms**, sans plage comme sous plage. Sous plage (médianes en ms) :

| Requête | 1 h | 24 h | 6 j |
|---|---|---|---|
| `/summary` (objet `range`, compteurs de modules) | 101 | 131 | 260 |
| `/timeseries?points=500` | 4 | 9 | 34 |
| `/dns/stats` | 35 | 149 | 271 |
| `/dns/pairs` / `/dns/servers` / `/dns/messages` | 28 / 17 / 5 | 38 / 29 / 7 | 87 / 74 / 19 |
| `/http/stats` | 117 | 192 | 293 |
| `/http/transactions` (temps / taille) | 4 / 5 | 6 / 9 | 9 / 15 |
| `/http/headers/stats` / `/http/headers` | 100 / 4 | 115 / 5 | 162 / 9 |
| `/tls/stats` / `/tls/sessions` / `/tls/certificates` | 14 / 3 / 195 | 115 / 5 / 224 | 266 / 14 / 120 |
| `/smb/stats` / `/smb/announces` | 3 / 3 | 3 / 4 | 3 / 3 |
| `/credentials` / `stats` / `paths` | 21 / 41 / 44 | 26 / 50 / 60 | 35 / 74 / 119 |
| `/objects/stats` / `/objects` | 3 / 4 | 3 / 10 | 3 / 41 |

- Ce qui a compté : les agrégats lisent un **index couvrant terminé par l'horodatage** (jamais les lignes,
  `+ts` dans la condition) pour une plage large, l'index de l'horodatage pour une plage étroite (plan choisi
  par deux comptages d'index, `range::PointSql`) ; paires DNS par sondage `(pair_id, ts)` de chaque paire
  (le regroupement des messages coûtait 1,6 s à 6 jours) ; heure dénormalisée des lignes d'en-têtes (811 ms
  -> 120 ms pour les noms d'en-têtes à 6 jours) ; certificats d'une plage large sondés par certificat.
- Effet de bord sans plage : `/dns/stats` 265 -> 155 ms (totaux et protocoles en un passage, percentiles de
  latence en une lecture de l'index).
- Corrigé pendant la mesure : un paramètre nommé de la plage écrit avant le `?1` d'une instruction en prenait
  l'indice et remplaçait sa `LIMIT` (réponses de 1 à 3 Mo sur le banc) ; la plage utilise désormais les
  indices réservés `?98` / `?99`.
- Hors périmètre (P5.2b) : Connections, Open Ports, Servers et Network sous plage (regroupement des flux :
  0,3 s à 24 h, 1,7 s à 6 jours pour les seules conversations, mesuré dans la spec).

## Filtre temporel (P5.2b, 2026-11-22, `feat/time-filter-aggregates`)

Même machine, jeu régénéré à l'identique (8 894 735 paquets sur 7 jours, 843 955 flux, 676 978 conversations),
`./x.sh bench queries` (9 appels chronométrés, plus le premier appel compté à part, colonne « 1re ») sous les
plages `{r1h}`, `{r24h}`, `{r6d}`. Le banc supprime d'abord `sessions/<id>/ranges/` : la première requête d'une
plage (`/connections?limit=50`, première route agrégée mesurée) construit sa base. Mesure finale après revue,
machine presque au repos (charge moyenne de 3 à 6 sur 22 threads).

| Plage | Flux actifs | Construction (1re requête) | Requêtes suivantes des vues agrégées (médianes, ms) |
|---|---|---|---|
| 1 h | 4 692 | 0,6 s | `/connections` 6, `stats` 9, `top` 5, `/open-ports` 8, `stats` 23, `/servers` 8, `/network/graph` 10, `node` 5 |
| 24 h | 122 857 | 2,4 s | `/connections` 6, `stats` 33, `top` 5, `/open-ports` 8, `stats` 39, `/servers` 9, `/network/graph` 15, `node` 6 |
| 6 j | 726 364 | 11,0 à 11,6 s | `/connections` 7-8, `stats` 130, `top` 5, `/open-ports` 8, `stats` 106, `/servers` 11, `/network/graph` 23, `node` 7 |

- **Overview** : `/summary` n'attend plus la base d'une plage (compteurs des vues agrégées `pending`, servis
  par `/modules`) : 103 / 136 / 267 ms sous plage, premier appel compris (108 / 128 / 259 ms), soit les temps
  de P5.2a (101 / 131 / 260 ms). Chaque zoom de l'Overview répond donc comme avant P5.2b ; seules les cartes
  des cinq vues agrégées attendent la construction.
- **Mémoire** : pic de mémoire résidente du processus (`VmHWM`, mesuré par le banc) de 223 Mio après la
  construction de 6 jours (13 Mio avant les plages). Un premier essai avec `mmap_size` de 1 Gio sur la session
  attachée montait à 819 Mio (pages du fichier comptées dans la mémoire résidente), sans gain de temps : retiré.
  Deux constructions simultanées (`MAX_BUILDS`) restent sous 500 Mio ; avec un import en cours (environ 400 Mio
  au pic sur ce banc), le total reste sous la cible de 1,5 Go : `MAX_BUILDS` n'est pas réduit pendant un import.
- La lecture des flux actifs joint chaque flux aux catégories de ses extrémités et au port ouvert atteint par
  clé primaire (mémoire bornée, revue) : environ 1,5 s de plus à 6 jours que le chargement initial de tous
  les hôtes et ports en mémoire (9,4 s mesurés sous charge avant revue).
- Répartition de la construction à 6 jours (essai instrumenté avant revue, sous charge) : copie des hôtes et
  des ports ouverts actifs 0,8 s, lecture des flux actifs et agrégation 2,0 s, insertion de 600 000
  conversations 2,4 s, leurs 7 index 1,1 s, preuves de serveurs 0,5 s, étape `network` 2,4 s. Taille des bases :
  15 Mo (1 h), 36 Mo (24 h), 122 Mo (6 jours) ; hôtes et ports ouverts actifs, copiés, font l'essentiel des
  petites.
- Ce qui a compté : agréger en Rust en une lecture des flux au lieu d'un `GROUP BY` SQL (8 s pour les seules
  conversations) ; lire toute la table des flux dans l'ordre de stockage pour une plage large plutôt que
  l'index du début (3 s de lectures ligne à ligne à 6 jours) ; catégories et clients des ports dans la même
  lecture (l'étape `connections` relancée coûtait 2 s) ; 128 Mio de cache pour la base en construction.
- Écart à l'estimation de la spec (0,3 s à 24 h, 2 à 5 s à 6 jours) : 2,4 s et 11 s. Suivis : tables du graphe
  construites à la première requête Network seulement (environ 2,4 s épargnées aux autres vues ; non simple,
  le fichier publié est immuable), index des conversations construits à la demande d'un tri.
- `/dns/servers` sous plage : 173 ms (24 h) et 1,39 s (6 jours) sur la branche, **identique sur main**
  (189 ms et 1,39 s, même jeu, même machine au repos) : régression de P5.2a indépendante de cette tâche (74 ms
  notés à sa fusion), à reprendre à part.

## Vues web et trafic sous plage (P6.6b, 2026-12-11, `perf/web-traffic-ranges`)

Requêtes des vues DNS, HTTP, TLS, Overview, Credentials et de la fiche d'un hôte sous plage. Chiffres du banc
avant et après : `docs/PERFORMANCE.md`, section « P6.6b » ; fiche d'un hôte : `docs/perf/hosts.md`. Ici, les
plans qui justifient chaque choix, le coût de la migration 2600 et ce qui n'a pas été fait.

### Plans (`EXPLAIN QUERY PLAN` sur la session du banc, avant et après la migration)

| Requête | Avant | Après |
|---|---|---|
| `/dns/stats`, comptes par protocole, réponse et type | 9 requêtes ; celles qui testent `is_error` : `SCAN dns_messages USING INDEX dns_messages_proto_error` puis `USE TEMP B-TREE FOR GROUP BY`, ligne lue pour chaque message | une requête groupée, `SCAN dns_messages USING COVERING INDEX dns_messages_proto_error` dans l'ordre de l'index, repliée au fil des lignes (une entrée par protocole, réponse et type, mémoire bornée) |
| `/dns/stats`, percentiles de latence | `OFFSET` dans l'index des latences | deux parcours bornés de cet index, depuis chaque bout |
| paires et serveurs (`RANGE_PAIRS`), sondage d'une paire | `SEARCH dns_messages USING INDEX dns_messages_pair_ts (pair_id=? AND ts>? AND ts<?)` : `dns_messages_pair_cover` n'était pas couvrant, ligne lue par message | `SEARCH dns_messages USING COVERING INDEX dns_messages_pair_cover (pair_id=? AND ts>? AND ts<?)` |
| `/tls/stats` | 6 passages, dont la matrice version x suite qui reclassait versions et suites avant de grouper | un `SCAN tls_sessions USING COVERING INDEX tls_sessions_suite_version`, groupé par (suite, version) sans arbre temporaire, replié au fil des lignes (une entrée par suite et par version ; cellules de la matrice jusqu'à 4 096, au-delà un second passage) |
| `/tls/stats` et `/tls/certificates`, certificats d'une plage large | sessions de chaque certificat sondées une à une, jointes aux sessions pour leur heure | `SCAN c` puis `SEARCH sc USING COVERING INDEX tls_session_certificates_sha256 (sha256=? AND ts>? AND ts<?)` ; plage étroite (moins d'un vingtième de l'étendue des sessions, lue aux deux bouts de l'index du temps) inchangée : sessions de la plage par l'index du temps, jointes à leurs liens |
| Overview, comptes Pictures et Documents | `SEARCH t USING INDEX http_transactions_ts (ts>? AND ts<?)`, ligne lue par transaction de la plage pour tester `resp_sha256` | `SEARCH t USING COVERING INDEX http_transactions_bodies (ts>? AND ts<?)`, index partiel des seules réponses avec corps (0,9 Mio) |
| Overview, volumes de la plage | somme des secondes (300 000 lignes à 6 jours, 54 ms) | heures entières lues dans `timeseries_hour`, minutes et secondes aux bords seulement (au plus 7 lectures de clés primaires) |
| `/http/stats` et `/http/headers/stats`, noms d'en-têtes d'une plage étroite | lecture entière de l'index des noms (100 ms quelle que soit la plage) | `SEARCH t USING COVERING INDEX http_transactions_ts (ts>? AND ts<?)` puis `SEARCH h USING INDEX http_headers_transaction (transaction_id=?)` ; plage large : l'index des noms entier, une mesure par passage (une seconde mesure dans la même requête fait trier les transactions distinctes dans un arbre temporaire : 250 ms au lieu de 100) |
| `/credentials` et `/credentials/stats` | `SEARCH credentials USING INDEX credentials_state (ANY(secret_state) AND first_ts<?)`, ligne lue pour `last_ts` | `SCAN credentials USING COVERING INDEX credentials_state` ; de même pour `_protocol` et `_first_ts` |

La colonne générée `dns_messages.is_error` (`VIRTUAL`) n'est jamais lue dans un index par SQLite : tout index
qui la contenait obligeait à lire la ligne. Les index DNS de la migration portent `rcode` à sa place, et les
requêtes testent `rcode IS NOT NULL AND rcode <> 'NOERROR'` (même définition).

Paires et serveurs d'une plage qui contient la plupart des messages (plus de la moitié de l'étendue de
`dns_messages`) : les comptes d'une paire sont son total (`dns_pairs`) moins ses messages avant et après la
plage, lus dans le même index ; mêmes résultats, moins d'entrées lues (les 9 300 paires du réseau local
ci-dessous sur cinq de ses six heures : 100 ms en lisant la plage, 64 ms par le complément).

Toutes ces formes sont vérifiées par des tests d'équivalence avec les anciennes requêtes (statistiques DNS, TLS
et en-têtes, paires et serveurs, volumes par les agrégats, sur des plages de toutes largeurs) ; les réponses JSON
de 25 routes, sans plage et sous les trois plages du banc (100 réponses), sont identiques avant et après.

### Coût de la migration 2600

- **Première ouverture** d'une session importée avant la migration : 4,9 s sur la session du banc, machine
  peu chargée (7,1 s sous une charge de 9), une fois (ADR-013) ; 11 index reconstruits ou ajoutés et heure des
  sessions copiée sur les 84 503 liens de certificats.
- **Taille** : +32 Mio de pages (1 739 -> 1 771 Mio, +1,9 %) ; une session importée par la branche fait
  1 861 Mo au lieu de 1 824 :

| Index | Avant (Mio) | Après (Mio) |
|---|---|---|
| `dns_messages_proto_error` | 9,0 | 14,0 |
| `dns_messages_pair_cover` | 15,8 | 16,9 |
| `http_transactions_client` | 3,8 | 8,3 |
| `http_transactions_server_host` (nouveau) | — | 8,3 |
| `http_transactions_bodies` (nouveau, partiel) | — | 0,9 |
| `tls_sessions_client` | 4,5 | 9,7 |
| `tls_sessions_server_ip` | 3,6 | 9,7 |
| `tls_session_certificates_sha256` | 6,1 | 6,8 |
| `credentials_first_ts`, `_protocol`, `_state` | 5,2 | 5,7 |

- **Import** : mêmes index construits à l'étape `indexes` ; durée et mémoire dans `docs/PERFORMANCE.md`
  (section « P6.6b »).
- Les bases des plages publiées avant la migration sont obsolètes (l'empreinte compte les migrations) et
  reconstruites à la première requête de chaque plage, comme après toute migration (ADR-030).

### Grand réseau local mDNS/LLMNR (`RANGE_PAIRS`)

Test ignoré `dns::tests::big_lan_timings` (`netsift-api-web`, jeu forgé par `netsift-fixtures`, release) :
3 000 machines qui demandent chacune un service mDNS, un nom LLMNR et un nom NBNS toutes les cinq minutes pendant
six heures, une sur dix répondant en mDNS (multicast) et en LLMNR (unicast) : 691 200 trames, 669 600 messages,
9 300 paires. Médianes de cinq appels après un premier :

| Requête | Session | 1 h | 5 h, avant | 5 h, après |
|---|---|---|---|---|
| `/dns/stats` | 133 ms | 117 ms | 238 ms | 208 ms |
| `/dns/pairs` | 7,6 ms | 116 ms | 215 ms | 136 ms |
| `/dns/servers` | 14,8 ms | 88 ms | 175 ms | 107 ms |
| `/dns/messages?errors=true` | 37 ms | 50 ms | 241 ms | 72 ms |

Tout reste sous 300 ms ; « 5 h, avant » est mesuré sur la branche avant le complément et le décompte des
erreurs par parcours de l'index du temps (`messages?errors=true` sous une plage large). L'import de ce jeu
(59 s, autant sur main que sur la branche) montre un autre coût, préexistant et hors du périmètre des plages :
l'étape `dns` de fin d'import prend environ 39,5 s (appariement des requêtes de groupe, une requête par question
multicast ou broadcast) et l'étape `indexes` environ 10 s. Suivi noté dans `docs/PERFORMANCE.md`.

### Tables du graphe à la demande : non fait

Suivi de P5.2b : construire les tables de Network à la première requête Network seulement (environ 2,4 s de
moins pour la première requête d'une plage à 6 jours) et les 7 index des conversations à la demande d'un tri
(1,1 s). Non fait, sans changer ADR-030 :

- une base de plage publiée est immuable (« aucune écriture dans un fichier lu ») : ajouter tables ou index
  plus tard demande un second fichier par plage, avec sa construction unique (vol), son empreinte et une
  éviction coordonnée dans `RangeCache`, plus l'ouverture des deux fichiers par `api-core` ;
- `/modules` compte `network_hosts` dans la base de la plage : l'Overview déclencherait de toute façon la
  construction du graphe, sauf à dériver ce compte des tables de base ;
- la branche parallèle `perf/messaging-ranges` (P6.5) étend les bases des plages : risque de conflit élevé
  sur le même code.

À reprendre après P6.5, avec une couche « réseau » dans un second fichier ; pas d'ADR tant que ce n'est pas fait.
