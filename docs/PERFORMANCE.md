# Performance

Mesures des tâches P4.2 (`perf/large-sessions`) puis P4.8 (`perf/followups`, section
« Suite P4.8 ») face aux cibles de `docs/ARCHITECTURE.md`
(section « Performance » et règle « toute requête d'une vue < 300 ms sur 10 M paquets »).

## Outillage

```
./x.sh bench                  # génère le jeu (s'il manque), importe, chronomètre les vues
./x.sh bench gen|ingest|queries
BENCH_SIZE=300M ./x.sh bench  # jeu réduit pour itérer vite (un seul jeu gardé à la fois)
BENCH_ONLY=dns ./x.sh bench queries   # une vue (nom de vue ou fragment de chemin)
./x.sh bench append           # ajout d'un petit chunk postérieur à une copie de la session du banc
BENCH_APPEND_SIZE=500M ./x.sh bench append
```

- **Jeu de données** : `netsift-fixtures big --size 5G --chunk 500M --hours 168`
  (`crates/netsift-fixtures/src/mix.rs`), 11 chunks dumpcap pcapng dans `captures/bench/mix-5G/`,
  ignoré par git. Trafic mixte synthétique et déterministe sur 7 jours : recherches DNS (45 % des
  échanges), poignées de main TLS 1.2/1.3 (20 %), transactions HTTP (15 %, dont 1,2 % d'images),
  téléchargements de 20 Ko à 3 Mo acquittés tous les deux segments (0,8 %, la majorité des octets),
  NTP, SNMP, NBNS et annonces SMB (6 %), connexions FTP/POP3/HTTP Basic (2 %), connexions TCP sans
  données (8 %) ; 1 000 postes, 200 000 serveurs publics à popularité log-uniforme, 5 % d'IPv6.
  Résultat : 8 894 735 paquets, 5,0 Go de trames.
- **Import** : `netsift bench ingest` (feature `bench` de `netsift-cli`, jamais dans une release)
  importe comme `netsift ingest`, échantillonne le temps CPU de chaque thread
  (`/proc/self/task/*/stat`, toutes les 50 ms) et lit le pic de mémoire résidente (`VmHWM` de
  `/proc/self/status`) ; le writer chronomètre ses insertions par type d'enregistrement et ses
  commits (`WriterStats::insert_time`, `commit_time`), le rapport de fin d'import chaque étape
  (`FinalizeReport::timings`). « 4 cœurs » = `taskset -c 0-3` et 2 shards (cœurs - 2).
- **Requêtes** : `netsift bench queries` appelle chaque endpoint de vue par le routeur axum, en
  mémoire (sans socket), sur la session importée sur 4 cœurs : un appel non chronométré, puis 9
  chronométrés ; médiane, p95 et maximum. Les identifiants (curseurs, transaction, session TLS,
  certificat, identifiant, hôte) sont lus dans les listes.
- **Affichage** : `./x.sh bench ui` sert la session avec l'API release (`netsift serve --read-only`)
  et l'UI de production (`vite preview`) ; Playwright (`ui/tests/perf/overview.spec.ts`, projet `perf`)
  ouvre la vue Sources de la session dans un contexte neuf, clique sur « Overview » et chronomètre les
  réponses de `summary` et `timeseries`, puis le graphique dessiné et le résumé affiché (7 essais, clic
  1 s après l'ouverture et clic immédiat). Depuis P4.8, « dessiné » attend un tracé de série (chemin SVG
  de plus de 2 000 caractères) : avant, cinq chemins quelconques suffisaient, et un graphique vide
  (axes seuls) comptait comme dessiné.
- **Ajout** : `netsift bench append` ajoute à une copie de la session importée sur 4 cœurs
  (`.artifacts/bench/data-append`, supprimée à la fin) un jeu postérieur du même réseau (`netsift-fixtures big
  --hours 1 --start-hours 169 --prefix later`, `BENCH_APPEND_SIZE`, 20 Mo par défaut), sur 4 cœurs ; la mise à
  niveau préalable de la session (migrations, étapes manquantes) n'est pas comptée. Il donne la durée de
  l'ajout, la lecture, la fin d'ajout, si les index ont été différés et chaque étape (incrémentale ou non).
- **Plans** : `netsift bench sql --data-dir <dir> "<SQL>"...` donne la médiane et l'`EXPLAIN QUERY PLAN`
  d'instructions sur une session (lecture seule, `--pragma` pour essayer un réglage, `--exec` pour des
  instructions exécutées une fois avant, en écriture ; refusé sous le dossier de données de l'application).
- **Étapes de fin d'import** : `netsift bench steps --data-dir <dir> [--step <id>]... [--opening] [--pragma ...]`
  rejoue sur la session du banc les étapes choisies (toutes par défaut ; `indexes` supprime d'abord les index
  secondaires) avec les réglages du writer, comme un import (`--opening` : comme une première ouverture, en une
  transaction), et donne la durée et le CPU de chaque étape et le pic disque de la base (WAL, base + WAL, relevés
  toutes les 20 ms). Il modifie la session : refusé sous le dossier de données de l'application
  (`<données locales>/NetSift`), à lancer sur une copie. Avec `RUST_LOG=netsift_store_core::finalize=debug`, chaque partie d'une étape et chaque index
  est chronométré dans le journal (`finalize::timed`).
- Rapports : `.artifacts/bench/ingest-4cpu.md`, `ingest-all.md`, `queries.md`, `ui-overview.md`, `append.md`.

## Machine

Intel Core Ultra 7 155H (6 cœurs P avec hyperthreading, 8 cœurs E, 2 cœurs LP E : 22 threads),
30 Gio de RAM, NVMe WD SN810, Fedora 43 (noyau 7.2), conteneur Podman, Rust 1.99.1, build
`release` (LTO thin). `taskset -c 0-3` donne 4 threads logiques sur 3 cœurs P (0, 1-2 et 3).

## Mesures initiales (2026-11-15, `03efb56`)

### Import de 5 Go sur 4 cœurs

| Mesure | Valeur | Cible |
|---|---|---|
| durée totale | 577,7 s | < 120 s |
| débit | 9,2 Mo/s | ≥ 80 Mo/s |
| lecture + analyse / fin d'import | 550,2 s / 27,5 s (DNS 13,2 s, réseau 2,9 s) | |
| pic mémoire (VmHWM) | 172 Mio | < 1,5 Gio |
| session | 1 675 Mo, 6,26 M lignes écrites | |
| paquets / flux / hôtes | 8 894 735 / 843 955 / 79 210 | |

Temps CPU par thread : writer SQLite 540,6 s (94 % de la durée), shards 31,6 s (5 %), lecteur 8,7 s,
décodeur 3,1 s. Le writer est le seul goulot : les shards attendent la place dans son canal.

Temps d'insertion par type d'enregistrement (writer) : `hosts` 171,9 s (1,28 M lignes pour
79 210 hôtes, 134 µs par ligne), `http_transactions` 95,7 s (144 k transactions, 665 µs chacune,
en-têtes compris), `flows` 34,0 s, `conversations` 29,5 s, `tls_sessions` 17,6 s,
`dns_messages` 16,4 s, `open_ports` 6,5 s, `host_traffic` 4,8 s (1,28 M lignes), `timeseries` 3,8 s ;
commits 175,1 s (1 061 transactions, 165 ms chacune).

Causes trouvées :

- `hosts` : la limite des sous-requêtes d'union JSON (`LIMIT ?8`) était un paramètre lié ; une fois
  l'instruction rendue au cache (paramètres effacés), SQLite la préparait de nouveau à chaque exécution
  (`SQLITE_STMTSTATUS_REPREPARE`) : environ 100 µs par ligne au lieu de 4 ;
- `hosts`, `host_traffic`, `open_ports` : les analyseurs `core`, `connections` et `ports` vidaient leurs
  agrégats toutes les 60 s de temps paquet ; sur une capture étalée (7 jours), une ligne par hôte et par
  minute ;
- `http_transactions` : les deux index trigram FTS5 étaient alimentés par déclencheur, et le
  `SAVEPOINT` que le writer pose autour de chaque transaction HTTP force FTS5 à écrire un segment, puis
  à les fusionner, à chaque transaction ;
- commits : une partie de leur temps vient de ces mêmes écritures FTS5.

Sur tous les cœurs (20 shards), le même jeu réduit à 300 Mo donnait 10,9 Mo/s contre 11,9 Mo/s sur
4 cœurs : le nombre de cœurs n'y change rien tant que le writer sature.

### Requêtes de vue (session de 8,9 M paquets)

18 requêtes sur 76 dépassent 300 ms (médiane de 9 appels, connexion SQLite neuve à chaque appel, comme
l'API) :

| Vue | Requête | Médiane (ms) |
|---|---|---|
| overview | `/summary` | 405 |
| overview | `/timeseries?points=500` (et variantes) | 276 à 279 |
| connections | `/connections?limit=50` (première page, toutes les clés de tri) | 384 à 388 |
| connections | `?from=<hôte>` / `?to=<serveur>` / `?category=public` | 621 / 1 487 / 1 233 |
| connections | `/connections/stats` | 406 |
| open-ports | `?q=ssh` / `?category=public` / `/stats?category=public` | 617 / 479 / 724 |
| open-ports | `/open-ports` / `/stats` | 177 / 248 |
| dns | `/dns/messages?q=ab` (recherche courte, `LIKE`) | 320 |
| dns | `/dns/stats` / `/dns/messages` (chaque page) | 266 / 112 |
| http | `/http/stats` | 404 |
| http | `/http/transactions?method=POST` (aucune correspondance) | 423 |
| http | `/http/transactions` (première page) | 184 |
| http-headers | `/http/headers?name=user-agent` / `?q=curl` | 450 / 568 |
| tls | `/tls/stats` | 402 |
| servers | `/servers` | 1 094 |
| network | `/network/graph` (mode hôtes) | 255 |

Les pages suivantes (curseur) restent sous 5 ms, comme les détails (transaction, session TLS,
certificat, identifiant, nœud), SMB, Credentials, Pictures et le graphe par pays.

## Corrections (par ordre d'impact sur l'import, puis sur les vues)

Effet mesuré à chaque étape sur le même jeu (import sur 4 cœurs) :

| Étape | Commits | Import 5 Go | Effet principal |
|---|---|---|---|
| départ | `03efb56` | 577,7 s | writer 94 %, `hosts` 172 s, HTTP 96 s, commits 175 s |
| instruction d'hôte jamais préparée de nouveau ; agrégats vidés toutes les heures ; index FTS HTTP en fin d'import ; séries cumulées | `f46c1c4`, `901ad77`, `3a9ce12` | 269,4 s | `hosts` 172 → 10,5 s (1,28 M → 0,58 M lignes), HTTP 96 → 24 s, commits 175 → 104 s |
| réglages du writer (cache 256 Mio, WAL 128 Mio, transactions 200 000 lignes ou 1 s) | `823145d` | 190,7 s | commits 104 → 45 s (466 → 117 transactions) |
| index secondaires construits en fin d'import (étape `indexes`) | `823145d` | 95,8 s | insertions 118 → 43 s, commits 45 → 7 s ; +20 s d'index en fin d'import |

Vues (session de 8,9 M paquets) :

- résumé : totaux lus dans `meta` (`3a9ce12`), rôles de serveurs matérialisés (`0d8604c`) : 405 → 22 ms ;
- série temporelle : tables par minute et par heure (`3a9ce12`), bornes lues aux deux bouts de la clé
  (`470acfb`) : 276 → 91 → 39 ms ;
- filtres : seules les conditions actives sont composées (`f72f94f`), sous-requêtes sur `hosts` au lieu
  de jointures, en-têtes HTTP par `EXISTS` corrélé, codes HTTP sur leur colonne indexée ;
- agrégats : index couvrants TLS et comptages par index (`470acfb`), statuts HTTP par `status_key`.

## Mesures après corrections (2026-11-15, `fa6ae6f`)

### Import

| Mesure | Avant | Après | Cible |
|---|---|---|---|
| durée totale, 4 cœurs | 577,7 s | **94,9 s** | < 120 s |
| débit total, 4 cœurs | 9,2 Mo/s | **55,9 Mo/s** | |
| débit pendant la lecture, 4 cœurs | 9,6 Mo/s | **104,2 Mo/s** | ≥ 80 Mo/s |
| fin d'import | 27,5 s | 44,0 s (index 19,3 s, DNS 11,5 s, FTS HTTP 7,7 s, réseau 2,6 s) | |
| pic mémoire (VmHWM), 4 cœurs | 172 Mio | 375 Mio | < 1,5 Gio |
| tous les cœurs (20 shards) | non mesuré à 5 Go | 101,4 s, 93 Mo/s en lecture, 438 Mio | |
| taille de la session | 1 675 Mo | 1 643 Mo | |

Disque et mémoire hors du pic résident : la construction des index en fin d'import écrit dans le WAL
environ la taille des index (le WAL est replié dans la base à la fin de l'import), et leurs tris
passent par des fichiers temporaires (`temp_store = FILE`) ; prévoir quelques centaines de Mo de plus
que la session sur 5 Go. Deux imports simultanés (`max_imports` = 2) ont chacun leur cache de pages
de 256 Mio.

Le writer reste le goulot (95 % d'occupation, shards à 32 %). Pendant la lecture, ses insertions
prennent 43 s (`tls_sessions` 7,3 s, `conversations` 7,2 s, `http_transactions` 6,2 s, `hosts` 6,0 s,
`dns_messages` 4,6 s, `flows` 3,2 s, `open_ports` 3,1 s) et ses commits 7,2 s. Sur 20 shards, les
agrégats partiels se multiplient (0,99 M lignes `hosts` au lieu de 0,58 M) : l'import est un peu plus
lent qu'avec 2 shards.

Le débit de 80 Mo/s est atteint pendant la lecture et l'analyse, pas sur la durée totale : les étapes de
fin d'import (44 s, sans progression publiée) ramènent la moyenne à 56 Mo/s. 5 Go passent en moins de
2 minutes.

### Requêtes de vue

4 requêtes sur 76 dépassent encore 300 ms (18 avant). Toutes celles qui changent de plus de 10 ms :

| Vue | Requête | Avant (ms) | Après (ms) |
|---|---|---|---|
| overview | `/summary` | 405 | 20 |
| overview | `/timeseries?points=500` / `points=2000` | 276 / 279 | 39 / 43 |
| connections | `/connections?limit=50` (première page) | 388 | 4 |
| connections | `?from=<hôte>` / `?to=<serveur>` | 621 / 1 487 | 269 / 102 |
| connections | `?category=public` | 1 233 | **483** |
| connections | `?protocol=dns` | 157 | 194 |
| connections | `/connections/stats` | 406 | 286 |
| open-ports | `/open-ports` / `?port=443` / `?q=ssh` | 177 / 99 / 617 | 82 / 55 / 189 |
| open-ports | `?category=public` | 479 | **343** |
| open-ports | `/stats` / `/stats?category=public` | 248 / 724 | 123 / 293 |
| dns | `/dns/messages` (chaque page) / `?errors=true` / `?protocols=nbns` | 112 / 151 / 109 | 5 / 110 / 51 |
| dns | `?q=ab` | 320 | 268 |
| http | `/http/stats` | 404 | 172 |
| http | `/http/transactions` (première page) / `?status=404` / `?method=POST` | 184 / 208 / 423 | 4 / 5 / 2 |
| http | `?q=news` | 212 | **343** |
| http-headers | `/http/headers` / `?name=user-agent` / `?q=curl` | 184 / 450 / 568 | 4 / 78 / 200 |
| tls | `/tls/stats` | 402 | 174 |
| servers | `/servers` / `?role=dns` | 1 094 / 197 | **571** / 8 |
| network | `/network/graph` / `?protocols=https` | 255 / 34 | 21 / 13 |

Une session importée avant ces changements reçoit les migrations et les étapes de fin d'import à sa
première ouverture (ADR-013, ADR-014) : sur la session de départ, les séries cumulées et les index de
recherche HTTP ont été construits par cette ouverture, sans erreur.

### Affichage de l'Overview (Chromium sans GPU, conteneur)

| Affichage de l'Overview | Médiane (ms) | p95 (ms) |
|---|---|---|
| clic 1 s après l'ouverture : réponses de `summary` et `timeseries` | 129 | 150 |
| clic 1 s après l'ouverture : graphique dessiné, résumé affiché | 616 | 659 |
| clic immédiat : réponses | 156 | 215 |
| clic immédiat : graphique dessiné, résumé affiché | 642 | 701 |

Avant les séries cumulées et la correction des bornes, le graphique était dessiné en 697 ms et les
réponses arrivaient en 225 ms. La cible de 500 ms n'est pas atteinte : les réponses arrivent en
130 à 160 ms, puis environ 480 ms passent dans le navigateur (vue Overview, ECharts SVG de 13 séries
empilées de 500 points). Précharger le chunk ECharts à l'ouverture de la session a été essayé et
retiré : moins de 30 ms de gain.

## Suite P4.8 (2026-11-15, `perf/followups`)

Même machine, même jeu (`captures/bench/mix-5G`, régénéré à l'identique : 8 894 735 paquets), mêmes
commandes : `BENCH_FULL=0 ./x.sh bench ingest`, `./x.sh bench queries`, `./x.sh bench ui`. Avant :
`918ea73` (fin de P4.2) ; après : `f13fc22`. Plans examinés avec `netsift bench sql`, rendu de l'Overview
profilé par le profileur CPU de Chromium (CDP) et des repères posés dans la page.

### Requêtes de vue

Plus aucune requête au-dessus de 300 ms (4 avant). Toutes celles qui changent de plus de 10 ms :

| Vue | Requête | Avant (ms) | Après (ms) | Correctif |
|---|---|---|---|---|
| servers | `/servers` | 588 | **7** | rang stocké (`server_ranks`) |
| connections | `?category=public` | 478 | **4** | comptes stockés (`conversation_categories`), plan choisi par sélectivité |
| open-ports | `?category=public` | 341 | **44** | ports par hôte stockés (`open_port_hosts`) |
| open-ports | `/open-ports` (sans filtre) | 82 | 39 | idem |
| http | `/http/transactions?q=news` | 337 | **132** | hôtes joints après le choix de la page |
| connections | `/connections/stats` | 288 | 148 | un seul passage pour les deux sens |

Correctifs, par effet mesuré :

- **`/servers`** (`fdbf13f`) : la requête classait à chaque lecture toutes les lignes de `server_evidence`
  (fonctions de fenêtre, index automatique sur la CTE). L'étape `servers` (version 3) stocke le rang de
  chaque serveur dans son rôle et le nombre de serveurs du rôle (`server_ranks`, migration 0802) ; sans
  filtre de catégorie, la vue lit les `limit` premiers rangs de tous les rôles par l'index des rangs, puis leurs
  preuves par index. Avec un filtre de catégorie (les rangs changent), le classement à la lecture reste.
- **`/connections?category=`** (`fdbf13f`) : le comptage sondait deux listes d'hôtes pour chacune des
  677 000 conversations (330 ms), la page en construisait deux (140 ms). L'étape `connections` stocke le
  nombre de conversations par paire de catégories de leurs extrémités (`conversation_categories`, 0402,
  quelques dizaines de lignes) : le total d'un filtre de catégorie seul y est lu. Ces comptes choisissent
  aussi le plan de la page : sondage de `hosts` par clé primaire dans l'ordre de tri quand les catégories
  couvrent beaucoup de conversations (page en 0,3 ms pour `public`), recherche par index des conversations
  de leurs hôtes sinon. Avec le plan unique d'avant, une catégorie rare (`multicast`) parcourait toute la
  table pour une page vide (750 ms) ; avec le mauvais des deux nouveaux plans, 1,3 à 2,7 s.
- **`/open-ports?category=`** (`fdbf13f`) : la page groupait tous les ports ouverts par hôte puis triait
  (125 ms) et le comptage sondait la liste des hôtes de la catégorie (110 ms). L'étape `ports` stocke le
  nombre de ports et la catégorie de chaque hôte (`open_port_hosts`, 0402) : la page parcourt l'index
  `(ports, ip, category)` dans l'ordre et s'arrête à sa taille, le comptage lit l'index de catégorie. Le
  reste (40 ms) compte les clients des ports de la page dans `flows`.
- **`/http/transactions?q=`** (`8746c37`) : 12 000 transactions contiennent « news » ; la liste joignait
  `hosts` pour les deux extrémités de chacune avant de trier (190 ms). La page est maintenant choisie sur
  `http_transactions` seule, puis ses lignes sont lues avec leurs hôtes par identifiant. Restent le
  comptage (56 ms, une recherche par clé primaire par correspondance) et le tri des correspondances.
- **`/connections/stats`** (`4402b98`) : un seul `GROUP BY` sur `host_traffic` pour les deux sens.

L'ouverture de la session importée avant ces changements (migrations 0402 et 0802, étapes `servers` v3,
`connections` et `ports` rejouées, ADR-013 et ADR-014) a pris 2,6 s.

### Fin d'import et progression

| Mesure | Avant | Après |
|---|---|---|
| durée totale, 4 cœurs | 94,0 s | 93,8 s |
| lecture + analyse | 49,8 s | 49,3 s |
| fin d'import | 44,2 s, sans progression | 44,5 s, phase `finalizing` publiée |
| étapes | index 18,8 s, DNS 12,0 s, FTS HTTP 7,8 s, réseau 2,7 s, servers 0,7 s, séries 0,4 s, objets 0,1 s | index 18,5 s, DNS 11,9 s, FTS HTTP 7,6 s, réseau 2,7 s, servers 0,9 s, connections 0,6 s, séries 0,4 s, ports 0,2 s, objets 0,1 s |
| pic mémoire (VmHWM) | 377 Mio | 399 Mio |
| taille de la session | 1 643 Mo | 1 651 Mo |

Les trois étapes ajoutées coûtent 1 s en tout (rang des serveurs 0,2 s, comptes par catégorie 0,6 s,
ports par hôte 0,2 s). La fin d'import publie maintenant sa progression (`0965af1`) : le writer note
l'étape en cours et le nombre d'étapes faites (`FinalizeWatch`), le moteur les publie à chaque
intervalle dans une phase `Phase::Finalizing` (et toujours une fois à leur fin), l'événement SSE porte
`phase = finalizing`, `step`, `steps_done` et `steps_total`, et l'assistant d'import comme l'indicateur
de l'en-tête affichent l'étape et « Étape n sur N » (en et fr). La durée des étapes n'a pas été réduite
(voir les suivis).

### Affichage de l'Overview (Chromium sans GPU, conteneur)

Avec le critère « tracé de série dessiné » (le critère de P4.2 donnait le même jour 623 et 632 ms avant) :

| Affichage de l'Overview | Avant (`918ea73`) | Chargement hors React | Après (`f13fc22`) |
|---|---|---|---|
| clic 1 s après l'ouverture : réponses | 142 | 136 | 134 |
| clic 1 s après l'ouverture : graphique dessiné, résumé affiché | 635 | 325 | **298** |
| clic immédiat : réponses | 158 | 179 | 155 |
| clic immédiat : graphique dessiné, résumé affiché | 645 | 370 | **319** |

(médianes en ms de 7 essais ; p95 après : 316 et 330 ms). Ce que le profil a montré : sur les 480 ms
passées dans le navigateur, environ 240 ms d'attente sans calcul, puis 130 ms de `setOption` d'ECharts,
30 ms de redimensionnement, le reste dans React et dans les requêtes de Playwright.

- **Attente** (`f13fc22`) : le moteur de rendu ECharts était un composant `React.lazy` monté à l'arrivée
  des données ; il suspendait alors, et React ne révèle un contenu suspendu qu'au moins 300 ms après
  l'apparition de son repli (« fallback throttling »). Le moteur est maintenant chargé hors de React, au
  repos dès qu'une session s'ouvre et au montage d'un graphique (en parallèle de ses données), puis rendu
  directement : 635 → 325 ms.
- **Rendu** (`f13fc22`) : la première notification du `ResizeObserver`, à la même taille, redessinait
  toutes les séries ; les valeurs par défaut du thème étaient dessinées seules avant l'option (désormais
  `lazyUpdate`) ; le côté de la légende est lu sur l'élément à la création : 325 → 298 ms.
- Essayés et écartés : moins de points (250 au lieu de 500 : `setOption` inchangé, son coût est fixe sur
  un premier rendu à froid) ; un `dataset` ECharts commun aux séries à la place d'un tableau de points
  par série (plus rapide de 35 ms, mais les séries n'étaient plus tracées : l'ancien critère du banc le
  comptait pourtant comme dessiné, d'où le critère plus strict).

Le renderer SVG est gardé, l'aspect est inchangé (`./x.sh shots` en `en` et `fr`, relues).

## Mesure préalable à la vague 6.B (2026-12-11, `89d9ce1`)

Même machine, même jeu (8 894 735 paquets), commandes `BENCH_FULL=0 ./x.sh bench ingest` puis
`./x.sh bench queries`, machine au repos, fin de la vague 6.A. Le banc ne couvre ni MQTT, MQTT-SN, IBM MQ,
SIP, SSDP, FTP, ARP, Documents ni Hosts : leurs chiffres restent ceux de leur page `docs/perf/<sujet>.md`,
mesurés sur des jeux dédiés.

### Import

| Mesure | Valeur | Cible |
|---|---|---|
| durée totale | 114,5 s | < 120 s |
| débit (total) / lecture + analyse | 46,3 Mo/s / 81,2 Mo/s | ≥ 80 Mo/s |
| lecture + analyse / fin d'import | 65,3 s / 49,2 s | |
| étapes de fin d'import | index 22,3 s, DNS 12,1 s, HTTP 7,7 s, réseau 2,7 s, autres < 1 s chacune | |
| pic mémoire (VmHWM) | 404 Mio | < 1,5 Gio |
| session | 1 824 Mo, 5,96 M lignes écrites | |

Le writer reste le seul thread saturé (111,6 s de CPU, 97 %) ; `eth_pairs` (P5.4) est devenu le premier poste
d'insertion (11,4 s pour 1,04 M lignes), devant `tls_sessions` (7,3 s), `conversations` (7,3 s),
`http_transactions` (6,1 s) et `hosts` (6,0 s) ; commits 7,5 s.

### Requêtes de vue

3 requêtes au-dessus de 300 ms (médiane de 9 appels), toutes sous la plage de 6 jours :

| Vue | Requête | Médiane (ms) | Tâche |
|---|---|---|---|
| dns | `/dns/servers?limit=500&{r6d}` | **1 325** | P6.6b |
| overview | `/summary?{r6d}` | **651** | P6.6b |
| pictures | `/objects/stats?{r6d}` | **408** | P6.6a |

Entre 150 et 300 ms : sans plage, `/open-ports/stats?category=public` 294, `/dns/messages?q=ab` 262,
`/connections?from=` 255, `/http/headers?q=curl` 201, `/open-ports?q=ssh` 184, `/http/stats` 184,
`/connections?protocol=dns` 182, `/tls/stats` 182, `/dns/stats` 156 ; à 6 jours, `/http/stats` 286,
`/dns/pairs` 276, `/tls/stats` 267, `/dns/stats` 264, `/objects` 246, `/http/headers/stats` 166 ; à 24 h,
`/tls/certificates` 218, `/summary` 200, `/http/stats` 191, `/dns/servers` 166, `/dns/stats` 151 ; à 1 h,
`/tls/certificates` 183, `/http/stats` 152.

Première requête d'une plage (construction de sa base, exception d'ADR-030, mesurée sur
`/connections?limit=50`) : 637 ms (1 h), 2,2 s (24 h), 10,8 s (6 jours), comme en P5.2b (2,4 s et 11 s).

## P6.6b : vues web et trafic sous plage (2026-12-11, `perf/web-traffic-ranges`)

Même machine, même jeu (8 894 735 paquets), `./x.sh bench queries` sur une copie intacte de la session de la
mesure préalable, migrée à la première ouverture. Avant : main (`2276e36`), même banc au début de la tâche ; après : la branche,
charge moyenne de 2,4 sur 22 threads (une autre branche mesurait en parallèle ; une passe sous une charge de 9
donnait les mêmes gains, avec du bruit de 10 à 30 ms sur des vues non touchées). Plans, coût des index et grand
réseau local : `docs/perf/time-filter.md` (P6.6b) ; fiche d'un hôte : `docs/perf/hosts.md` (P6.6b).

### Requêtes de vue

**Aucune requête au-dessus de 300 ms** (3 avant). Toutes les requêtes du banc dont la médiane change de plus
de 10 ms (médianes de 9 appels, ms) :

| Vue | Requête | Avant | Après |
|---|---|---|---|
| dns | `/dns/stats` | 156 | 92 |
| dns | `/dns/messages?limit=50&errors=true` | 100 | 28 |
| tls | `/tls/stats` | 179 | 66 |
| overview | `/summary?{r1h}` | 110 | 79 |
| http | `/http/stats?{r1h}` | 152 | 60 |
| http-headers | `/http/headers/stats?{r1h}` | 102 | 6,9 |
| tls | `/tls/certificates?limit=50&{r1h}` | 185 | 8,3 |
| credentials | `/credentials?limit=50&{r1h}` | 23 | 5,1 |
| credentials | `/credentials/stats?{r1h}` | 44 | 7,7 |
| overview | `/summary?{r24h}` | 193 | 94 |
| dns | `/dns/stats?{r24h}` | 151 | 92 |
| dns | `/dns/pairs?limit=50&{r24h}` | 69 | 44 |
| dns | `/dns/servers?limit=500&{r24h}` | 194 | 32 |
| http-headers | `/http/headers/stats?{r24h}` | 118 | 68 |
| tls | `/tls/stats?{r24h}` | 115 | 49 |
| tls | `/tls/certificates?limit=50&{r24h}` | 230 | 7,6 |
| credentials | `/credentials?limit=50&{r24h}` | 25 | 5,3 |
| credentials | `/credentials/stats?{r24h}` | 48 | 6,6 |
| pictures | `/objects/stats?{r24h}` | 66 | 4,8 |
| pictures | `/objects?limit=50&{r24h}` | 42 | 12 |
| overview | `/summary?{r6d}` | **620** | 169 |
| dns | `/dns/stats?{r6d}` | 265 | 144 |
| dns | `/dns/pairs?limit=50&{r6d}` | 271 | 60 |
| dns | `/dns/servers?limit=500&{r6d}` | **1 341** | 42 |
| http-headers | `/http/headers/stats?{r6d}` | 166 | 112 |
| tls | `/tls/stats?{r6d}` | 267 | 82 |
| tls | `/tls/certificates?limit=50&{r6d}` | 118 | 9,6 |
| credentials | `/credentials?limit=50&{r6d}` | 34 | 6,1 |
| credentials | `/credentials/stats?{r6d}` | 68 | 8,2 |
| pictures | `/objects/stats?{r6d}` | **367** | 9,2 |
| pictures | `/objects?limit=50&{r6d}` | 224 | 47 |
| open-ports | `/open-ports/stats?{r6d}` | 122 | 106 |
| ethernet | `/ethernet/pairs?limit=100&{r6d}` | 136 | 154 |

Les deux dernières lignes sont du bruit (code non touché) : `/ethernet/pairs?{r6d}` mesuré de nouveau à 142 ms.
Après la revue (replis en mémoire bornée, forme étroite des certificats, agrégats lus avec le marqueur de
l'étape `timeseries`), remesure des vues touchées sous une charge de 4 à 10 : mêmes temps à quelques ms près
(`/dns/stats` 93 / 94 / 147 sans plage, à 24 h et à 6 jours, `/dns/servers?{r6d}` 47, `/tls/stats` 67 / 52 / 85,
`/http/stats` 182 / 190 / 286, `/summary?{r6d}` 171), sauf `/tls/certificates` à 1 h (forme étroite rétablie,
12,6 ms au lieu de 8,3), toujours très loin de l'ancien 185.
`/http/stats` n'a pas bougé à 24 h et 6 jours (190 et 286 ms) : les noms d'en-têtes et le nombre de lignes lisent
l'index entier des noms (127 + 64 ms à 6 jours), sans complément possible sans totaux par nom (suivi ci-dessous).
Pictures (`/objects/stats`, `/objects` sous plage, tâche P6.6a) gagnent par l'index partiel des corps, ajouté pour
les compteurs de l'Overview.

**Première requête d'une plage** (construction de sa base, `/connections?limit=50`) : 661 ms (1 h), 2,5 s (24 h),
11,4 s (6 jours), contre 631 ms, 2,3 s et 11,3 s : code de construction inchangé, écarts du bruit (une passe
intermédiaire de la branche donnait 663 ms, 2,4 s et 11,3 s).

**Première ouverture** d'une session importée avant la migration 2600 : 4,9 s, une fois (42 ms avant ; 11 index
reconstruits ou ajoutés, heure des sessions copiée sur les liens de certificats). Session : +37 Mo (1 824 ->
1 861 Mo).

### Import

Deux paires main / branche (même binaire de main que le banc, `taskset -c 0-3`, 2 shards) ; la dernière, machine
peu chargée (charge de 2) :

| Mesure | main | branche |
|---|---|---|
| durée totale | 117,4 s | 119,1 s |
| lecture + analyse | 66,2 s | 66,6 s |
| fin d'import / étape `indexes` | 51,2 s / 23,3 s | 52,4 s / 24,6 s |
| pic mémoire (VmHWM) | 383 Mio | 380 Mio |
| session | 1 824 Mo | 1 861 Mo |

Coût de la migration à l'import : 1,3 s de plus pour l'étape `indexes` (index DNS élargis, deux index de la fiche
d'un hôte, index partiel des corps), +2 % de taille ; mémoire inchangée. La première paire, sous une charge de 4
à 10, donnait des écarts de bruit (main 129,5 et 118,4 s, branche 133,5 et 133,7 s, étape `indexes` 31,3 / 23,5 s
contre 28,8 / 24,5 s).

### Ce qui a compté

- **Colonne générée `is_error`** : SQLite ne la lit jamais dans un index (colonne `VIRTUAL`), tout index qui la
  portait faisait lire la ligne de chaque message. Index DNS sur `rcode` à la place : `/dns/servers` et
  `/dns/pairs` sous plage sondent chaque paire dans un index enfin couvrant (1,34 s -> 42 ms à 6 jours), et la
  liste des erreurs compte sans lire de ligne.
- **Un passage groupé au lieu de plusieurs** : `/dns/stats` (9 requêtes -> 1, plus les percentiles par deux
  parcours bornés au lieu d'un `OFFSET`) et `/tls/stats` (6 -> 1). Les groupes sont repliés en Rust au fil des
  lignes, en mémoire bornée quelle que soit la capture (une capture forgée peut en produire des millions) : une
  entrée par protocole, réponse et type de question pour DNS, par suite et par version pour TLS, dont les cellules
  du tableau version x suite sont gardées jusqu'à 4 096 (au-delà, un second passage du même regroupement). De
  même, les noms d'en-têtes (texte libre) sont classés dans un tas borné par la limite demandée.
- **Heure de la session sur les liens de certificats** (`tls_session_certificates.ts`, index `(sha256, ts)`) :
  les certificats d'une plage sont trouvés par sondage, sans joindre les sessions ni trier (230 -> 8 ms à 24 h).
- **Overview sous plage** : les comptes Pictures et Documents lisaient chaque transaction de la plage pour tester
  `resp_sha256` (185 ms chacun à 6 jours), désormais l'index partiel `http_transactions_bodies` ; les volumes
  passent par les agrégats minute et heure (54 ms -> environ 2 ms à 6 jours). Pendant un ajout de chunks
  (ADR-040), qui efface les marqueurs des étapes, les volumes, les totaux et le graphique lisent les secondes
  jusqu'à ce que l'étape `timeseries` soit refaite (agrégats alors périmés).
- **Noms d'en-têtes d'une plage étroite** par les transactions de la plage (100 -> 7 ms à 1 h). Certificats d'une
  plage étroite : sessions de la plage jointes à leurs liens (travail proportionnel à la plage) ; plage large :
  sondage de l'index `(sha256, ts)` des liens pour chaque certificat.
- **Identifiants** : index du chevauchement terminés par `(first_ts, last_ts)`, couvrants.
- Paires DNS d'une plage qui contient la plupart des messages : comptes par complément (total moins l'extérieur),
  utile surtout sur le grand réseau local mDNS/LLMNR forgé (215 -> 136 ms à 5 heures sur 6).

Mêmes réponses : tests d'équivalence avec les anciennes requêtes (statistiques DNS, TLS et en-têtes, paires,
serveurs, volumes par les agrégats, à toutes largeurs de plage) et réponses JSON de 25 routes sous les trois
plages du banc et sans plage, identiques avant et après (100 réponses).

### Non fait

- Tables du graphe Network à la première requête Network et index des conversations à la demande : une base de
  plage publiée est immuable (ADR-030), il faudrait une seconde base par plage ; `/modules` compte les hôtes du
  graphe et déclencherait la construction depuis l'Overview ; conflit avec P6.5. Détail dans
  `docs/perf/time-filter.md`.

## P6.6a : vues fichiers et réseau local sous plage (2026-12-19, `perf/files-local`)

Les vues ARP, Ethernet, SSDP, FTP, Pictures, Documents et la section « Fichiers » de la fiche d'un hôte, sous
plage et sur des pires cas forgés (le banc ne contient ni ARP, ni inondation d'adresses, ni réflexion SSDP, ni
grand nombre de sessions FTP ou d'objets : 1 012 adresses MAC, 5 596 sessions FTP, 24 objets). Détail par vue :
`docs/perf/arp.md`, `ethernet.md`, `ftp.md`, `documents.md`, `ssdp.md`, `hosts.md`.

**Bruit** : trois autres agents compilaient en parallèle (charge de 15 à 60 pendant toutes les mesures). Les
chiffres des jeux forgés sont des médianes de 3 appels par passe, deux passes après ; les formes concurrentes
d'une même requête ont été comparées en entrelacé (script Python sur des copies des bases, même moment). Les
requêtes non modifiées varient d'un facteur 2 à 7 d'une passe à l'autre : seuls les écarts d'un ordre de
grandeur sont significatifs.

### Banc (session de 8,9 M paquets)

`./x.sh bench queries` sur une copie de la session du banc (charge de 30 à 40) : aucune requête des vues de
la tâche au-dessus de 300 ms. `/objects/stats?{r6d}` 28 ms (408 avant P6.6b, 9,2 après ; 3 ms en entrelacé,
écart dû à la charge), `/objects?limit=50&{r6d}` 96 ms (247 avant P6.6b, 47 après), `/ethernet/pairs?{r6d}`
172 ms (142 sur main au repos), `/ethernet/stats?{r6d}` 22 ms, `/smb/stats?{r6d}` 14 ms. Les trois requêtes
« lentes » de la passe sont hors périmètre et dues à la charge : `/http/stats?{r6d}` 658 ms et
`/http/headers/stats?{r6d}` 423 ms (286 et 166 au repos après P6.6b), `/open-ports/stats?category=public`
308 ms (296).

### Pires cas forgés, gains d'un ordre de grandeur

| Requête | avant | après |
|---|---|---|
| ARP, liaisons en conflit à 1 h (page / total) | 23,3 s / 95,8 s | 0,27-0,65 s / 0,26-0,27 s |
| ARP, page de liaisons + total à 1 h | 3,87 s | 0,18-0,31 s |
| Ethernet, adresses d'un VLAN (session, 1 h) | 7,2 s, 20,7 s | moins de 1 ms |
| Ethernet, adresses locales par dernière activité à 1 h | 15,9 s | 0,28 s |
| Ethernet, unicast par octets à 6 jours | 5,2 s | 0,09-0,2 s |
| Ethernet, paires d'un EtherType rare (session, 6 jours) | 18,4 s, 10,7 s | 0,2-0,4 s, 0,18-0,75 s |
| Ethernet, paires par dernière activité + recherche (session) | 12,0 s | 0,22-0,45 s |
| FTP, `/ftp/stats` (session, 6 jours) | 1,1-1,5 s, 1,0-1,8 s | 0,48-0,64 s, 0,55-0,57 s |
| Fiche d'un hôte, section « Fichiers » (1 M de sessions FTP) | 151-364 ms | moins de 1,1 ms |
| Pictures, page + total à 1 h (250 000 objets) | 126 ms | 24-28 ms |
| Pictures, `/objects/stats` sans plage | 378-400 ms | 106-111 ms |

### Ce qui a compté

- **Migration 2700, index seulement** : index couvrants des tables `arp_bindings`, `eth_macs`, `eth_pairs`,
  `ftp_sessions`, `smb_sessions`, `smb_announces` et `objects` (un index remplacé garde son nom, ADR-023).
  `eth_macs` n'a pas de rowid : une requête qui lit une colonne absente de l'index qu'elle parcourt lit la
  ligne de chaque entrée parcourue ; les pages d'adresses trouvent donc leurs clés dans un index couvrant, puis
  lisent les lignes de la page par adresse.
- **Ensembles calculés une fois au lieu de sous-requêtes corrélées** : adresses ARP en conflit de la plage,
  adresses des fabricants recherchés dans les paires Ethernet, empreintes d'une plage étroite pour une page de
  Pictures ou Documents.
- **Forme choisie selon la plage, par un compte borné** (`LIMIT`) comme `PointSql` : compteurs FTP (moins de
  20 000 sessions commencées : ancienne instruction), page d'objets (moins de 20 000 transferts : tri des objets
  de la plage), compte et statistiques d'objets (au moins la moitié des objets : lecture des index couvrants),
  filtre VLAN ou EtherType rare (moins d'un vingtième des trames : tri des lignes trouvées).
- **`instr` sur le texte en minuscules** au lieu de `LIKE '%q%'` (même repli de casse ASCII) pour les recherches
  ARP et Ethernet.

Mêmes réponses : tests d'équivalence contre les anciennes requêtes (ARP, Ethernet, compteurs FTP, formes des
objets sous plage, à plusieurs plages, filtres et tris, pages parcourues jusqu'au bout) et réponses JSON de 20
routes et des fiches de 4 hôtes, sans plage et sous 3 plages, identiques entre une session importée par cette
version et une session d'avant la migration 2700 ouverte par elle (`upgrade_tests`).

**Coût de la migration** : négligeable sur le banc (tables concernées minuscules). Sur les pires cas forgés,
exécution du fichier de migration par `sqlite3` : 9,5 s et +158 Mo pour 1,8 M d'adresses MAC (600 -> 758 Mo),
2,7 s et +100 Mo pour 750 000 liaisons ARP ; même coût pour l'étape `indexes` d'un import de cette taille.
Première ouverture de la copie du banc par la passe de requêtes : 10,0 s sous charge, migrations 2500 à 2700
comprises (la copie datait de la migration 2400).

### Non fait (limites documentées)

Au-dessus de 300 ms sur les pires cas forgés, linéaires en lignes de la plage : `/ssdp/stats` sous réflexion
(0,8 à 2,2 s pour 2,2 M messages), statistiques et recherche ARP sur 750 000 liaisons (environ 0,3 à 0,5 s au
repos), émetteurs ARP d'une plage large (environ 1 s pour 500 000 messages), recherche d'un fabricant ou d'un
préfixe et statistiques Ethernet sous plage sur 1,8 M d'adresses (0,3 à 1 s), `/ftp/stats` sur 1 M de sessions
(environ 0,45 s au repos), statistiques Pictures d'une plage de 100 000 images (environ 0,5 s). Piste commune :
compteurs par seau temporel en fin d'import (ADR-050), après mise en commun du découpage en seaux de SIP dans le
socle du store.

## P6.7 : ajout de chunks incrémental (2026-12-19, `perf/incremental-append`)

Ajout à la session du banc (8,9 M paquets, 5,3 Go de fichiers, 848 000 flux) d'un jeu postérieur d'une heure,
`./x.sh bench append`, 4 cœurs et 2 shards. Machine chargée par un autre agent pendant toutes les mesures
(charge 30 à 40) : les écarts de quelques secondes ne sont pas significatifs (un second passage du même ajout de
20 Mo a donné 23,7 s, dont 10,9 s pour `network`).

| Ajout | Index | Durée | Lecture | Fin d'ajout | Étapes |
|---|---|---|---|---|---|
| 27,5 Mo, 44 436 paquets, main (`1bc6238`) | différés | 108,9 s | 1,5 s | 107,4 s | 106,3 s |
| 27,5 Mo, après | gardés | **8,6 s** | 0,1 s | 8,5 s | 5,6 s |
| 531 Mo, 864 624 paquets, après | gardés | **57,4 s** | 28,8 s | 28,6 s | 16,5 s |
| 531 Mo, après, seuil forcé pour différer | différés | 100,5 s | 3,3 s | 97,3 s | 93,1 s |

Le dernier passage fixe le seuil (`DEFER_INDEXES_RATIO` = 4, ADR-055) : entretenir les index coûte environ 33 s
pour 531 Mo (25 s de plus à l'écriture, 8 s au dernier point de contrôle), proportionnels à l'ajout ; les
reconstruire coûte 57 s, plus des étapes plus lentes ensuite, proportionnels à la session. Les deux se
rejoignent vers le quart de la session.

Étapes de fin d'import après un ajout (secondes : main avec 27,5 Mo ; après avec 27,5 Mo et 531 Mo) :

| Étape | Forme après un ajout | Main | 27,5 Mo | 531 Mo | Pourquoi |
|---|---|---|---|---|---|
| `indexes` | rien quand le writer a gardé les index (ajout de moins du quart de la session), sinon reconstruction | 50,37 | 0,00 | 0,01 | un index se reconstruit en entier (un tri par index) |
| `timeseries` | incrémentale : heures à partir du premier paquet des nouveaux chunks | 1,01 | 0,00 | 0,02 | les secondes antérieures ne changent pas |
| `dns` | incrémentale : requêtes de groupe de l'ajout, paires créées ou recomptées, nouvelles lignes de `dns_fts`, noms des réponses ajoutées et des hôtes ajoutés | 36,89 | 0,43 | 3,60 | une réponse antérieure peut être prise par une nouvelle requête : elle sort de `dns_fts` et sa paire est recomptée |
| `http` | incrémentale : nouvelles lignes des deux index de recherche | 12,45 | 0,05 | 2,31 | tables seulement ajoutées |
| `servers` | globale | 1,36 | 1,02 | 2,40 | rôles et rangs des serveurs relatifs à toute la session |
| `network` | globale | 2,84 | 3,00 | 5,79 | graphe borné aux nœuds les plus actifs de toute la session |
| `connections` | globale | 0,68 | 0,67 | 1,54 | comptes par paire de catégories, une conversation existante peut changer |
| `ports` | globale | 0,28 | 0,27 | 0,53 | nombre de ports ouverts et catégorie par hôte, des upserts |
| `objects` | globale | 0,41 | 0,11 | 0,29 | une ligne par corps stocké, peu de lignes |
| `sip`, `mqtt`, `mqttsn`, `ibm_mq` | globales | 0,00 | 0,00 | 0,00 | dialogues, arbre des topics, fin des sessions selon la fin de la capture : à traiter si une capture de messagerie les rend coûteuses |

Le reste de la fin d'ajout (2,9 s à 27,5 Mo) : statistiques des chunks, point de contrôle du WAL, catalogue.

Ce qui reste proportionnel à la session : les étapes globales (environ 5 s ici) et, pour un ajout de plus du
quart de la session, la reconstruction des index.

## P7.2 : robustesse des sessions (2026-12-20, `fix/session-robustness`)

Liste des sessions (`GET /sessions?limit=1000`, test ignoré `sessions_list_cost` de `netsift-api`) : 1000
sessions vides marquées prêtes dans le dossier temporaire du conteneur (2,9 Gio sur disque, environ 3 Mio par
session vide). Machine chargée par d'autres agents.

| Passage | Durée |
|---|---|
| premier (chaque session joue ses étapes de fin d'import) | 31,6 s |
| deuxième | 3,6 s |
| troisième | 3,5 s |

Chaque résumé ouvre la base de sa session (vérification du schéma, `meta`, `chunks`, `anomalies`) : environ
3,5 ms par session, proportionnel au nombre de sessions et non à leur taille, depuis que la liste ne compte plus
les flux (`count(*)` sur `flows`, proportionnel à la session, gardé pour la fin d'un import et l'Overview).
L'onglet Captures charge au plus 5000 sessions (`SESSIONS_LIMIT`, avertissement au-delà) et recharge la liste
toutes les quelques secondes pendant un import : environ 3,5 s par millier de sessions à chaque fois. Résumés en
cache depuis P7.6 (34 ms par millier de sessions inchangées), tant que l'état de la session et la taille et la date
de `session.db` et de son WAL n'ont pas changé. Conséquence : une session en cache n'est plus ouverte par
`GET /sessions`, donc ses migrations et ses étapes de fin d'import en attente (après un arrêt brutal, ADR-014) ne
sont plus relancées par la liste, sauf à la première lecture après le démarrage du serveur (cache en mémoire) ;
elles le sont à l'ouverture d'une vue de la session (`open_ready`), comme avant.

Écriture des objets extraits avec `fsync` du contenu avant le renommage, puis des dossiers en fin de shard (P7.2) :
sur le disque de la machine, 500 blobs de 20 Kio en 729 ms contre 91 ms sans, 2000 en 3,00 s contre 196 ms,
soit environ **1,4 ms par nouveau blob** et par shard (les shards écrivent en parallèle, un blob déjà présent
n'est pas réécrit). Une capture riche en objets (10 000 nouveaux blobs) paie environ 14 s répartis sur les shards.

## P7.6 : fin d'import, requêtes et suivis (2026-12-20, `perf/import-tail`)

Même jeu (8 894 735 paquets), session régénérée dans le worktree (`./x.sh bench gen`), sans base GeoIP (pays
inconnus, avant comme après). Machine très chargée par d'autres agents (charge de 10 à 30 sur 22 threads, jusqu'à
80 par moments) : les durées d'un import entier ne se comparent pas d'un passage à l'autre, les gains ci-dessous
viennent de passages appariés (`bench steps` sur la même session, `bench sql` qui alterne ancienne et nouvelle
instruction dans le même processus, test `network::tests::timings` avec l'ancien puis le nouveau code).

### Fin d'import (`bench steps`, toutes les étapes, comme un import, 211 index secondaires)

| Étape | Avant | Après | Ce qui a changé |
|---|---|---|---|
| `indexes` | 25,2 à 25,7 s | 24,9 à 30,2 s (charge) | un index par transaction (pic disque, pas la durée) |
| `dns` | 11,2 à 12,2 s | 7,7 à 7,8 s | voir ci-dessous |
| `http` | 7,6 à 7,8 s | 4,3 s | index trigram reconstruits avec 64 Mio de termes en attente |
| `network` | 2,7 à 6,5 s | 2,1 s | extrémités des conversations sommées en mémoire |
| autres | 3,5 s | 3,3 s | |
| total hors `indexes` | 24,5 s | 17,4 à 17,8 s | |

Parties (journal `finalize::timed`, avant / après) :

- DNS : `pair_id` de chaque message 3,7 / 1,5 à 1,7 s (les index sur `pair_id` sont supprimés pendant la mise à jour
  puis reconstruits : un tri au lieu d'une entrée déplacée par ligne, `finalize::with_indexes_dropped`) ;
  index trigram 4,5 à 4,9 / 2,4 à 3,5 s ; noms d'hôtes tirés des réponses 2,4 à 2,5 / 1,6 à 1,9 s (un seul
  parcours, JSON décodé en Rust et paires dédoublonnées par lots de 100 000, au lieu d'une union de deux parcours
  de `json_each` ; mêmes 257 402 paires).
- Index trigram, passages alternés sur `dns_fts` : 4,6 à 5,1 s avec le tampon par défaut d'1 Mio, 2,4 s (un passage
  à 4,0) avec 64 Mio, 2,9 à 4,1 s avec 16 Mio. L'option `hashsize` est retirée après la reconstruction
  (`finalize::rebuild_search_index`) : les insertions des transactions suivantes gardent le défaut.
- HTTP : `http_transactions_fts` 2,5 / 1,3 s, `http_headers_fts` 4,8 / 2,6 s.
- Réseau : hôtes 2,9 à 3,6 / 1,2 s (79 210 hôtes tiennent dans un lot : un upsert par hôte au lieu d'un par
  extrémité de conversation).

**Pic disque** (base + WAL relevés toutes les 20 ms) : les index différés étaient construits dans une seule
transaction, que le WAL ne peut pas recopier avant sa validation : 596 Mo de WAL au plus, 2 457 Mo pour la base et
le WAL (étapes jouées comme une première ouverture, `--opening`, qui garde ce comportement). Le writer d'un import
les construit maintenant un par transaction (`deferred::build_by_parts`), avec `journal_size_limit` de 128 Mio :
167 Mo de WAL au plus, 2 026 à 2 029 Mo au total, soit environ **430 Mo de moins**. Un index en échec est laissé à
l'étape `indexes`, qui le reprend comme avant.

Import complet sur 4 cœurs (`BENCH_FULL=0 ./x.sh bench ingest`, charges différentes, seulement indicatif) :

| Mesure | Avant (charge 29) | Après (charge 17 à 20) |
|---|---|---|
| durée totale | 224,3 s | 148,9 s |
| lecture + analyse / fin d'import | 129,2 s / 95,1 s | 88,6 s / 60,3 s |
| étapes | index 48,6, DNS 20,7, HTTP 13,3, réseau 5,0 s | index 29,8, DNS 13,6, HTTP 7,6, réseau 3,4 s |
| pic mémoire (VmHWM) | 394 Mio | 476 Mio |
| pic disque de la base | (non mesuré) | WAL 233 Mo, base + WAL 2 000 Mo |

Le pic de mémoire résidente gagne environ 80 Mio, surtout le tampon de 64 Mio de la reconstruction trigram (bien
sous la cible de 1,5 Gio).

**Miniatures** : la génération des miniatures, après les étapes du store, est une étape nommée de la progression
(`thumbnails`, la dernière, comptée dans `steps_total` ; « miniatures des images » / « image thumbnails » dans
l'assistant), sauf pour un import annulé ou en échec.

### Requêtes

| Requête | Avant | Après | Changement |
|---|---|---|---|
| `/open-ports/stats?category=public` (passages appariés, charge 20) | 754 ms (458 + 296) | 458 ms | un seul parcours : comptes et total tirés des groupes (transport, port) |
| `server_evidence_source` sans `flows_service` (17 550 ports ouverts des rôles, 844 000 flux) | un parcours de `flows` par port (des heures) | 0,6 s | migration 3700 : un parcours groupé joint aux ports |
| même vue avec l'index (étape `servers`) | 1,2 à 1,5 s | 1,1 à 1,6 s | |
| `GET /sessions?limit=1000` (1 000 sessions vides, test `sessions_list_cost`) | 3,5 s | 34 ms | résumés en cache |

Les autres requêtes entre 150 et 300 ms ne sont pas réduites : sous la charge du moment le banc en donnait 12
au-dessus de 300 ms, avant comme après, les mêmes vues (connexions filtrées par hôte ou protocole, statistiques
HTTP, en-têtes HTTP, `/dns/messages?q=ab`), sans requête modifiée par la branche autre que celles du tableau.

**Recherche courte** (`/dns/messages`, `/http/transactions`, `/http/headers` : moins de 3 caractères, ou index
trigram pas encore construits) : `LIKE` ne plie la casse que des lettres ASCII, l'index trigram plie toutes les
lettres (« FÉ » trouvait « café » à partir de 3 caractères, pas en dessous). Une recherche avec d'autres caractères
utilise maintenant un motif `GLOB` avec une classe par lettre (`*[fF][éÉ]*`, `query::Contains`) ; une recherche
ASCII garde `LIKE`, 2 à 3 fois plus rapide (compter les messages qui contiennent `ab` : 187 ms par `LIKE`, 457 ms
par `GLOB`). Limite : la classe d'une lettre ne contient que sa minuscule et sa majuscule simples (`char::to_lowercase`,
`to_uppercase`, un seul caractère), alors que le tokenizer trigram plie selon les tables Unicode de SQLite. Quelques
lettres plient donc autrement qu'à partir de 3 caractères : `İ` (I point suscrit, minuscule en deux caractères :
cherché tel quel), `ſ` (s long, majuscule `S`, mais un `s` ne trouve pas `ſ`), `ς` (sigma final : `Σ` ne le trouve
pas, la minuscule de `Σ` étant `σ`) et le signe Kelvin (`K` ne le trouve pas). Les autres recherches par `LIKE` (FTP, SSDP, Wi-Fi, MQTT, SIP, Telnet, objets, TLS) n'ont pas d'index
trigram : leur pliage reste ASCII, comme `lower()`.

### Autres suivis

- Liste des sessions : les chiffres de chaque session prête ou incomplète sont gardés en mémoire avec son état et
  la taille et la date de `session.db` et de son WAL, relus quand l'un d'eux change ou que la session est
  supprimée (`sessions::SummaryCache`, 10 000 sessions au plus). Passages du test : 20,1 s (étapes jouées), 3,6 s
  (fichiers changés par les étapes : relus), puis 34 ms.

- Définitions d'index différées invalides : reconnues par le code d'erreur SQLite (`SQLITE_ERROR` d'une table ou
  colonne absente) au lieu du texte du message ; un `SQLITE_BUSY`, une erreur d'E/S ou une base corrompue ne fait
  plus sauter un index en silence.
- Test « import sans étapes » (`upgrade_tests`) : la session est importée par un writer arrêté avant ses étapes
  (`WriterConfig::run_steps`, réservé aux tests), au lieu de retoucher une base finie.
- `lift` et `Credential` : un `Record` pèse 264 octets, fixés par `Credential` (256, non boxé) ; les shards sont
  occupés à 30 à 40 % : rien à gagner. Un test borne la taille (288 octets) : un enregistrement qui grossit au-delà
  boxe sa grande variante.
- Migration 2400 à la première ouverture d'une session antérieure à P5.12 : ses 5 index coûtent environ 3,7 s sur
  la session du banc (`flows_host_src` 1,4 s, `flows_host_dst` 1,0 s, `dns_messages_client` 0,7 s,
  `http_transactions_client` 0,4 s, `tls_sessions_client` 0,2 s), proportionnels à la session.
- Étape réseau au-delà de 2 M conversations (`network::tests::timings`, 1 987 707 conversations, 647 564 hôtes,
  ancien puis nouveau code) : 29,5 / 26,3 s, dont hôtes 15,0 / 12,7 s (plusieurs lots de 200 000 adresses) et
  repliage 11,4 / 12,4 s (inchangé : deux recherches par clé primaire par conversation).
- Recherche `q` Telnet : toujours linéaire (252 ms pour 200 Mo de sessions, `docs/perf/telnet.md`), non traitée.
- Rapports du banc : les dernières lignes en anglais (`bench sql`, `bench steps`, première ouverture) sont en
  français.

### Essayé, non retenu

- `mmap_size` de 4 Gio pendant les index : 10 % de moins (23,4 / 21,2 s et 23,0 / 20,4 s, passages alternés),
  mais les pages de la base lues par projection comptent dans la mémoire résidente (`VmHWM`), jusqu'à la taille
  de la session : contraire à la borne mémoire.
- Supprimer des index redondants : les seuls préfixes d'un autre index (`http_transactions_status`,
  `dns_messages_pair_ts`) servent la pagination par keyset `(clé, id)`, que l'index plus long ne donne pas dans
  l'ordre.
- Tampon trigram de 16 Mio : entre les deux (voir plus haut), 64 Mio retenus.

## Mesures par vue ou fonction

Les mesures propres à une vue, un protocole ou une fonction sont dans `docs/perf/<sujet>.md`, une page
par sujet (nom de la spec ou du protocole), écrite par la branche qui le mesure : une nouvelle page
n'ajoute qu'une ligne ci-dessous, à sa place alphabétique. Une branche qui mesure à nouveau un sujet
complète sa page.

- [`arp.md`](perf/arp.md) : ARP, pire cas forgé et plage temporelle (P6.6a)
- [`build.md`](perf/build.md) : temps de compilation, découpage des crates (P5.21, P5.23, P5.22)
- [`documents.md`](perf/documents.md) : Documents (P5.11), Pictures et Documents sous plage (P6.6a)
- [`ethernet.md`](perf/ethernet.md) : Ethernet, pire cas forgé et plage temporelle (P6.6a)
- [`ftp.md`](perf/ftp.md) : FTP (P5.8), pire cas forgé et plage temporelle (P6.6a)
- [`hosts.md`](perf/hosts.md) : Hosts, liste et fiche par hôte (P5.12, P6.6b, P6.6a)
- [`ibm-mq.md`](perf/ibm-mq.md) : IBM MQ (P5.17)
- [`mqtt-sn.md`](perf/mqtt-sn.md) : MQTT-SN (P5.16)
- [`mqtt.md`](perf/mqtt.md) : MQTT (P5.15a), WebSocket et TLS (P5.15b)
- [`protocol-detection.md`](perf/protocol-detection.md) : reconnaissance par contenu et STARTTLS, pire cas forgé (P6.11)
- [`reports.md`](perf/reports.md) : rapports, synthèse et rapport technique (P5.18)
- [`sip.md`](perf/sip.md) : SIP (P5.6)
- [`ssdp.md`](perf/ssdp.md) : SSDP (P5.5), réflexion SSDP (P6.6a)
- [`telnet.md`](perf/telnet.md) : Telnet (P5.9)
- [`time-filter.md`](perf/time-filter.md) : filtre temporel global (P5.2a, P5.2b), vues web et trafic sous plage (P6.6b)

## Suivis restants (chiffres de la dernière mesure)

1. **Fin d'import** (P7.6, `bench steps`) : index secondaires environ 25 s (211 index, un tri chacun), DNS 7,7 s,
   HTTP 4,3 s, réseau 2,1 s, autres 3,3 s. Pistes : sortir les aperçus (`req_preview`, `resp_preview`) de
   `http_transactions` dans une table à part, après P7.5 (aperçu de 64 Kio) : la table pèse 500 Mo pour 144 000
   lignes et chacun de ses 14 index la relit entière (environ 190 ms par parcours, 4,6 s en tout) ; ne pas
   construire dans l'étape `indexes` les deux index sur `pair_id` que l'étape `dns` reconstruit (environ 0,9 s) ;
   index `flows_*` (1 à 1,5 s chacun pour 844 000 flux : tri de clés texte).
2. **Writer pendant la lecture** (P7.6, charge 17 à 20) : `eth_pairs` 14,3 s, `tls_sessions` 11,5 s,
   `http_transactions` 9,1 s, `conversations` 8,9 s (upsert avec union JSON des protocoles), `hosts` 8,1 s
   (0,58 M upserts pour 79 k hôtes), commits 8,9 s ; writer occupé à 93 %. Non traité. Piste : sommer en mémoire,
   par lots bornés, les upserts commutatifs (`eth_pairs`, `hosts`, `host_traffic`) comme l'étape réseau (P7.6).
3. Requêtes entre 150 et 300 ms après P6.6b (aucune au-dessus) : sans plage, `/open-ports/stats?category=public`
   296 (un parcours de moins depuis P7.6, environ 40 % de moins en passages appariés), `/dns/messages?q=ab` 260,
   `/connections?from=` 253, `/http/headers?q=curl` 202, `/connections?protocol=dns` 185, `/open-ports?q=ssh` 184,
   `/http/stats` 183, `/connections/stats` 151 ; sous plage, `/http/stats` 190 (24 h) et 286 (6 jours), `/summary`
   169 (6 jours). Pistes notées en P4.8 : `/open-ports/stats?category=public` (comptes par (catégorie, transport,
   port) à stocker), `/dns/messages?q=ab` (recherche de moins de trois caractères par `LIKE`), `/connections?from=`
   (sous-chaîne d'adresse ou de nom : parcours). `/http/stats` sous plage large : totaux par nom d'en-tête (lignes,
   transactions) calculés en fin d'import, puis complément (total moins l'extérieur) pour une plage qui contient la
   plupart de la session, environ 150 ms de moins à 6 jours pour `/http/stats` et `/http/headers/stats`. À
   remesurer sur une machine au repos (P7.6 n'a pu mesurer que sous charge).
4. Affichage de l'Overview : 298 ms dans Chromium sans GPU (cible 500 ms atteinte) ; `setOption` à froid
   (environ 90 ms, indépendant du nombre de points) reste le plus gros poste ; mesure à refaire dans
   WebKitGTK (desktop).
5. Non traités, sans mesure qui les justifie : double décodage (décodeur puis table de flux : 2,8 s de
   CPU pour tout l'import, 3 %), index d'offsets pour l'export d'un fichier unique, `paths()` des
   identifiants (58 ms).
6. **Étape `dns` de fin d'import sur un grand réseau local** (P6.6b) : environ 39,5 s pour 669 600 messages
   d'un réseau de 3 000 machines en mDNS, LLMNR et NBNS (jeu forgé, `docs/perf/time-filter.md`), autant sur
   main : appariement des requêtes de groupe, une requête SQL par question multicast ou broadcast. À reprendre
   avec un chronométrage par sous-étape.
7. Tables du graphe Network et index des conversations construits à la demande dans les bases des plages
   (environ 3,5 s de la première requête à 6 jours) : seconde base par plage, après P6.5
   (`docs/perf/time-filter.md`, P6.6b).
8. Fiche d'un serveur de plusieurs millions de transactions HTTP ou sessions TLS sous plage (P6.6b) : le côté
   serveur lit toutes les entrées de l'adresse dans `(server_ip, host | sni, client_ip, ts)`, quelle que soit la
   plage (environ 20 ms pour 200 000 transactions, donc plusieurs centaines de ms au-delà de quelques millions).
   Piste : index `(server_ip, ts, ...)` pour une plage étroite, choisi comme `PointSql`.
9. Migration 2600 sur une très grosse session (P6.6b) : 4,9 s sur la session du banc (1,8 Go), environ dix fois
   plus sur une session dix fois plus grosse. Une seconde ouverture concurrente attend le verrou au plus
   `UPGRADE_BUSY_TIMEOUT` (30 s) puis répond 503 (`SessionBusy`, à réessayer) : à mesurer sur une session de
   cette taille, avec une progression de la mise à niveau si l'attente se confirme.
10. Vues fichiers et réseau local sur des pires cas forgés (P6.6a, voir « Non fait » de P6.6a) : `/ssdp/stats`
    sous réflexion SSDP (0,8 à 2,2 s pour 2,2 M messages), statistiques, recherche et émetteurs ARP (0,3 à 1 s
    pour 750 000 liaisons), recherche et statistiques Ethernet sous inondation d'adresses (0,3 à 1 s pour 1,8 M
    d'adresses), `/ftp/stats` sur 1 M de sessions (environ 0,45 s), statistiques Pictures d'une plage de 100 000
    images (environ 0,5 s). Piste : compteurs par seau temporel (ADR-050), découpage des plages en seaux de SIP
    mis en commun dans `netsift-store-core`.
11. Étape réseau au-delà de 2 M conversations (P7.6) : 26,3 s pour 1 987 707 conversations et 647 564 hôtes, dont
    hôtes 12,7 s et repliage 12,4 s (deux recherches par clé primaire par conversation). Piste : lire les
    conversations dans l'ordre des adresses source pour garder l'hôte source en mémoire.
12. Non traités en P7.6 (jugés non simples) : plan Probe/Lookup de `/connections` choisi sur la catégorie seule
    (P4.8) ; recherche `q` Telnet linéaire (`docs/perf/telnet.md`).
