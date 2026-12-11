# Performance : MQTT

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## MQTT (P5.15a, 2026-11-23, `feat/mqtt`)

- Requêtes de la vue sur 100 000 connexions (200 brokers, 10 000 clients), 1 000 000 de PUBLISH stockés et 100 000
  topics, 1 000 000 de lignes `mqtt_topic_flows` (`mqtt::tests::timings`, ignoré, mode release, store seul, machine de
  développement) ; session, 1 h, moitié de la session :
  - `/mqtt/stats` 204 ms, 14 ms, 703 ms ; signalements 198 ms, 112 ms, 187 ms ;
  - connexions (page et total) 11 ms, 21 ms, 20 ms ; filtre `auth-failures` 94 ms, 21 ms, 66 ms ;
  - clients 136 ms, 17 ms, 86 ms ; brokers 210 ms, 9 ms, 128 ms (le nombre de topics par broker, un parcours de
    tous les agrégats de topics par page, a été retiré : 862 ms) ;
  - arbre des topics, racine 0,2 ms, 8 ms, 645 ms ; niveau profond 0,5 ms, 3 ms, 98 ms ; détail d'un nœud de
    20 000 topics 241 ms, 91 ms, 283 ms ;
  - messages (page et total) 158 ms, 4 ms, 67 ms ; messages sous un préfixe 217 ms, 3 ms, 92 ms.
- Sous plage, l'arbre et le nombre de topics sont recalculés depuis `mqtt_topic_flows` : les connexions de la plage
  d'abord (index de leur étendue), puis leurs lignes par clé (lire l'étendue de `mqtt_topic_flows` parcourait toutes
  les lignes commencées avant la fin de la plage : 1,2 à 1,5 s sur 1 h). Le coût reste linéaire en lignes de la plage :
  au-delà de 300 ms sur la moitié de cette session (`/mqtt/stats` 703 à 723 ms, racine 633 à 645 ms, mesures répétées
  après les bornes de mémoire de la revue). Un niveau lit au plus 100 000 topics (mémoire bornée, réponse marquée
  `partial` au-delà), ce qui ne réduit pas la lecture des lignes de la plage. Non fait : tables MQTT dans la base des
  plages de P5.2b (ajout aux tables copiées et à la construction, empreinte des bases, routes à ouvrir sur la base de la
  plage, première requête de plusieurs secondes de toute façon). Suivi si une capture réelle l'exige.
- Étape `mqtt` (arbre de 100 000 topics) : 2,2 s.
- Import : une ligne par paquet stocké (au plus 10 000 par connexion, accusés rattachés, PING comptés), une ligne
  par topic et sens de chaque connexion ; les paquets QoS 1 et 2 attendent leur accusé en mémoire (32 Mio par
  import, partagés entre les shards).

## MQTT sur WebSocket et MQTT chiffré (P5.15b, 2026-12-06, `feat/mqtt-ws-tls`)

Mesures en mode release sur la machine de développement, chargée par des captures Playwright en parallèle (ordre de
grandeur, à remesurer au repos).

- Analyseur (`mqtt::tests::ws_timings`, ignoré ; table de flux comprise) : 50 000 PUBLISH de 80 octets sur TCP
  10,4 Mo en 81 ms (129 Mo/s) ; les mêmes sur WebSocket, une trame masquée chacun, 10,7 Mo en 89 ms (121 Mo/s), soit
  environ 9 % de plus pour le démasquage et le décodage des trames ; 20 000 connexions HTTP ordinaires (`GET` sans
  Upgrade, lues jusqu'à la fin de la tête de requête puis ignorées) en 120 ms, environ 6 µs par connexion avec la
  table de flux.
- Sessions TLS de MQTT (`mqtt::tests::tls_timings`, ignoré, store seul) parmi 1 000 000 de sessions TLS dont 50 000
  de MQTT (port 8883, ALPN choisi ou proposé), sur 1 000 000 s ; session, 1 h, moitié de la session :
  - `/mqtt/tls` (page de 200 et total) 7,7 ms, 2,9 ms, 4,2 ms ;
  - compteur du module (`ModuleRows::MqttTls`, aussi `encrypted` de `/mqtt/stats`) 5,5 ms, 0,1 ms, 1,5 ms ;
  - recherche (`q`) 84 ms, 0,3 ms, 40 ms.
  Les deux requêtes passent par l'index partiel `tls_sessions_mqtt` (vérifié par `EXPLAIN QUERY PLAN` dans
  `mqtt::tests::tls_sessions_of_mqtt`) : leur coût suit le nombre de sessions MQTT, pas celui de `tls_sessions`.

## Arbre et nombre de topics sous plage (P6.5, 2026-12-11, `perf/messaging-ranges`)

Même jeu que P5.15a (`mqtt::tests::timings` de `netsift-store-messaging`, ignoré, mode release, store seul, machine
de `docs/PERFORMANCE.md` partagée avec un autre agent, charge 2 à 3,5 sur 22 threads) ; médiane de 5 appels après un
premier. Avant : `main` 2276e36, un passage ; après : commit 41d65ce, avec l'ancien regroupement mesuré dans le même
passage. Moitié de la session :

| Requête | Avant | Après |
|---|---|---|
| `/mqtt/stats` | 709 ms | 178 ms |
| nombre de topics seul (dans `/stats`) | 640 ms | 65 ms |
| arbre des topics, racine | 656 ms (642 ms dans le même passage) | 189 ms |
| arbre, niveau profond | 99 ms (94 ms) | 35 ms |

- Sur 1 h : racine 8,6 ms avant, 1,7 ms après ; `/stats` 7,9 ms. Sans plage, rien ne change (`/stats` 202 ms,
  racine 0,07 ms : `mqtt_topics`). Le détail d'un nœud de 20 000 topics (code inchangé, 249 ms, 97 ms, 299 ms)
  reste au bord de 300 ms sur la moitié, comme avant (283 ms en P5.15a).
- Ce qui a changé : l'étape `mqtt` (version 2) classe les topics dans l'ordre de l'arbre (`mqtt_topics.seq`, les
  topics d'un nœud sont un intervalle de rangs) et copie les 1 000 000 de lignes de `mqtt_topic_flows` dans
  `mqtt_topic_spans`, clé = début de l'intersection de la ligne et de sa connexion (la condition des lectures
  d'avant : la connexion et la ligne chevauchent la plage). Sous plage, une lecture de la clé (lignes commencées au
  plus une heure avant la plage) et de l'index partiel des lignes plus longues (`EXPLAIN QUERY PLAN` vérifié par
  `rows_by_time_plan`), puis des sommes en mémoire par rang : 500 000 lignes lues en 130 ms (64 ms pour un simple
  `count(*)` SQL), au lieu du tri de ces lignes par nom de topic. Le nombre de topics n'a besoin que des rangs (un
  bit par topic de l'arbre).
- Nœuds lus par un niveau : ses enfants par nom jusqu'à remplir la page, mais au plus 1 024 au-delà de la page ;
  ensuite (beaucoup d'enfants, peu dans la plage), les enfants qui portent les rangs de la plage, une recherche
  dans l'index `mqtt_topics_seq (parent, seq)` chacun, triés par nom. Les enfants de chaque nœud de la page sont
  comptés par la moins chère des deux voies. Un niveau lit donc au plus environ autant de nœuds que de topics
  de la plage sous son parent, plus sa page (`levels_of_many_children_read_few_nodes` : 3 000 enfants, 2 dans
  la plage, au plus 1 134 nœuds lus, moins de 120 sans marge, au lieu de 6 000).
- Repli sur l'ancien regroupement : étape d'une version antérieure (rejouée à l'ouverture de la session, ADR-014),
  topics hors de l'arbre (`mqtt.topics_folded`, `mqtt_topic_spans` alors laissée vide), sous-arbre coupé par un
  topic contenant U+0001 ou U+0000, triés dans le sous-arbre d'un autre nœud (`mqtt.tree_split`, nœuds rencontrés
  une seconde fois ; table laissée vide), ou plus de 100 000 topics du sous-arbre du parent présents dans la plage
  (réponse `partial` comme avant). Équivalence vérifiée par `rows_by_time_answer_like_the_regrouping` (topics
  imbriqués, niveaux vides, au-delà de 32 niveaux, lignes qui débordent de leur connexion, lignes de plus d'une
  heure, ligne sans connexion, 43 plages, pages de 1, 2 et 500, enfants lus par nom puis par rang seulement) et
  `split_subtrees_fall_back_to_the_regrouping`.
- Coût : étape `mqtt` de 2,1 à 2,2 s à 4,3 à 4,9 s sur cette session (arbre 1,9 s, `mqtt_topic_spans` 2,0 à 2,3 s,
  dont environ 1 s de jointures aux connexions et aux nœuds) ; `mqtt_topic_spans` occupe 58 Mo pour 1 000 000 de
  lignes. Rien à la construction d'une plage (la base des plages n'est pas utilisée, ADR-050).
- Après la revue (lecture bornée des niveaux, index `mqtt_topics_seq`, sous-arbres coupés), même passage :
  racine 188 ms et niveau profond 38 ms sur la moitié, `/stats` 188 ms, étape `mqtt` 5,0 s.
