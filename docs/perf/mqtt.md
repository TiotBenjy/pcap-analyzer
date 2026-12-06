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
