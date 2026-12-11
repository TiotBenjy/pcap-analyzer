# Performance : MQTT-SN

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## MQTT-SN (P5.16, 2026-12-06, `feat/mqtt-sn`)

- Requêtes du sous-onglet sur 100 000 sessions (100 passerelles dont 10 publiques, 20 000 clients), 1 000 000 de
  PUBLISH stockés, 1 000 000 de lignes `mqttsn_topic_sessions` sur 10 000 topics, 1 000 agrégats de découverte
  (`mqtt_sn::tests::timings` de `netsift-store-messaging`, ignoré, mode release, store seul, machine de
  développement partagée avec trois autres agents) ; session, 1 h, moitié de la session :
  - `/mqtt/sn/stats` (avec les compteurs des signalements) 155 ms, 91 ms, 516 ms ; signalements 133 ms, 150 ms,
    176 ms ;
  - sessions (page, total, adresses en conflit d'identifiant) 8 ms, 19 ms, 17 ms ; filtre `gateway-id-conflict`
    1 ms, 10 ms, 14 ms ;
  - clients 138 ms, 19 ms, 93 ms ; passerelles 43 ms, 52 ms, 206 ms ; découverte 1 ms, 0,3 ms, 2 ms ;
  - topics 0,4 ms, 85 ms, 849 ms, puis 0,4 ms, 89 ms, 109 ms avec la clé stockée (ci-dessous) ;
  - messages (page et total) 161 ms, 4 ms, 71 ms ; messages d'un topic 4 ms, 0,4 ms, 2 ms ;
  - détail d'une session et première page de sa transcription : moins de 1 ms.
- Sans plage, les topics et les passerelles sont lus dans les tables `mqttsn_topics` et `mqttsn_gateways` de l'étape
  `mqttsn` (prévu par la spec si la mesure dépassait 300 ms : avant elles, topics 1,1 s et passerelles 0,5 s ; le
  nombre de topics de `/stats` passait aussi par le regroupement, 460 ms). L'étape dure 2,3 à 5,3 s sur cette session
  (fins des sessions, regroupement des 1 000 000 de lignes de topics avec le nombre de clients de chacun).
- Sous plage, topics, passerelles et nombre de topics sont regroupés depuis les lignes qui chevauchent la plage.
  Revue : la clé de la liste des topics est stockée (`mqttsn_topic_sessions.tkey`, index `(tkey, first_ts,
  last_ts)`) et la plage y est vérifiée sans l'index de l'étendue (`+first_ts`) : une page s'arrête après ses
  premiers groupes (topics sur la moitié de la session 849 puis 109 ms, `/stats` 516 puis 239 ms). Les passerelles
  restent linéaires en sessions de la plage (206 à 396 ms sur la moitié, machine partagée), comme MQTT
  (`perf/mqtt.md`). Le regroupement des passerelles sous plage évite l'index `(gateway_ip, gateway_port)`
  (`GROUP BY +gateway_ip`) : sinon SQLite parcourait toutes les sessions dans l'ordre de cet index (282 ms sur 1 h,
  52 ms ensuite). Suivi : tables MQTT-SN dans les bases des plages (P5.2b), si une capture réelle l'exige.
- Import : une ligne par message stocké (au plus 10 000 par session, accusés rattachés, PING comptés), une ligne par
  topic et sens de chaque session ; les messages qui attendent un accusé (au plus 256 par session) et les PUBLISH en
  QoS 0 et -1 pendant 10 s restent en mémoire, dans le budget d'état de 32 Mio partagé par les shards.

## Passerelles sous plage (P6.5, 2026-12-11, `perf/messaging-ranges`)

Même jeu que P5.16 (`mqtt_sn::tests::timings`, ignoré, mode release, store seul, machine de `docs/PERFORMANCE.md`,
charge 2,4 à 3,5) ; médiane de 5 appels après un premier, commit c1ca519 (l'ancienne route, page puis total,
mesurée dans le même passage) :

| Passerelles (page et total) | Avant | Après |
|---|---|---|
| session | 43 ms | 43 ms |
| 1 h | 51 ms | 47 ms |
| moitié | 207 ms (240 ms sur `main` 2276e36) | 124 ms |

- Sous plage, la route regroupait les passerelles deux fois (page, puis total) ; `gateways_page_counted` les
  regroupe une fois pour les deux (environ 80 ms de regroupement, puis les compléments des passerelles de la page).
  Les autres requêtes ne changent pas (`/mqtt/sn/stats` 182 ms sur la moitié, topics 98 ms).
- Aucun coût à l'import ni à la construction d'une plage.
