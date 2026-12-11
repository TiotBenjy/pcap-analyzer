# Performance : SIP

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## SIP (P5.6, 2026-11-23, `feat/sip`)

- Requêtes de la vue sur 1 000 000 de messages (125 000 appels de 8 messages, un sur 250 par une passerelle
  média, 500 enregistrements et des balayages, `sip::tests::timings`, ignoré, mode release, store seul,
  machine chargée par d'autres compilations, charge moyenne 6 à 9 sur 22 threads) : `/sip/stats` 249 à
  283 ms sur la session, 32 ms sur 1 h, 275 à 288 ms sur la moitié ; page de messages 3 à 26 ms ; page
  d'appels avec leurs médias 14 à 40 ms ; recherche dans les enregistrements 3 ms ; scanners 2 à 30 ms.
  Détail de `/sip/stats` sur la session : méthodes 98 ms, user-agents 94 ms (classement et nombre
  distinct en un parcours), codes de réponse 55 ms (index couvrants terminés par `ts`, classements
  bornés en SQL), dialogues 15 à 24 ms (index couvrant `(method, state, duration_ns)`, 116 ms avant).
  Coût linéaire en nombre de messages de la plage : au-delà d'environ 1 M de messages SIP, `/sip/stats`
  dépasse 300 ms (agrégats précalculés par l'étape `sip` à prévoir si le cas se présente).
- Étape de fin d'import `sip` : 8,3 à 9,4 s pour 1 M de messages, 125 500 dialogues et 325 000 flux UDP
  (un parcours par l'index `(call_id, ts)`, mémoire bornée à un dialogue). Dont la jointure des
  250 000 médias aux flux : 2,7 s (charge moyenne 4), dont 200 000 flux émis par la même adresse de
  passerelle (table temporaire des extrémités, `flows_service` en destination, un parcours des flux
  en source, puis un parcours groupé par extrémité avec recherches dichotomiques et sommes préfixes,
  sans borne sur le début des flux). La sous-requête corrélée d'origine prenait 17,5 s pour 500 médias
  dans ce cas (mesure de revue).
- Stockage : un enregistrement par message avec son texte brut borné à 4 096 octets (400 à 600 octets
  pour un message courant, plus le SDP), secrets d'authentification masqués avant stockage.

## `/sip/stats` par seaux temporels (P6.5, 2026-12-11, `perf/messaging-ranges`)

Même jeu que P5.6 (`sip::tests::timings`, ignoré, mode release, store seul, machine de `docs/PERFORMANCE.md`, charge
4 à 7, puis 15 à 24 pendant un second passage aux mêmes temps de requête) ; médiane de 5 appels après un premier,
commit aab9bfa, l'ancien comptage mesuré dans le même passage :

| Requête | Avant | Après |
|---|---|---|
| `/sip/stats`, session | 253 ms (`main` 2276e36 ; 249 à 283 ms en P5.6) | 20 à 22 ms |
| `/sip/stats`, 1 h | 32 ms | 33 à 34 ms |
| `/sip/stats`, moitié | 276 ms | 74 à 75 ms |
| compteurs des messages seuls, session | 233 à 236 ms | 3,9 à 4,8 ms |
| compteurs des messages seuls, moitié | 226 à 228 ms | 10,6 à 10,9 ms |

- Ce qui reste dans `/stats` : nombre d'émetteurs distincts (`count(DISTINCT src_ip)`, environ 50 ms sur la moitié,
  linéaire en messages de la plage) et dialogues (15 à 35 ms).
- Ce qui a changé : l'étape `sip` (version 2) compte les messages par minute, heure et jour
  (`2502_messaging_sip.sql` : méthodes, codes de réponse avec la plus petite phrase, user-agents, scanners). Une plage
  est lue en jours entiers, heures et minutes entières de ses côtés (au plus cinq intervalles de seaux), et le reste
  (moins d'une minute de chaque côté, plus les messages d'avant 1970, jamais mis en seau) est compté dans
  `sip_messages` par l'index de `ts` (`counters_by_bucket_plans`) ; les parties sont additionnées en SQL (mémoire
  bornée quel que soit le nombre d'user-agents). Avec des seaux d'une minute seulement, la session lisait
  252 000 lignes d'user-agents (500 téléphones, 134 ms) : la hiérarchie en lit 3 000. Équivalence vérifiée par
  `counters_by_bucket_answer_like_the_messages` (messages autour des limites de seaux, avant 1970, sans méthode,
  code, phrase ou user-agent, 50 plages, classements de 1, 3 et 100).
- Coût : 1,7 à 1,9 s de plus pour l'étape `sip` (2,6 s sous charge 15 à 24), sur 8 à 11 s, pour 1 000 000 de messages
  (méthodes et user-agents comptés dans l'ordre de leurs index couvrants, sans tri ; codes et scanners groupés par
  minute en SQL, puis par heure et jour) ; 23 Mo de seaux (dont 18 Mo d'user-agents, 325 000 lignes) pour 450 Mo de
  messages et de leurs index. Rien à la construction d'une plage.
