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
