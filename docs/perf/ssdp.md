# Performance : SSDP

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## SSDP (P5.5, 2026-11-22, `feat/ssdp`)

- Requêtes de la vue sur 500 000 messages de 2 000 appareils (`ssdp::tests::timings`, ignoré, mode
  release, store seul) : `/ssdp/stats` 182 ms sur la session, 8 ms sur 1 h, 194 ms sur la moitié ; page de
  messages 2 à 13 ms ; filtre de type avec recherche 72 ms au pire ; page d'appareils 11 ms. Chaque agrégat
  lit un index couvrant terminé par `ts`, le coût est donc linéaire en nombre de messages de la plage :
  environ 3 à 4 s pour `/ssdp/stats` sur 10 M messages SSDP, ce qu'une capture d'attaque par réflexion
  SSDP peut contenir (au-delà des 300 ms ; agrégats précalculés à prévoir si le cas se présente).
- Stockage : un enregistrement par datagramme avec son texte brut borné à 2 048 octets, soit au plus
  environ 2 Kio par message sur disque, plus les index (300 à 400 octets de brut pour un message courant) ;
  10 M messages de taille maximale pèseraient environ 20 Go.

## Réflexion SSDP et plage temporelle (P6.6a, 2026-12-19, `perf/files-local`)

Jeu forgé (`ssdp::tests::reflection_timings`, ignoré, mode release) : réflexion SSDP vue par sa victime,
2 000 000 de réponses en deux jours depuis 5 000 réflecteurs (adresses publiques, 50 modèles de routeur, cinq
cibles chacun dont l'`uuid:` du réflecteur), dans 7 jours d'annonces d'un réseau local de 2 000 appareils
(200 000 messages). Machine chargée (charge de 20 à 60), médiane de 3 appels.

| Requête (ms) | entière | 1 h | moitié | 6 jours |
|---|---|---|---|---|
| `/ssdp/stats` | 799 | 106 | 1 620 | 2 200 |
| appareils : page + cibles + total, avant (une requête de cibles par appareil) | 10-24 | | | |
| appareils : page + cibles + total, après | 7,7-16 | | | |
| messages, page + total | 4-206 | | | |

- **Cibles d'une page d'appareils** : une recherche par appareil dans l'index `(uuid, src_ip, target)` au lieu
  d'une requête de cibles par appareil (commit `perf(ssdp)`), mêmes réponses.
- **Limite documentée, `/ssdp/stats` sous réflexion** : cinq regroupements (types, émetteurs distincts, cibles,
  logiciels, émetteurs les plus actifs) parcourent chacun un index couvrant terminé par `ts`, soit environ
  250 à 450 ms chacun pour 2,2 M messages au repos (script Python sur une copie de la base) : linéaire en
  messages de la plage. Piste : compteurs par minute, heure et jour en fin d'import comme SIP (ADR-050,
  `docs/perf/sip.md`), à condition de mettre en commun le découpage d'une plage en seaux
  (`netsift-store-messaging/src/sip/buckets.rs`) dans le socle, hors du périmètre de P6.6a.
