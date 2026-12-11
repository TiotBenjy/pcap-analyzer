# Performance : IBM MQ

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## IBM MQ (P5.17 phase 2, 2026-12-06, `feat/ibm-mq`)

- Requêtes de la vue sur 100 000 connexions (50 gestionnaires, 40 canaux, 10 000 clients), 1 000 000 de messages
  stockés, 200 000 agrégats d'objets (2 000 files, 400 couples gestionnaire et file de 500 connexions chacun) et
  110 000 sessions TLS dont 10 000 sur le port 1414 (`ibm_mq::tests::timings` de `netsift-store-messaging`, ignoré,
  mode release, store seul, machine de développement partagée avec trois autres agents : charge 7 à 27 pendant la
  mesure, les chiffres varient du simple au double d'un passage à l'autre) ; session, 1 h, moitié de la session :
  - `/ibm-mq/stats` 273 ms, 10 ms, 300 ms ; signalements 264 ms, 35 ms, 160 ms ;
  - connexions (page et total) 15 ms, 28 ms, 26 ms ; filtre `auth-failures` 91 ms, 35 ms, 71 ms ;
  - gestionnaires 434 ms, 12 ms, 155 ms (de 260 à 480 ms selon la charge sur la session entière) ;
  - files 410 ms, 10 ms, 311 ms ;
  - messages (page et total) 32 ms, 11 ms, 35 ms ; messages d'une file 13 ms, 0,8 ms, 13 ms ;
  - transcription d'une connexion 0,8 ms ; détail d'une connexion 0,8 ms ; sessions TLS 3 ms, 1 ms, 3 ms.
- Ce qui a été fait pour tenir ces chiffres (premier passage : statistiques 788 ms, gestionnaires 480 ms, files
  865 ms sur la session entière) :
  - gestionnaires regroupés par les colonnes d'un index sur expression (`server_ip, server_port,
    coalesce(qmgr, qmgr_requested, '')`), parcouru dans l'ordre sans tri sur la session entière ; sous plage, `+`
    sur la première colonne laisse le planificateur sur l'index d'étendue (sinon 190 à 280 ms sur 1 h) ;
  - compteurs des messages couverts par l'index partiel `(ts, id, msg_dir, msg_len)`, codes raison par
    `(rc, ts) WHERE rc != 0`, canaux et clients distincts par leurs index sur la session entière et dans le même
    passage que les autres compteurs sous plage ;
  - application de chaque connexion stockée avec ses lignes de `mq_objects` (plus de jointure par ligne), listes
    de formats concaténées puis lues une fois ; une page de files s'arrête après sa dernière clé dans l'ordre de
    `mq_objects_name` ;
  - `INDEXED BY` retiré des requêtes TLS : l'index partiel n'existe pas pendant un import (ADR-023), le planificateur
    le choisit seul quand la condition est la sienne.
- Restent au-dessus de 300 ms sur la session entière : les gestionnaires (valeurs distinctes par groupe sur toutes les
  connexions, coût linéaire en connexions) et les files quand la page couvre beaucoup de lignes (ici la première page
  de 200 couples lit la moitié des agrégats). Suivi possible : agrégats par gestionnaire et par file dans une étape
  de fin d'import (comme l'arbre des topics MQTT), écartée par la spec tant qu'aucune capture réelle ne l'exige ;
  une telle étape devrait être idempotente et rejouée après un ajout de chunks (ADR-040).
- Import : une ligne par opération stockée (au plus 10 000 par connexion), une ligne par objet et connexion ; les
  requêtes attendent leur réponse en mémoire (1 024 par connexion, budget d'état de 64 Mio par import partagé entre
  les shards), tampons de segments de 64 Kio au plus au-delà des 4 premiers Kio sur un budget de 64 Mio.

## Gestionnaires et files (P6.5, 2026-12-11, `perf/messaging-ranges`)

Même jeu que P5.17 (`ibm_mq::tests::timings`, ignoré, mode release, store seul, machine de `docs/PERFORMANCE.md`,
charge 2,2 à 4,9) ; médiane de 5 appels après un premier, commit 4005258, l'ancien regroupement mesuré dans le même
passage :

| Requête (page de 200 et total) | Avant | Après |
|---|---|---|
| gestionnaires, session | 251 ms (260 ms sur `main` 2276e36 ; 260 à 480 ms en P5.17) | 0,6 ms |
| files, session | 249 ms (322 ms ; 410 ms en P5.17) | 1,0 ms |
| gestionnaires, moitié | 148 ms | 146 ms |
| files, moitié | 271 ms (276 ms ; 311 ms en P5.17) | 125 ms |
| `/ibm-mq/stats`, session et moitié | 269 ms, 272 ms (`main`, un passage) | 235 ms, 245 ms |

- Sur 1 h, tout reste sous 10 ms (gestionnaires 8 ms, files 6 ms).
- Ce qui a changé : nouvelle étape `ibm_mq` (`2501_messaging_ibm_mq.sql`) qui stocke gestionnaires et files de la
  session entière avec les valeurs que les listes calculaient (mêmes requêtes, mêmes traitements) ; listes, totaux
  et compteurs de `/stats` sans plage les lisent dans l'ordre de leur clé (sans tri, vérifié par
  `tables_of_the_step_plans`). La recherche des gestionnaires garde le regroupement (elle filtre les connexions
  avant de les regrouper). Sous plage, les files sont sommées en un parcours des lignes de `mq_objects` des
  connexions de la plage, qui donne la page (les 201 plus petites clés après le curseur) et le total (clés notées,
  au plus 200 000, sinon regroupement SQL) ; `/stats` sous plage compte les files par le même parcours.
  Équivalence vérifiée contre le regroupement (`tables_of_the_step_give_the_same_lists`,
  `queues_under_a_range_answer_like_the_regrouping` : 27 plages, 4 filtres, pages de 1 à 500).
- Coût : étape `ibm_mq` 0,7 s sur cette session (100 000 connexions, 200 000 lignes d'objets), tables de 50 et
  400 lignes. Rien à la construction d'une plage. Restent linéaires : gestionnaires sous plage (146 ms sur la
  moitié) et le reste de `/stats` (compteurs des connexions et des messages, déjà couverts par des index).
