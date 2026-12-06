# Performance : rapports

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Rapports (P5.18, 2026-12-06, `feat/reports`)

Banc : session du jeu `mix-5G` (`./x.sh bench gen` puis `ingest`, 4 cœurs) : 8 894 735 paquets,
843 955 flux, 79 210 hôtes, 1,7 Go de session, 7 jours. Commande `netsift report` en build release
(même code que le job de l'API), une exécution par ligne et deux passages ; durée murale et pic de
mémoire résidente (`VmHWM` de `/proc/<pid>/status`, échantillonné toutes les 20 ms) ; option `--timings`
pour la durée de chaque étape.

| Rapport | Période | Durée | VmHWM | Fichier |
|---|---|---|---|---|
| synthèse (en) | session | 0,9 à 1,4 s | 16 Mio | 13 Kio |
| technique (en) | session | 4,6 à 4,7 s | 16 Mio | 73 Kio |
| technique (fr) | un jour | 4,6 à 4,8 s | 15 Mio | 76 Kio |
| technique (en) | une heure | 2,5 à 3,0 s | 13 Mio | 71 Kio |
| synthèse (fr) | un jour | 0,6 s | 14 Mio | 14 Kio |

- **Mémoire bornée** : 13 à 17 Mio quelle que soit la période (cache de pages SQLite par défaut et
  modèle borné : top 10, 10 preuves par règle, 25 fichiers, 50 identifiants) ; la taille du fichier ne
  dépend pas de la session (13 Kio pour la synthèse, 71 à 76 Kio pour le rapport technique complet).
- **Étapes les plus longues** (technique, session entière) : DNS 1,0 s, observé (chiffres de la synthèse)
  0,9 s, HTTP 0,9 s, indicateurs 1,0 s, hôtes et flux 0,5 s, règles 0,5 s. Sous une heure, hôtes et
  flux 1,7 s (sommes des flux qui chevauchent la plage, lues par l'index `flows_last_ts`) et indicateurs
  0,6 s ; le reste sous 0,2 s.
- **Première version** : synthèse 8 à 9 s, technique 18 à 20 s sur la session, 9 à 10 s sur une heure.
  Corrections :
  - règle `port-scan` : `GROUP BY src_ip` lu par l'index `flows_src_ip`, une recherche dans la table par
    flux (3,2 s), exécuté deux fois (compte et preuves). Désormais un seul passage `NOT INDEXED` (table
    lue dans l'ordre, 0,1 s pour filtrer) qui compte chaque source et garde les 10 plus actives : règles
    7,0 s -> 0,5 s ;
  - conditions de période sur la session entière : toujours vraies, elles poussaient SQLite à parcourir
    des tables par un index temporel (une recherche par ligne). Elles sont retirées du texte avant la
    préparation quand le rapport porte sur toute la session (`collect::sql_for`, testé) ;
  - serveurs DNS : groupement par `coalesce(responder_ip, server_ip)` lu par l'index
    `dns_messages_responder` non couvrant (1,7 s) ; désormais `NOT INDEXED` (0,15 s) ; noms DNS des
    indicateurs et de la synthèse : `+proto` évite l'index `dns_messages_proto_error` au profit de l'index
    couvrant des noms ;
  - adresses publiques des indicateurs : `host_traffic` (repli de fin d'import) sur la session entière au
    lieu de la somme des flux (1,7 s -> 0,07 s).
- Suivi possible : sous plage, sommes des flux en deux branches comme `count_active_flows` (flux courts
  par `first_ts`, flux longs par l'index partiel `flows_long`) pour éviter le parcours de `flows_last_ts`
  sur une plage au milieu d'une longue session. Non fait : le rapport est un job en arrière-plan avec
  progression, sous 5 s sur le banc.

## Rapports PDF (P5.19, 2026-12-06, `feat/reports-pdf`)

Même banc (`mix-5G` régénéré à l'identique, importé sur 4 cœurs : 8 894 735 paquets, 843 955 flux), même
méthode (`netsift report` en release, deux passages, durée murale et `VmHWM` échantillonné toutes les 20 ms) ;
`--timings` donne en plus la durée du rendu seul (`render pdf` / `render html`).

| Rapport | Période | Format | Durée | Rendu | VmHWM | Fichier | Pages |
|---|---|---|---|---|---|---|---|
| synthèse (en) | session | PDF | 0,71 s | 5 à 6 ms | 17 Mio | 26 Kio | 2 |
| synthèse (en) | session | HTML | 0,71 s | < 1 ms | 17 Mio | 14 Kio | |
| technique (en) | session | PDF | 3,5 s | 30 à 32 ms | 17 Mio | 80 Kio | 14 |
| technique (en) | session | HTML | 3,5 s | 1 ms | 17 Mio | 81 Kio | |
| technique (fr) | session | PDF | 3,5 s | 31 ms | 17 Mio | 85 Kio | 15 |
| technique (fr) | un jour | PDF | 3,4 s | 32 ms | 17 Mio | 85 Kio | |
| synthèse (fr) | un jour | PDF | 0,45 s | 6 ms | 15 Mio | 27 Kio | |

Session de démonstration (`netsift demo-session`, build de debug) : synthèse en 2 pages (29 Kio en, 31 Kio fr,
rendu 11 à 13 ms), rapport technique en 20 pages en anglais (99 Kio) et 23 en français (108 Kio), rendu 92 à
99 ms.

- **Le rendu PDF ne compte pas** : 30 ms sur 3,5 s pour le rapport technique, la lecture de la base reste
  l'essentiel ; la mémoire ne bouge pas (le document est borné, les polices sont lues dans le binaire, krilla
  n'en garde que les glyphes utilisés).
- **Taille des fichiers** : un PDF technique pèse autant que le HTML (les trois sous-ensembles de polices,
  environ 20 Kio, compensent les flux compressés) ; une synthèse PDF pèse le double de la HTML pour la même
  raison. Elle ne dépend pas de la session.
- **Taille du binaire** : `netsift` en release (profil du dépôt : LTO fin, une unité de compilation, sans
  informations de débogage), même commit de base pour le code (`main` à `90aac8a`, aucun changement Rust depuis
  `2ae9e34`) : 26 555 928 octets avant, 29 510 608 après, soit **+2,8 Mio (+11 %)**, dont environ 0,58 Mio de
  polices (trois fichiers TTF) et 2,2 Mio de code (krilla, `pdf-writer`, `skrifa`/`read-fonts`/`write-fonts`,
  `subsetter`, `kurbo`, notre mise en page). Le binaire desktop gagne autant (même crate).
- Écarts entre la démonstration et le banc : la démonstration a plus de constats et d'identifiants (preuves et
  tableaux plus longs), d'où plus de pages.
