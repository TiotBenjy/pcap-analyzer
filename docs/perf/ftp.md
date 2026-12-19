# Performance : FTP

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## FTP (P5.8, 2026-11-23, `feat/ftp`)

- Requêtes de la vue sur 100 000 sessions, 400 000 transferts et 2 M lignes de transcription
  (`ftp::tests::timings`, ignoré, mode release, store seul) : `/ftp/stats` 194 ms sur la session, 7 ms sur
  1 h, 212 ms sur la moitié ; page de sessions avec son total 9 à 15 ms, avec recherche et filtre de
  connexion 12 à 66 ms ; page de transferts filtrée par sens 1 à 8 ms ; détail d'une session (transcription
  de 2 000 lignes au plus et transferts) 1 ms. Les compteurs de sessions (`count(DISTINCT ...)` sur les
  sessions qui chevauchent la plage) sont linéaires en sessions : environ 2 s pour 1 M de sessions FTP,
  au-delà des 300 ms (agrégats précalculés à prévoir si le cas se présente).
- `/objects` sous plage (Pictures, Documents) avec les transferts FTP (`ftp::tests::objects_timings`,
  ignoré, mode release, 200 000 images HTTP et 50 000 fichiers FTP) : la seconde condition `EXISTS` sur
  `ftp_transfers` coûtait jusqu'à +60 % sur la page et +100 % sur les statistiques (moitié de la session :
  page et total 291 ms, statistiques 1,2 s, contre 197 ms et 600 ms avec HTTP seul). Les comptes et les
  statistiques réunissent désormais les empreintes de la plage une fois (`o.sha256 IN (... UNION ALL
  ...)`, index sur `ts`), la page garde les `EXISTS` corrélés qui s'arrêtent avec elle : page et total
  40 ms sur la session, 110 ms sur 1 h, 178 ms sur la moitié ; statistiques 133 ms, 17 ms et 497 ms
  (au-dessus des 300 ms sur une plage large, déjà le cas avant FTP avec 600 ms).
- Import : une ligne `ftp_lines` par commande ou réponse (au plus 2 000 et 256 Kio par session), une ligne
  par transfert ; le contenu d'un transfert est tenu en mémoire jusqu'à sa fin (budget de 128 Mio partagé
  par les shards, ADR-032), écrit une fois dans `blobs/` s'il est complet.

## Pire cas forgé et plage temporelle (P6.6a, 2026-12-19, `perf/files-local`)

Jeu forgé (`ftp::tests::session_timings`, ignoré, mode release) : 1 000 000 de sessions de contrôle sur 7 jours
(essais de mots de passe distribués : 100 000 clients, 1 000 serveurs, 50 000 noms d'utilisateur, la moitié des
connexions refusées), un transfert pour dix sessions. Machine chargée par trois autres agents (charge de 20 à
60), médiane de 3 appels par passe, deux passes ; l'ancienne instruction des compteurs de sessions est
chronométrée dans la même passe que la nouvelle (ligne « avant, même passe »).

| Requête (ms) | entière | 1 h | moitié | 6 jours |
|---|---|---|---|---|
| `/ftp/stats` avant (P5.8, autre passe) | 1 150 | 47 | 647 | 1 820 |
| compteurs de sessions, avant, même passe | 1 093-1 459 | 49-60 | 624-721 | 970-979 |
| `/ftp/stats` après | 480-644 | 55 | 449-526 | 546-569 |
| section « Fichiers » d'un hôte client, avant / après | 151 / 0,3-0,6 | 81 / 0,3-0,7 | 364 / 0,3 | 347 / 0,3 |
| section « Fichiers » d'un hôte serveur, avant / après | 151 / 0,7-1,1 | 75 / 0,3-0,6 | 153 / 0,5 | 235 / 0,5-0,6 |

- **Compteurs de sessions** (migration 2700) : sur la session entière ou une plage large (au moins 20 000
  sessions commencées dans la plage, compte borné), serveurs, clients et noms d'utilisateur sont comptés en
  regroupant chacun son index couvrant (`(server_ip, first_ts, last_ts, ...)`, etc.) au lieu de trois
  `count(DISTINCT ...)` qui triaient chaque session ; les autres compteurs lisent l'index du chevauchement
  `(first_ts, last_ts, login, tls)`. Une plage étroite garde l'ancienne instruction (ses sessions sont peu
  nombreuses et trouvées par l'index du chevauchement). Gain d'environ 2 sur ce jeu ; reste au-dessus de
  300 ms sous charge (environ 0,45 s au repos pour 1 M de sessions : regroupements linéaires en sessions).
- **Section « Fichiers » de la fiche d'un hôte** : les sessions FTP et SMB, les annonces SMB et les objets
  d'une adresse sont lus par des index `(adresse, first_ts, last_ts, ...)` couvrants au lieu d'un parcours de
  la table (les objets d'un hôte, client ou serveur, par `MULTI-INDEX OR`).

Mêmes réponses : test d'équivalence des deux formes contre l'ancienne instruction
(`session_figures_answer_like_the_former_statement`, 800 sessions aléatoires dont des noms absents, 5 plages)
et réponses de l'API identiques avant et après la migration 2700.
