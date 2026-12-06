# Performance : Documents

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Documents (P5.11, 2026-12-06, `feat/documents`)

Banc : `objects::tests::documents_timings` de `netsift-store-files` (ignoré, mode release, store seul),
200 000 images HTTP et 50 000 documents FTP (PDF, DOCX, DOC, EXE, CSV), 250 000 objets en tout ; plages
« 1 h » et « moitié » de la session. Pages de 200 lignes avec leur total (`count(*)`), `kind=document`.

| Requête | Session | 1 h | Moitié |
|---|---|---|---|
| page + total, sans filtre, ordre d'apparition | 7 ms | 66 ms | 127 ms |
| page + total, sans filtre, plus gros d'abord | 6 ms | 133 ms | 108 ms |
| page + total, `category=executable` | 58 à 62 ms | 86 à 88 ms | 110 à 120 ms |
| page + total, recherche `q` | 70 ms | 73 à 83 ms | 159 à 161 ms |
| `/objects/stats?kind=document` | 178 ms | 12 ms | 331 ms |

- Première version (requêtes de Pictures étendues) : statistiques 598 ms sur la session et 1,5 s sur la
  moitié (six balayages : compte, types, catégories, formats, origines, hôtes ; l'ensemble des empreintes
  de la plage recalculé à chacun), pages jusqu'à 700 ms sur la moitié. Corrections : une seule agrégation
  par (type, catégorie, format, origine), regroupée en Rust (quelques dizaines de groupes), plus celle des
  hôtes ; index partiels `objects (id)` et `objects (size, id)` limités aux non-images (la condition
  `mime NOT LIKE 'image/%'` est écrite telle quelle par les requêtes, le planificateur les choisit) ;
  ensemble des empreintes de la plage limité au genre demandé (`resp_mime_magic` / `mime` des transactions
  et transferts : le type détecté d'une transaction est celui de son objet). Reste au-dessus des 300 ms :
  les statistiques sur la moitié de la session (331 ms), comme celles de Pictures sur une plage large
  (`docs/perf/ftp.md`) ; la liste, elle, est sous 170 ms partout.
- Classement à l'étape `objects` (version 2) : 1,6 s pour 250 000 objets sans lecture (images, dont le
  type suffit, et blobs absents), soit environ 6 µs par ligne, surtout l'`UPDATE` ; 297 ms pour 5 000
  documents lus sur disque (tête de 64 Kio, répertoire central ZIP, répertoire OLE), environ 60 µs par
  document. L'étape entière prend 4,7 s sur ce banc extrême (dont environ 3 s pour l'agrégation SQL de la
  version 1, inchangée) ; avec le budget de blobs par défaut (1 Gio), une session réelle a bien moins
  d'objets.
- Import : un document HTTP est retenu en mémoire comme une image (au plus 16 Mio, budget
  `max_retained_bytes` par shard) et débite le même budget de blobs ; les pages, scripts et médias
  retombent à leur aperçu après 512 octets, comme avant.
