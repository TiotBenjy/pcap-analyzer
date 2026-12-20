# Documents

Tâche ROADMAP P5.11 (`feat/documents`). Décision : ADR-039 (complète ADR-016).

## Référence

`docs/reference/private/documents.png` : une simple liste de liens (nom de fichier = UUID + extension, icône
PDF ou DOC), sans taille, sans origine ni empreinte. On reprend la fonction (lister et récupérer les
fichiers non images extraits du trafic), pas la présentation.

## But

Répondre à « quels fichiers (documents, archives, exécutables...) ont circulé en clair, entre qui, et
lesquels sont suspects ? » : chaque fichier extrait qui n'est pas une image, avec son type réel (lu dans
son contenu), sa taille, son origine (protocole, flux, client et serveur, URL ou chemin) et son
empreinte SHA-256, téléchargeable pour une analyse hors de NetSift. Pendant de Pictures (`pictures.md`),
qui montre les images de la même table.

## Données

### Origine des objets

La table `objects` (migration 0700, ADR-016) réunit à la fin de l'import, une ligne par SHA-256 :

- **HTTP** : corps de réponse complets (pas de `206`), décodés, entre 32 o et 16 Mio. Jusqu'ici seules les
  images y arrivaient (ADR-016). Cette tâche ajoute les **documents, archives et exécutables** reconnus par
  leur signature (liste fermée `DOCUMENT_TYPES` de `netsift_analyze::http::objects`, ADR-039) : PDF, RTF,
  ZIP (donc OOXML, ODF, JAR, APK, EPUB), conteneur OLE (Office 97-2003, MSI, MSG), gzip, bzip2, xz, zstd,
  7z, RAR, tar, CAB, PE, ELF, Mach-O. Restent exclus, comme avant : pages HTML, XML, JSON, scripts, CSS,
  polices, WebAssembly, audio et vidéo (bruit de navigation, volume), corps de requête (formulaires,
  téléversements, qui peuvent porter des secrets). Le `Content-Type` annoncé ne joue aucun rôle.
  Même budget de session qu'ADR-016 (`max_blob_bytes`, 1 Gio, partagé avec les images) et même rétention
  bornée par shard (`max_retained_bytes`) : un corps est gardé au-delà de son aperçu seulement si ses
  512 premiers octets décodés portent une signature d'image **ou de document**.
- **FTP** : tous les fichiers transférés en entier (64 Mio au plus, ADR-032), quel que soit leur type,
  déjà présents depuis P5.8.
- **SMB** (P5.25, ADR-042) : fichiers lus ou écrits en SMB2/3 et recollés en entier (octets couvrant exactement
  `[0, taille)`, 64 Mio au plus), quel que soit leur type, comme FTP. `uri` vaut `\\serveur\partage\chemin`
  (le chemin seul si le `TREE_CONNECT` n'a pas été vu), sans hôte ; un fichier partiel n'est jamais un objet
  (compté dans `smb_files` et la vue SMB). Voir `smb.md`.

Documents liste les objets dont le type détecté n'est **pas** une image (`mime NOT LIKE 'image/%'`),
complément exact de Pictures. Une session importée avant cette tâche n'a pas stocké les documents HTTP :
son module Documents est « non analysé » jusqu'à un réimport (ADR-013), même si elle a des fichiers FTP.

### Classification (sans exécuter ni décompresser)

Faite une fois, à l'étape de fin d'import `objects` (ADR-014, même étape que la table, ADR-039), par
`netsift_dissect::documents::classify` (appelée par `netsift_store_files::documents`, qui lit le blob, ADR-049),
fonction pure sur des octets bornés : les **64 premiers Kio**
du blob, plus, pour une archive ZIP, son **répertoire central** (au plus 256 Kio lus à l'adresse que donne
l'enregistrement de fin, lui-même cherché dans les 64 derniers Kio), et le nom de fichier (dernier segment
du chemin FTP ou de l'URL, sans requête ni fragment). Aucune décompression, aucun chemin dérivé du contenu,
aucune allocation proportionnelle à un champ de longueur lu ; un blob absent ou illisible est classé d'après
le type détecté par l'analyseur seul.

Deux colonnes ajoutées à `objects` (migration `2000_documents.sql`) : `format` (identifiant court, sert
aussi d'extension de téléchargement) et `category`, plus `mismatch` (nom et contenu en désaccord).

| Catégorie | Formats (`format`) | Signal lu |
|---|---|---|
| `document` | `pdf`, `rtf`, `docx`, `docm`, `xlsx`, `xlsm`, `pptx`, `pptm`, `odt`, `ods`, `odp`, `odg`, `epub`, `doc`, `xls`, `ppt`, `msg` | signature ; ZIP : noms du répertoire central (`word/`, `xl/`, `ppt/`, avec `vbaProject.bin` pour les formats à macros) ou entrée `mimetype` non compressée en tête (ODF, EPUB) ; OLE : noms des entrées du premier secteur du répertoire (`WordDocument`, `Workbook`/`Book`, `PowerPoint Document`, `__substg1.0_`) |
| `archive` | `zip`, `gz`, `bz2`, `xz`, `zst`, `7z`, `rar`, `tar`, `cab` | signature (`ustar` à l'octet 257 pour tar) |
| `executable` | `exe`, `dll`, `elf`, `macho`, `msi`, `jar`, `apk`, `wasm`, et l'extension d'un script (`ps1`, `bat`, `cmd`, `vbs`, `js`, `hta`, `sh`, `py`) | PE : `MZ` puis `PE\0\0` à `e_lfanew`, bit `DLL` des caractéristiques ; ELF ; Mach-O ; OLE à CLSID MSI ; ZIP avec `AndroidManifest.xml` et `classes.dex` (APK) ou `META-INF/MANIFEST.MF` (JAR) ; texte dont l'extension est un script (`ps1`, `bat`, `cmd`, `vbs`, `js`, `hta`, `sh`, `py`) |
| `text` | `html`, `xml`, `json`, `csv`, `txt` | signature de balisage ; sinon UTF-8 valide sans NUL, au moins 95 % de caractères imprimables sur les 4 premiers Kio |
| `media` | `audio`, `video`, `font` | signature (MP3, Ogg, MP4, WOFF) |
| `image` | sous-type (`png`, `jpeg`...) | signature (Pictures) |
| `other` | `bin`, `ole` | rien de reconnu, ou conteneur OLE sans entrée reconnue ni extension qui l'affine |

Règles :

1. **Le contenu décide.** L'extension ne fait qu'affiner un conteneur générique : ZIP sans signal
   (`docx`, `xlsx`, `pptx`, `odt`, `jar`, `apk`, `epub`...), OLE sans entrée reconnue (`doc`, `xls`, `ppt`,
   `msg`, `msi`, et `docx`/`xlsx`/`pptx` pour un document Office chiffré, qui est un conteneur OLE), ou
   texte (`csv`, `json`, scripts). Un contenu non reconnu reste `bin`, quel que soit son nom.
2. **Désaccord nom / contenu** (`mismatch`) : l'extension est connue, le contenu est identifié (pas
   `other`), et leurs catégories diffèrent, sauf un format dérivé de ZIP nommé `.zip`. C'est le cas d'un
   exécutable nommé `facture.pdf` ou `photo.jpg`, d'un MSI nommé `.doc` : signalé dans la liste et filtrable.
3. Le type MIME détecté par l'analyseur (`mime`) reste celui de la colonne existante (filtres de Pictures,
   vue HTTP) ; `sniff_mime` du socle des analyseurs gagne les signatures RTF, bzip2, xz, zstd, CAB, tar et
   Mach-O. Côté HTTP, un PE (`MZ`) n'est retenu que si `e_lfanew` désigne `PE\0\0` dans les octets lus.
4. Les images sont classées par un seul `UPDATE` sur leur type détecté, sans lecture ni désaccord de nom
   (elles relèvent de Pictures) ; les autres objets par lots de 1 000 en keyset, mémoire bornée.
5. Quand la première occurrence d'un objet change de nom ou de type (ajout de chunks, P5.13), l'étape
   remet son classement à NULL et le refait.

Miniatures : jamais pour un objet non image (`thumb = 'none'` dès l'étape, y compris pour les lignes
`pending` déjà présentes) ; le passage des miniatures du moteur ne les décode plus et l'API refuse de rendre
un objet non image.

### Tables et index (migration `2000_documents.sql`, plage 2000-2099)

- `objects.format TEXT`, `objects.category TEXT` (NULL tant que l'étape n'a pas classé la ligne),
  `objects.mismatch INTEGER NOT NULL DEFAULT 0`.
- Index (différés pendant l'import, ADR-023) : `objects (category, id)`, `objects (source, id)`,
  `objects (format, id)`, et deux index partiels limités aux non-images, `objects (id)` et
  `objects (size, id)` (`WHERE mime NOT LIKE 'image/%'`, condition écrite telle quelle par les requêtes de
  la vue), pour les deux ordres de la liste.
- Vue `documents` (`SELECT * FROM objects WHERE mime NOT LIKE 'image/%'`), comptée par l'Overview
  (`MODULES` : `("documents", "documents")`, `ModuleRows::Documents` sous plage, même règle que Pictures).
- Étape `objects` : passe en version 2 (classification, `thumb = 'none'` hors images) ; rejouée à
  l'ouverture d'une session existante, elle classe ses lignes sans toucher aux miniatures.

### API (`crates/netsift-api-files/src/objects.rs`, routes existantes étendues)

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/sessions/{id}/objects/stats?kind=document` | `ObjectStats` : nombre, octets, occurrences, `categories`, `formats`, `sources`, `hosts`, `mismatches` |
| GET | `/sessions/{id}/objects?kind=document&category=&format=&source=&mismatch=&min_size=&max_size=&q=&sort=&order=&limit=&cursor=` | `Page<ObjectItem>` |
| GET | `/sessions/{id}/objects/{sha256}` | l'original, en pièce jointe (inchangé) |

- `kind` : `image` (défaut, Pictures), `document` (tout sauf les images), `all`.
- `category` (une des catégories ci-dessus sauf `image`), `format` (identifiant exact), `source` (`http`,
  `ftp`, `smb`), `mismatch=true`, `min_size` / `max_size` (octets, bornes incluses), `q` (texte dans l'hôte,
  l'URL ou le chemin, ou préfixe hexadécimal de l'empreinte), `sort` = `time` (ordre d'apparition, défaut) ou
  `size`, `order` = `asc` / `desc`. Valeur inconnue : 400 problem+json. Texte de plus de 256 octets : 400.
- `ObjectItem` gagne `format`, `category`, `mismatch`, et `file_name` prend l'extension du format détecté
  (jamais l'annoncée) ; un exécutable ou un script, un fichier de balisage (`html`, `xhtml`, `svg`, `xml`)
  ou un document Office à macros (`docm`, `xlsm`, `pptm`) reçoit en plus `.bin`
  (`setup-0a1b2c3d4e5f.exe.bin`) pour qu'un double-clic ne l'exécute ni ne le rende.
- Téléchargement : route existante, `application/octet-stream`, `Content-Disposition: attachment`,
  `Content-Security-Policy: sandbox`, `nosniff`, `no-store` (ADR-016). Aucune route de rendu pour un
  document : `thumb` et `preview` répondent 404 (`thumb = 'none'`).

### Filtre temporel (ADR-030)

Même sémantique que Pictures : un objet est retenu s'il a été porté par au moins une transaction HTTP, un
transfert FTP ou un fichier SMB *ponctuel(`ts`)* dans la plage ; `occurrences`, `first_ts` et `last_ts` sont alors ceux de la
plage. Statistiques et total suivent la plage de la liste. Le téléchargement n'est pas filtré (fichier par
identifiant). La vue s'inscrit avec `timeRange: true`.

### Pagination et performance

Keyset sur `id` (ordre d'apparition) ou `(size, id)`, jamais d'`OFFSET` ; le total est un `count(*)` avec
les mêmes filtres. Sous plage, la page garde les `EXISTS` corrélés qui s'arrêtent avec elle, le total et les
statistiques réunissent les empreintes de la plage une fois (`IN (... UNION ALL ...)`, `docs/perf/ftp.md`),
limitées aux transactions et transferts dont le type détecté n'est pas une image. Les statistiques sont
une seule agrégation par (type, catégorie, format, origine), plus celle des hôtes.
Cible : < 300 ms par requête sur une session riche en objets (200 000 images et 50 000 documents), mesurée
dans `docs/perf/documents.md` : liste sous 170 ms partout, statistiques 178 ms sur la session et 331 ms sur
la moitié (au-dessus, comme Pictures sur une plage large). Coût de la classification : deux lectures bornées par objet non image, à la
fin de l'import (mesuré au même endroit).

## Mise en page

- En-tête : titre « Documents », sous-titre (nom de la session), compteur total.
- Bandeau de statistiques (2 colonnes, 4 dès `lg`) : fichiers (et nombre de formats), taille totale, transferts (occurrences),
  noms trompeurs (`mismatch`, ton d'avertissement s'il y en a).
- Carte « Fichiers » : filtres en tête (recherche ; catégorie, liste déroulante avec les comptes, les
  catégories absentes masquées ; protocole ; taille par tranches : < 100 Kio, 100 Kio-1 Mio, 1-10 Mio,
  > 10 Mio ; interrupteur « Noms trompeurs » avec son compte ; bouton « Effacer ») ; total à côté du titre,
  tri (ordre d'apparition / plus gros d'abord) seul dans les actions, sur sa propre ligne en étroit.
- « Nom trompeur » en ambre (avertissement) partout : bandeau, badge de ligne, note du détail ; badges de
  format en texte neutre.
- Liste dépliable (`ExpandableList`, pagination keyset, « charger plus ») :
  - ligne large (`md`+) : format (badge), nom de fichier tronqué au milieu, taille, protocole, client
    vers serveur (`xl`+), heure de première apparition ; badge « Nom trompeur » ;
  - ligne étroite : nom puis format, taille et heure sur une deuxième ligne ;
  - détail : type détecté et type annoncé, catégorie, partage (SMB), URL ou chemin FTP ou SMB (texte, jamais un lien actif), client et
    serveur (`Endpoint`), flux, occurrences, première et dernière apparition, SHA-256 complet (copie),
    explication du nom trompeur, bouton Télécharger (erreur affichée sous le bouton).
- États : chargement (squelette), erreur (réessayer), vide (« Aucun document extrait »), aucun résultat
  pour les filtres.

## Améliorations par rapport à la référence

- Type réel lu dans le contenu, catégorie et format, au lieu d'une icône déduite de l'extension.
- Taille, origine (protocole, hôtes, URL ou chemin), occurrences, horodatages et empreinte SHA-256.
- Signalement des noms trompeurs (exécutable déguisé), filtres et tri, filtre temporel.
- Téléchargement sûr (pièce jointe neutre, jamais rendu, `.bin` ajouté aux exécutables, au balisage et
  aux documents à macros).

## Critères d'acceptation

- `classify` : tests unitaires par format (PDF, DOCX, XLSX, PPTX, ODT, EPUB, JAR, APK, ZIP nu, DOC, XLS,
  MSI, MSG, OLE inconnu, PE exe et dll, ELF, Mach-O, gzip, tar, texte, script, binaire inconnu), désaccords
  (PE nommé `.pdf`, MSI nommé `.doc`), entrées hostiles (répertoire central tronqué ou à décalages hors
  limites, secteur OLE hors fichier, `e_lfanew` énorme, octets aléatoires et toutes les troncatures) sans
  panique.
- HTTP : un PDF et un ZIP servis en réponse deviennent des objets, une page HTML, un script et un corps de
  requête non (tests de l'analyseur et pcap synthétique).
- Store : étape `objects` v2 (classement, `thumb = 'none'`, rejeu sans perte de miniatures), filtres et
  statistiques, sous plage ; instantané `insta` d'une page de documents.
- API : `kind=document`, chaque filtre, 400 sur valeur inconnue, nom de téléchargement (`.bin` des
  exécutables), en-têtes de téléchargement, 404 des rendus d'un document.
- Démo (`crates/netsift-cli/src/demo/documents.rs`, rang 130) : documents variés en HTTP et FTP, dont un nom
  trompeur.
- `./x.sh shots documents all` vert (pas de débordement ni de chevauchement, 375 à 1920 px, en et fr).

## Suivis

- Pas de cible de fuzz pour `classify` : la crate `fuzz/` ne dépend pas du store. Les tests unitaires
  couvrent toutes les troncatures, des octets inversés un à un et des octets pseudo-aléatoires derrière
  chaque signature ; une cible demanderait la dépendance `fuzz/` -> `netsift-store-files` (ou de déplacer
  le classeur dans une crate de parsing).
- Un objet classé sans blob (fichier absent ou illisible lors de l'étape) est classé d'après le type détecté et
  le nom seuls, et marqué (`objects.content_read = 0`, migration 3300, P7.2) : la prochaine exécution de
  l'étape `objects` (ajout de chunks, qui peut stocker ce blob) le reclasse depuis son contenu si le fichier
  est alors présent. Rien ne relance l'étape si le fichier réapparaît seul (remis à la main) : le
  classement attend alors le prochain ajout. Les sessions importées avant la migration ne sont pas marquées.

## Questions ouvertes

1. **Extraction SMB.** Elle n'existe pas (voir « Origine des objets ») et représente un travail d'analyseur
   (état par `FileId`, PDU de plusieurs Mio lues en flux, recollage borné, SMB3 chiffré exclu, tests et
   fuzz). *Recommandation* : tâche distincte (`feat/smb-files`) ; cette tâche livre la vue et la table prêtes
   pour `source = 'smb'`. Appliquée ; réalisée par P5.25 (ADR-042).
2. **Types HTTP retenus.** Faut-il aussi stocker HTML, scripts ou médias ? *Recommandation* : non, liste
   fermée de documents, archives et exécutables (forensiquement utiles, peu nombreux en navigation) ; les
   pages et scripts restent hors disque comme le veut ADR-016. Appliquée.
3. **Taille maximale HTTP.** 16 Mio (images) ou 64 Mio (FTP) ? *Recommandation* : garder 16 Mio, borne de la
   rétention en mémoire par shard ; au-delà, la transaction reste visible dans HTTP sans objet. Appliquée.
4. **Où classer ?** Dans l'analyseur (corps en mémoire) ou à la fin de l'import ? *Recommandation* : à la
   fin de l'import, dans l'étape `objects`, sur les blobs : une seule implémentation pour HTTP, FTP et le
   futur SMB, rejouable sur les sessions existantes, sans colonne nouvelle dans les tables des protocoles.
   Appliquée (ADR-039).
5. **Nom de téléchargement d'un exécutable.** *Recommandation* : extension détectée suivie de `.bin`, pour
   qu'aucun double-clic ne lance un binaire extrait. Appliquée.
6. **Filtres dans l'URL.** *Recommandation* : état local, comme Pictures et FTP (aucune vue d'objets ne les
   met dans l'URL aujourd'hui) ; la plage temporelle, elle, est dans l'URL. Appliquée.
