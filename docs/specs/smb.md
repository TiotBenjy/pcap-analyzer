# SMB

Référence : `docs/reference/private/smb.png`.

## But

Inventorier les informations d'hôtes exposées par le trafic NetBIOS/SMB d'un réseau (noms, domaines,
version d'OS, rôles annoncés) et recenser les échanges d'authentification observés. Objectif d'audit
défensif : savoir ce qu'une capture révèle d'un parc, au même titre que les outils forensiques établis.

## Données

Analyseur `smb_netbios` :
- NetBIOS Datagram (UDP 138) + mailslot `\\MAILSLOT\\BROWSE` : Host / Local Master / Domain Announcement
  -> `smb_announces` (IP, nom d'hôte, domaine ou destination NetBIOS, version d'OS annoncée -> libellé lisible
  via table de correspondance, rôles annoncés via les bits SV_TYPE_*, commentaire, horodatage).
- SMB1/SMB2/3 sur TCP 139/445 : négociation (dialecte retenu), Session Setup. Lorsqu'un échange d'authentification
  NTLM est présent, l'analyseur enregistre sa **présence** et les métadonnées non secrètes (domaine, nom de compte,
  nom de station, type de message), et émet un `FilesRecord::Credential` de type `ntlm` pour l'onglet Credentials, qui
  centralise le traitement des éléments sensibles (voir `specs/credentials.md`). La vue SMB elle-même n'affiche pas
  de secret.

- Fichiers lus et écrits en SMB2/3 (tâche P5.25, ADR-042) : suivi de `TREE_CONNECT` (chemin du partage),
  `CREATE` (nom, identifiant de fichier, taille à l'ouverture), `READ` et `WRITE` (décalage, longueur, données),
  `SET_INFO` (fin de fichier) et `CLOSE` (taille finale si demandée). Requêtes et réponses appariées par
  `MessageId` (une réponse `STATUS_PENDING` provisoire laisse la requête en attente), chaînes composées
  comprises (identifiant de substitution d'un message lié), lectures en vol multiples servies dans le désordre,
  relues ou qui se chevauchent (en lecture le premier exemplaire d'un octet est gardé, en écriture le dernier,
  comme sur le serveur). Les PDU de plus de 64 Kio sont lues en flux : seuls les 512 premiers octets d'un
  gros message sont mis en tampon, ses données vont directement au fichier. Chaque sens (lecture, écriture)
  d'un fichier ouvert est recollé par décalage et donne une ligne `smb_files` à sa fermeture (ou à la fin de la
  connexion) : partage, chemin, sens, taille, octets vus, état (`complete`, `partial`, `too_large`, `memory`,
  `failed`). Un fichier **complet** (octets reçus couvrant exactement `[0, taille)`, 64 Mio au plus) est stocké
  comme objet (`source = 'smb'`) et apparaît dans Documents ou Pictures ; un fichier partiel est compté, jamais
  stocké. Partages de tubes nommés (`IPC$`) et d'imprimantes, répertoires et fichiers ouverts avant le début de
  la capture ne sont pas suivis ; sur un arbre inconnu, ni les noms de tubes connus (`srvsvc`, `lsarpc`...) ni
  une ouverture que la réponse `CREATE` désigne comme un tube (horodatages ou attributs nuls). La fin de
  fichier d'un `SET_INFO` n'est retenue qu'à sa réponse en succès.
- SMB1 (P7.8) : dialectes proposés par la requête `SMB_COM_NEGOTIATE` (16 au plus, 32 octets chacun, liste rejetée
  entière si elle est mal formée : un nom faux décalerait les index) et dialecte retenu par l'index de la réponse
  (`NT LM 0.12`...), aucun sans la requête ; signature d'après `SecurityMode` de la réponse NT LM 0.12 (0x08
  exigée, 0x04 activée, sinon désactivée) ; GUID du serveur en sécurité étendue. Une session SMB1 sans sécurité
  étendue (défi de 8 octets dans la réponse `NEGOTIATE`, réponses LM/NTLM dans `SESSION_SETUP_ANDX` de
  `WordCount` 13) n'est pas encore lue comme authentification NTLM : elle touche les identifiants, que P7.5
  remanie (piste : lire le défi dans la réponse, compte, domaine et réponses dans la requête, et émettre le même
  `FilesRecord::Credential` que NTLMSSP).
- SMB3 chiffré : chaque message à en-tête de transformation (`\xfdSMB`) est compté par session
  (`smb_sessions.encrypted`) ; rien n'est déchiffré. SMB 3.1.1 compressé et fichiers SMB1 hors périmètre.
- Bornes : 1 024 requêtes en vol et 64 arbres par connexion, 4 096 fichiers ouverts suivis (partagés entre les
  shards, au moins 16 par shard), 4 096 parties par sens d'un fichier, 128 Mio de données en mémoire partagés
  par les shards (recréés à chaque import), 64 Mio par objet, budget des objets de la session (ADR-016).

### Tables (migration `2300_smb_files.sql`, plage 2300-2399)

- `smb_files` : `flow_id`, `seq` (deux fois le rang du `CREATE` sur la connexion, plus 1 pour l'écriture ;
  unique avec `flow_id`), `ts` (première donnée du sens) et `end_ts`, extrémités, `share`, `path`,
  `direction` (`read` / `write`), `size`, `bytes`, `status`, `closed`, `sha256` et `mime` (fichier stocké).
  Index `(ts)` et `(sha256, ts)` (plage temporelle des objets, ADR-030).
- `smb_sessions.encrypted` : messages SMB3 chiffrés de la connexion (additionné par l'upsert).
- L'étape `objects` lit `smb_files` : `uri` = `\\serveur\partage\chemin` (le chemin seul si le
  `TREE_CONNECT` n'a pas été vu), pas d'hôte, port du serveur, flux et `seq` de la ligne.

API : `/smb/announces` (table), `/smb/stats` (répartition des OS annoncés, comptes des tables, fichiers vus,
stockés et incomplets, sessions chiffrées), `/smb/auth` (liste des sessions d'authentification observées avec
métadonnées non secrètes et messages chiffrés, renvoi vers Credentials pour le détail). Les fichiers stockés
sont servis par les routes d'objets (`/objects?source=smb`) ; `ObjectItem.share` donne le partage d'un objet SMB.

## Mise en page

1. Note « Fichiers » (seulement s'il y en a) : fichiers lus ou écrits, stockés, incomplets, liens vers Documents
   et Pictures ; sessions SMB3 chiffrées, contenu non analysé. Pour une session importée avant l'extraction
   (`files_analyzed` faux), la note dit que les fichiers n'ont pas été extraits et qu'il faut réimporter.
2. Graphique « OS annoncés » (donut) à partir des Host Announcements : sept systèmes au plus avec leur couleur, les
   suivants regroupés en une part « Autres systèmes » grise ; au centre, le nombre d'hôtes distincts (`os_hosts`,
   P6.13 : un hôte annoncé sous deux libellés, depuis deux adresses, est dans deux parts mais compté une fois).
3. Deux onglets : « Annonces d'hôtes » (table : IP, nom annoncé, destination NetBIOS, OS, rôles en puces,
   commentaire) et « Authentifications » (table : client `Endpoint`, serveur `Endpoint`, protocole/dialecte,
   domaine, compte, station, type, horodatage ; badge « Chiffrée » à côté du dialecte ; lien vers Credentials).
   Chaque onglet a une recherche dans l'en-tête de sa carte (P7.7), côté client sur la liste chargée, sans casse
   (Unicode compris) : nom annoncé, adresse ou nom de la source, destination NetBIOS, OS et version, commentaire ;
   client et serveur (adresse ou nom), dialecte, domaine, compte, station. Les listes sont chargées entières
   jusqu'à la borne de `fetchAll` : au-delà, une note dit que seules les premières lignes sont chargées et lues
   par la recherche, qui sinon annoncerait à tort « aucun résultat ».

## Améliorations par rapport à la référence

- Emoji et logos d'OS remplacés par du texte et des icônes lucide neutres.
- Séparation nette entre métadonnées (ici) et éléments sensibles (centralisés dans Credentials, masqués par défaut).

## Critères d'acceptation

- Fixture : une annonce d'hôte (nom, workgroup, version d'OS, rôles) -> ligne exacte dans « Annonces ».
- Fixture d'un échange d'authentification NTLM synthétique -> une entrée en « Authentifications » et un
  `FilesRecord::Credential` de type `ntlm` ; aucun secret affiché dans la vue SMB.
- Fixtures `netsift_fixtures::smb_files` : lecture d'un PDF et d'une image (morceaux de 64 Kio servis dans le
  désordre), écriture d'un ZIP (deux `WRITE` de 1 Mio) et d'un JPEG, lecture composée d'un DOCX, lecture
  partielle, écriture refusée, session SMB 3.1.1 chiffrée -> cinq objets au contenu exact, deux fichiers
  incomplets, une session chiffrée comptée ; identique sur fichier unique et chunks, 1, 4 et 7 shards.
- Lecture en flux indépendante du découpage TCP (1 octet à 64 Kio), trou au milieu d'une grosse lecture
  (fichier partiel, le suivant lu), bornes (taille, budget, fichiers ouverts) et flux hostiles sans panique,
  mémoire rendue au budget.
- `./x.sh shots smb` vert.
