# Browse Captures (sessions et import)

Référence : entrée « Browse Captures » de la sidebar (pas de capture fournie) et fil d'Ariane de `overview.png`.

## But

Lister les sessions analysées, en importer de nouvelles (fichier unique ou dossier de chunks),
suivre l'import et vérifier la continuité des chunks.

## Données / API

- `GET /api/v1/sessions` : id, nom, sources, date d'import, état (`importing`, `ready`, `incomplete`, `failed`),
  octets, paquets, durée capturée, nombre de chunks, nombre d'anomalies. Les chiffres d'une session terminée
  sont gardés en mémoire tant que son état et ses fichiers (`session.db`, WAL) ne changent pas : la liste n'ouvre
  alors pas la session, et ses migrations ou étapes de fin d'import en attente sont jouées à l'ouverture d'une
  de ses vues.
- `POST /api/v1/sessions/import/scan { path }` : inventaire et groupes détectés (sans analyser).
- `POST /api/v1/sessions/import { path, group_ids, name, options }` -> `{ session_id }`.
- `GET /api/v1/sessions/{id}/events` (SSE) : `progress { bytes_done, bytes_total, chunk_index, chunk_name,
  packets, rate_bps, eta_s, phase, step, steps_done, steps_total, warnings_found }`, `warning`, `done`, `failed`.
  Les `warning` (anomalies de continuité) sont bornés à 200 par import et 10 par (code, chunk) ; les 20 dernières
  places sont gardées pour la première occurrence de chaque code, pour qu'un chunk plein d'horodatages qui reculent
  ne masque pas les autres types ; `warnings_found` les compte tous. `phase` vaut
  `reading`, `finishing` (dernières lignes écrites) puis `finalizing` (étapes de fin d'import : index, appariement
  DNS, tables dérivées, index de recherche, puis miniatures des images, `thumbnails`, sauf import annulé ou en échec ;
  `step` nomme l'étape en cours, `steps_done` / `steps_total` les comptent).
- `POST /api/v1/sessions/{id}/append { path, group_ids, recursive }` -> `{ session_id }` (202) : ajoute les
  nouveaux chunks d'un fichier ou d'un dossier à une session `ready` ou `incomplete` (ADR-040) ; les chunks
  déjà présents sont ignorés ; progression par le même flux SSE que l'import. Refus en 409
  `urn:netsift:problem:append-<code>` (`detail` : nom du fichier concerné) : `not-appendable`, `nothing-new`,
  `modified`, `earlier`, `overlap`, `linktype`. Pendant l'ajout, la session est `importing`.
- `POST /api/v1/sessions/{id}/watch { path, interval_s?, settle_s? }` -> `WatchInfo` (202) : surveille un
  dossier pour une session `ready` ou `incomplete` et y ajoute ses nouveaux chunks fermés (ADR-041) ;
  `DELETE /api/v1/sessions/{id}/watch` (204) l'arrête après l'ajout en cours ;
  `POST /api/v1/sessions/{id}/watch/finish` (202, `WatchInfo`, 409 sans surveillance active) la termine : ajoute
  ses derniers fichiers, y compris celui que l'outil écrivait une fois inchangé depuis 10 s, puis l'arrête
  (ADR-054). `POST /api/v1/sessions/import`
  accepte `watch { interval_s?, settle_s? }` : il n'importe que les chunks fermés du dossier puis démarre la
  surveillance. L'état est dans `SessionSummary.watch` (`active`, dernier passage, ajouts, chunks ajoutés,
  fichiers en attente, fichier en cours d'écriture, `finishing`, erreur `{ code, file }`) ; les ajouts publient leur
  progression sur le flux SSE de la session. Refusé par un serveur `--read-only`.
- `DELETE /api/v1/sessions/{id}` (supprime la base et les blobs, jamais les captures sources ; arrête la
  surveillance de la session).
- `GET /api/v1/sessions/{id}/chunks`, `GET /api/v1/sessions/{id}/anomalies`.

## Mise en page

1. En-tête : « Captures », bouton principal « Importer un dossier », secondaire « Importer un fichier ».
2. Tableau des sessions : nom, période capturée, durée, taille, paquets, chunks, état (badge), anomalies (compteur),
   actions (ouvrir, ajouter des chunks pour une session prête ou incomplète, renommer, supprimer avec
   confirmation). Ligne cliquable -> Overview de la session.
3. Assistant d'import (panneau latéral ou modale large) :
   - étape 1 : choix du dossier (dialogue natif en desktop ; explorateur limité à `/captures` en mode dev) ;
   - étape 2 : résultat du scan — groupes détectés, pour chacun : motif reconnu (dumpcap, tcpdump -C, ...),
     nombre de fichiers, taille, plage temporelle, anomalies prévues ; choix des groupes ; nom de session ;
   - étape 3 : progression — barre globale, chunk en cours (n / total), débit, ETA, journal des avertissements
     (une ligne par type et chunk : « Horodatages qui reculent (Chunk 6) ×3 : Recule jusqu'à 1,2 ms » ; un groupe
     arrivé à la borne de 10 alors que des avertissements n'ont pas été envoyés devient « ×10+ : Recule d'au moins
     1,2 ms » ; total réel en titre, reste renvoyé à la vue Sources par un lien une fois l'import fini), bouton
     Annuler. Pendant les étapes de fin d'import, la barre suit les étapes faites, le libellé nomme l'étape
     en cours (« Finalisation : construction des index ») et le pourcentage devient « Étape n sur N ».
     L'utilisateur peut fermer l'assistant, l'import continue (indicateur dans l'en-tête, « Finalisation n/N »
     pendant les étapes).
   - surveillance (ADR-041) : pour un dossier d'un seul jeu, sans sous-dossiers, l'étape 2 (import ou ajout)
     propose « Surveiller le dossier » et l'intervalle entre deux ajouts (30 s, 1, 5 ou 15 min, 1 min par
     défaut) ; la note rappelle que le fichier le plus récent n'est lu qu'à l'apparition du suivant et que la
     session est indisponible pendant un ajout ; le bouton devient « Lancer la surveillance ». Depuis une
     session, l'assistant se ferme une fois la surveillance lancée ; depuis un import, il suit l'import.
   - ajout de chunks (« Ajouter des chunks à <session> ») : même assistant ; l'étape 1 propose dossier ou fichier,
     l'étape 2 n'a pas de nom de session mais rappelle la règle (chunks déjà présents ignorés, nouveaux chunks
     après la fin de la session, flux en cours à la jonction scindés en deux flux) ; un refus est expliqué dans
     l'étape 2 (« <fichier> commence avant la fin de la session. ») ; l'étape 3 est la progression de l'import.
4. Carte « Surveillance de dossiers », au-dessus du tableau, s'il y a une surveillance : une ligne par
   session surveillée (nom, badge « Surveillance active », « Ajout en cours », « Fin en cours », « Terminée »,
   « Arrêtée sur une erreur », dossier, erreur, dernier passage, chunks ajoutés, fichiers en attente, fichier en
   cours d'écriture, fichiers laissés de côté par la fin), boutons « Terminer » (ajoute les derniers chunks puis
   arrête, ADR-054) et « Arrêter » (ou « Effacer » une fois arrêtée ou terminée). Une icône discrète précède le nom de la session
   surveillée dans le tableau et les cartes. La liste est rafraîchie toutes les 3 s tant qu'une surveillance
   est active.
5. Détail de session (onglet « Sources » accessible depuis l'Overview) : frise de couverture des chunks
   (un segment par chunk, trous en hachures, chevauchements en surbrillance, trou d'un fichier manquant encadré en
   rouge sous son repère), tableau des chunks (n°, fichier, état, début, fin, durée, paquets, taille, format,
   suivi du codec détecté par le contenu s'il est compressé, `ChunkInfo.codec`, ADR-059), anomalies. Un long trou temporel (au moins 10 % de la session et huit
   chunks de durée médiane) est raccourci sur l'axe à une largeur fixe, sa durée dans son infobulle, pour que les
   chunks autour gardent leur largeur. Les raisons d'un enregistrement ignoré, d'une erreur de lecture ou d'un
   fichier illisible sont traduites à partir de leur code stable (`AnomalyInfo.reason`, ADR-068), avec le message
   du système ou du décompresseur entre parenthèses ; une session antérieure (sans code) affiche le texte anglais
   stocké.

Responsive : sous 768 px, le tableau des sessions passe en cartes ; la frise reste lisible : un chunk de durée médiane
garde au moins 6 px, la frise défilant horizontalement dans son conteneur au-delà.

## Critères d'acceptation

- Un dossier de chunks dumpcap synthétique (50 fichiers, un manquant, un trou) est importé ; la frise montre
  le fichier manquant et le trou ; l'anomalie est listée.
- Deux groupes de préfixes différents dans un dossier -> deux groupes proposés au scan.
- Annulation à 50 % -> session `incomplete` consultable.
- Supprimer une session ne touche pas aux fichiers sources (test).
- Importer A puis ajouter B donne la même session qu'importer A+B (ADR-040, test d'équivalence) ; un ajout
  refusé ne modifie pas la session.
- Surveiller un dossier qui grandit donne la session de l'import unique (ADR-041, une fois le dernier chunk
  ajouté) ; le fichier en cours d'écriture n'est jamais lu ; les fichiers arrivés pendant un ajout sont
  ajoutés ensemble ; un dossier disparu ou un chunk refusé arrête la surveillance avec l'erreur visible.
- Un anneau qui réutilise ses noms (tcpdump `-C -W`, `-G` dont le motif se répète, y compris un premier tour qui
  revient à un nom plus petit) et une compression après rotation donnent chaque chunk une fois, sans
  chevauchement refusé ; « Terminer » ajoute le dernier chunk sans attendre l'intervalle (ADR-054).
- Noms réutilisés (ADR-054) : la vue Sources (et la section Sources du rapport) liste un nom réutilisé une fois
  par tour, avec la taille et l'empreinte des 64 premiers Kio de ce tour ; seul le dernier tour correspond au
  fichier sur disque, les précédents paraissent modifiés à qui les compare. Save PCAP ne peut plus relire un
  tour réécrit : un export qui le touche échoue (« source modifiée »), un export des tours encore sur disque
  passe.
