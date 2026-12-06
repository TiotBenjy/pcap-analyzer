# Browse Captures (sessions et import)

Référence : entrée « Browse Captures » de la sidebar (pas de capture fournie) et fil d'Ariane de `overview.png`.

## But

Lister les sessions analysées, en importer de nouvelles (fichier unique ou dossier de chunks),
suivre l'import et vérifier la continuité des chunks.

## Données / API

- `GET /api/v1/sessions` : id, nom, sources, date d'import, état (`importing`, `ready`, `incomplete`, `failed`),
  octets, paquets, durée capturée, nombre de chunks, nombre d'anomalies.
- `POST /api/v1/sessions/import/scan { path }` : inventaire et groupes détectés (sans analyser).
- `POST /api/v1/sessions/import { path, group_ids, name, options }` -> `{ session_id }`.
- `GET /api/v1/sessions/{id}/events` (SSE) : `progress { bytes_done, bytes_total, chunk_index, chunk_name,
  packets, rate_bps, eta_s, phase, step, steps_done, steps_total, warnings_found }`, `warning`, `done`, `failed`.
  Les `warning` (anomalies de continuité) sont bornés à 200 par import et 10 par (code, chunk) ; les 20 dernières
  places sont gardées pour la première occurrence de chaque code, pour qu'un chunk plein d'horodatages qui reculent
  ne masque pas les autres types ; `warnings_found` les compte tous. `phase` vaut
  `reading`, `finishing` (dernières lignes écrites) puis `finalizing` (étapes de fin d'import : index, appariement
  DNS, tables dérivées, index de recherche ; `step` nomme l'étape en cours, `steps_done` / `steps_total` les comptent).
- `POST /api/v1/sessions/{id}/append { path, group_ids, recursive }` -> `{ session_id }` (202) : ajoute les
  nouveaux chunks d'un fichier ou d'un dossier à une session `ready` ou `incomplete` (ADR-040) ; les chunks
  déjà présents sont ignorés ; progression par le même flux SSE que l'import. Refus en 409
  `urn:netsift:problem:append-<code>` (`detail` : nom du fichier concerné) : `not-appendable`, `nothing-new`,
  `modified`, `earlier`, `overlap`, `linktype`. Pendant l'ajout, la session est `importing`.
- `DELETE /api/v1/sessions/{id}` (supprime la base et les blobs, jamais les captures sources).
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
   - ajout de chunks (« Ajouter des chunks à <session> ») : même assistant ; l'étape 1 propose dossier ou fichier,
     l'étape 2 n'a pas de nom de session mais rappelle la règle (chunks déjà présents ignorés, nouveaux chunks
     après la fin de la session, flux en cours à la jonction scindés en deux flux) ; un refus est expliqué dans
     l'étape 2 (« <fichier> commence avant la fin de la session. ») ; l'étape 3 est la progression de l'import.
4. Détail de session (onglet « Sources » accessible depuis l'Overview) : frise de couverture des chunks
   (un segment par chunk, trous en hachures, chevauchements en surbrillance), tableau des chunks, anomalies.

Responsive : sous 768 px, le tableau des sessions passe en cartes ; la frise reste lisible (défilement horizontal interne).

## Critères d'acceptation

- Un dossier de chunks dumpcap synthétique (50 fichiers, un manquant, un trou) est importé ; la frise montre
  le fichier manquant et le trou ; l'anomalie est listée.
- Deux groupes de préfixes différents dans un dossier -> deux groupes proposés au scan.
- Annulation à 50 % -> session `incomplete` consultable.
- Supprimer une session ne touche pas aux fichiers sources (test).
- Importer A puis ajouter B donne la même session qu'importer A+B (ADR-040, test d'équivalence) ; un ajout
  refusé ne modifie pas la session.
