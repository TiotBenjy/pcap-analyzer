# SSL/TLS

Références : `docs/reference/private/tls-1.png`, `docs/reference/private/tls-2.png`.

## But

Inventorier les sessions TLS : versions, suites, SNI, empreintes client, certificats et leurs faiblesses.

## Données

Analyseur `tls` (détection par contenu sur flux TCP réassemblé, et DTLS sur UDP) via `tls-parser` + `x509-parser` :
- `tls_sessions` : identifiant de session, flux (`flow_id`), transport (`tcp` ou `udp`), client, serveur, ts, version proposée / négociée (supported_versions inclus),
  suite négociée, SNI, ALPN proposés / retenu, JA3 + hash, JA4 (client, TLS uniquement), compression,
  extensions (liste), résumption, alerte éventuelle, issue (handshake complet / partiel).
- `tls_client_hellos` / `tls_server_hellos` : détail brut décodé (suites, groupes, sigalgs, extensions).
- `tls_certificates` : SHA-256 (DER dans `objects`), sujet, émetteur, SAN, validité, algorithme de clé et taille,
  algorithme de signature, auto-signé, expiré à la date de capture, CA, position dans la chaîne.
- TLS 1.3 : certificats chiffrés -> marqué « non visible », pas d'erreur.
- STARTTLS (ADR-056) : une connexion FTP, SMTP, POP3 ou IMAP (port connu, ou reconnue par contenu) est suivie
  en clair jusqu'à `STARTTLS` / `STLS` / `AUTH TLS` et la réponse positive du serveur ; la poignée de main qui
  suit est analysée comme les autres, et `tls_sessions.starttls` (`ftp`, `imap`, `pop3`, `smtp`) l'indique.
  Le détail d'une session affiche « Passage en TLS depuis » (par exemple « SMTP (STARTTLS) »).
- DTLS (P7.8, RFC 6347 et RFC 9147) : un datagramme UDP qui commence une poignée de main en clair d'époque 0
  (`ClientHello`, `ServerHello` ou `HelloVerifyRequest`, versions `0xfeff` DTLS 1.0, `0xfefd` DTLS 1.2) démarre
  une session, sur n'importe quel port. Les fragments de messages sont réassemblés dans l'ordre de `message_seq`
  (désordre, retransmissions, plusieurs messages par enregistrement ; au plus 4 messages en cours et 32 trous
  par message, taille bornée comme en TLS). Le `ClientHello` est lu sans son `cookie`, le second `ClientHello`
  qui répond à un `HelloVerifyRequest` appartient à la même session. DTLS 1.3 est reconnu par la version choisie
  (`0xfefc`) : certificats « chiffrés », enregistrements à en-tête unifié comptés comme données applicatives.
  Le client est l'émetteur du `ClientHello` (un flux vu à partir de la réponse du serveur garde les bons rôles).
  JA4 commence par `d` au lieu de `t` ; libellés et couleurs « DTLS 1.0 / 1.2 / 1.3 » dans la vue.
- Plusieurs sessions par flux (P7.8) : la première garde l'identifiant du flux, une suivante prend l'index de la
  trame qui porte le début de sa poignée de main (unique, ADR-022) ; `flow_id` donne le flux (NULL, lu comme
  l'identifiant, pour une session importée avant la migration 3900). Nouvelle session : un `ClientHello` en clair
  après une poignée de main qui n'a pas abouti au chiffrement (nouvel essai sur la même connexion), un
  `ClientHello` en clair après une session TCP aboutie (le client reste suivi enregistrement par enregistrement,
  sans tampon ; un enregistrement chiffré qui imiterait les six premiers octets d'un `ClientHello` a une
  probabilité d'environ 2^-30), une nouvelle poignée de main DTLS (autre aléa client) sur le même flux UDP.
  Une renégociation TLS est chiffrée : elle n'est pas vue. Une seule nouvelle session par trame. Limite connue :
  un `ClientHello` dont l'en-tête d'enregistrement (5 octets) ou les 6 premiers octets du message sont coupés
  entre deux segments TCP n'est pas reconnu sur une connexion surveillée (aucun octet de corps n'est gardé) ; la
  connexion reste surveillée pour l'enregistrement suivant. Identifiants des sessions : ADR-064.
- Bornes (ADR-023) : poignées de main suivies (262 144) et octets en tampon (256 Mio) partagés entre les shards
  (part fixe par shard, au moins 4 096 et 8 Mio) ; les connexions TCP surveillées après leur session ont leur
  propre borne, de même valeur (au-delà, la connexion n'est plus surveillée). Une poignée de main refusée faute de
  place est comptée (`meta` `tls.sessions_unfollowed`, somme des shards). Au-delà des octets en tampon, le sens
  qui vient d'être lu abandonne ce qu'il réassemblait (TLS comme DTLS). En DTLS, seuls les octets reçus sont
  gardés (fragments tels quels, assemblés une fois le message complet ; fragment vide d'un message non vide
  ignoré), comptés à leur coût réel (entrée de liste, allocation d'au moins 16 octets et 16 octets de gestion par
  fragment), au plus la taille maximale d'un message plus 16 Kio par sens, et 1 024 fragments gardés par message
  (au-delà, le message est abandonné) ; `message_seq` ne reboucle pas (après 65 535, plus aucun message n'est remis).
  Rien n'extrait de secret de session ni n'aide à déchiffrer.

API : `/tls/stats` (versions, suites top 15, matrice version x suite, SNI top), `/tls/sessions` (paginé, filtres
version/suite/SNI/serveur), `/tls/sessions/{id}`, `/tls/certificates` (+ téléchargement DER/PEM).

## Mise en page

1. Rangée : Versions (donut), Suites de chiffrement (barres horizontales top 15 + Autres, suites faibles —
   RC4, 3DES, NULL, EXPORT, CBC-SHA1 — signalées par une pastille ambre dans le libellé).
2. Heatmap « Version x Suite » (remplace le nuage de bulles de la référence).
3. Barre de filtres : version, suite, SNI/serveur (recherche), « faibles uniquement », « certificats problématiques ».
4. Tableau des sessions : client `Endpoint`, serveur `Endpoint` + SNI, version (badge), suite, ALPN, JA3/JA4 (mono,
   copiable), certificat (CN + badge expiré/auto-signé). Sous 1 800 px, client, ALPN et JA3 ne sont que dans le
   détail : leur place va au SNI et au nom du certificat (P7.7). Ligne dépliée : onglets Aperçu, Client Hello,
   Server Hello, Certificats (n) — chaîne affichée en liste avec champs clés et boutons DER/PEM.
5. Onglet secondaire « Certificats » : liste unique dédupliquée par SHA-256 avec nombre de sessions.

## Améliorations par rapport à la référence

- Liste de cartes très hautes (une session = un écran) -> tableau dense avec détail dépliable.
- Ajout SNI, ALPN, JA3/JA4, détection de faiblesses, vue certificats dédupliquée.

## Critères d'acceptation

- Fixture : TLS 1.2 avec certificat auto-signé expiré, TLS 1.3 avec SNI et ALPN h2 -> champs exacts, JA3 conforme
  à une valeur de référence calculée à la main dans le test.
- ClientHello fragmenté sur deux segments TCP et à cheval sur deux chunks -> correctement analysé.
- Fixture `dtls::showcase` (P7.8) : DTLS 1.2 avec `HelloVerifyRequest` et certificat fragmenté dans le désordre,
  DTLS 1.3, deux poignées de main sur le même flux UDP -> quatre sessions `udp` complètes, la quatrième avec
  l'identifiant de sa trame et le flux de la troisième, identiques avec 1 ou 3 shards et coupées en chunks.
- `./x.sh shots tls` vert.
