# IBM MQ

Tâche ROADMAP P5.17 (`feat/ibm-mq`, vague 5.B). Protocole sans RFC : le format des canaux IBM MQ
(« Formats and Protocols », FAP) n'est pas publié par IBM. Cette spec commence donc par ce qui est
documenté publiquement et réduit le périmètre en conséquence. Aucun code GPL n'est porté ni lu (ni le
dissecteur Wireshark `packet-mq.c`, ni d'autre outil sous GPL ou licence dérivée).

**Statut : validée le 2026-12-02** (recommandations des questions 1 à 11 retenues, section « Décisions »
en fin de document). Aucune capture de référence : la disposition (section « Mise en page ») est celle de
cette spec. La tâche est découpée en deux phases (« Découpage ») : la phase 1 (vérification de la
documentation, spec, parseur pur, générateur synthétique, cible de fuzz) est faite ; la phase 2
(analyseur, stockage, API, vue, démonstration, captures) attend la fin des découpages de
`netsift-analyze` (P5.23) et de `netsift-store` (P5.22).

Numéros réservés pour la phase 2 : migrations **1900-1999** (`1900_ibm_mq.sql`), rang de démo **120**,
`order` **250** dans la barre latérale, **ADR-037** (provenance des formats des protocoles sans RFC, écrit en
phase 2, décision 11).

## Vérification de la documentation publique

Faite le 2026-12-02, par `curl` (aucune donnée du projet ni de l'utilisateur dans les requêtes).

### Sources consultées

1. **Documentation IBM MQ 9.4.x** (`https://www.ibm.com/docs/en/ibm-mq/9.4.x?topic=...`, pages trouvées
   par la recherche publique `https://www.ibm.com/docs/api/v1/search`) :
   - canaux et sorties : « Send and receive exits » (`programs-send-receive-exits`), « Channel send and
     receive exit programs » (`programs-channel-send-receive-exit`), « Identifying the API call in a send
     or receive exit program » (`cepmc-identifying-api-call-in-send-receive-exit-program`), « Link level
     security using send and receive exits » (`security-link-level-using-send-receive-exits`), « Writing
     channel-exit programs » (`channels-writing-channel-exit-programs`), « strmqtrc » (trace des segments
     avec leur « transmission segment header (TSH) ») ;
   - structures de l'interface MQI, avec leurs déclarations C : MQMD (`mqi-mqmd-message-descriptor`), MQOD
     (`mqi-mqod-object-descriptor`), MQPMO (`mqi-mqpmo-put-message-options`), MQGMO
     (`mqi-mqgmo-get-message-options`), MQCNO (`mqi-mqcno-connect-options`), MQCSP
     (`mqi-mqcsp-security-parameters`, `parameters-field-details-mqcsp`), MQXQH
     (`mqi-mqxqh-transmission-queue-header`), MQCD (`structures-mqcd-channel-definition`) ;
   - constantes : MQENC_* (encodages), MQAT_* (types d'application), MQOT_* (types d'objet), MQCC_*
     (codes d'achèvement), MQCSP_*, MQMD_*, MQOD_*, MQGMO_*, MQXQH_* (marqueurs et versions), MQPL_*
     (plateformes), MQMT_*, MQPER_*, pages des codes raison MQRC (2009, 2033, 2035, 2042, 2053, 2058,
     2059, 2063, 2080, 2085, 2161, 2195, 2538, 2540, 2594) ;
   - sécurité : « MQCSP password protection » (`mq-mqcsp-password-protection`), « Creating new CHLAUTH
     rules for channels » (règles par défaut), « How IBM MQ provides multiple certificates capability »
     (`requirements-how-mq-provides-multiple-certificates-capability`, SNI des canaux TLS), « Changing the
     user name associated with the IBM MQ service » (compte `MUSR_MQADMIN` sous Windows) ;
   - « Rules for naming IBM MQ objects » (`objects-rules-naming-mq`, caractères et longueurs des noms).
2. **Metasploit Framework** (Rapid7, licence BSD-3-Clause, fichier `LICENSE` du dépôt vérifié) :
   `modules/auxiliary/scanner/misc/ibm_mq_enum.rb`, `ibm_mq_channel_brute.rb`, `ibm_mq_login.rb`. Ces
   modules écrivent octet par octet, avec le nom de chaque champ, l'en-tête de segment (`TSH `, `TSHM`),
   les données initiales (`ID  `), les données d'utilisateur (`UID `) et la requête MQCONN, et lisent le
   nom du gestionnaire et la version dans la réponse. Lus comme description de format (licence permissive) ;
   rien n'est porté (Ruby, écrit autrement ici).
3. Non consultés : le dissecteur Wireshark (GPL), les scripts Nmap (licence dérivée de la GPL), Scapy
   (GPL), tout outil de licence GPL ou inconnue. Le document FAP d'IBM n'est pas public.

### Ce qui est documenté et ce qui ne l'est pas

| Élément | IBM | Autre source publique | Retenu |
|---|---|---|---|
| Segments de transmission ; 8 premiers octets = en-tête du protocole de canal, jamais modifiés par une sortie | oui (sorties d'émission) | — | oui |
| 10e octet d'un segment de canal MQI = appel MQI et sens (requête `0x81`...`0xAA`, réponse + `0x10`) ; « d'autres valeurs réservées existent » | oui (tableau) | — | oui, noms des appels |
| Structure de `TSH ` (28 o) et `TSHM` (36 o) : `MQSegmLen` gros-boutiste, identifiants de conversation et de requête, `ByteOrder` (1 gros, 2 petit), type, drapeaux, LUW, encodage, CCSID | nom « TSH » seulement | Metasploit | oui |
| Types `0x01` (données initiales) et `0x08` (données d'utilisateur) | non | Metasploit | oui |
| Autres types (pulsations, statut, données de message d'un canal de messages, etc.) | non | non | numéro brut, comptés |
| Données initiales (`ID  `) : niveau FAP, tailles maximales de lot, de segment, de message, canal (20), gestionnaire (48), pulsation, conversations par socket, identifiant produit (12) | concept seulement (négociation au démarrage du canal) | Metasploit | oui, champs facultatifs selon la longueur |
| Version dans l'identifiant produit (`MQMM` puis `VVRRMMFF`) | non | Metasploit (lit la version) | oui, présentée comme annoncée |
| Données d'utilisateur (`UID `) : utilisateur court (12), mot de passe (12), utilisateur long (64), longueur du SID | non | Metasploit | oui |
| En-tête d'API (16 o : longueur, code d'achèvement, code raison, descripteur d'objet) | non | Metasploit | oui, ordre des octets déduit |
| Requête MQCONN : gestionnaire (48), application (28), type MQAT (4), jeton de comptabilité (32) | paramètres de l'appel, pas leur forme | Metasploit | oui |
| MQCNO et MQCSP sur le fil | structures publiques, forme sur le fil non (pointeurs, décalages) | Metasploit écrit une structure `FCNO` non expliquée | en-tête de MQCSP seulement (version, type d'authentification) |
| Corps de MQOPEN, MQPUT, MQPUT1, MQGET | structures publiques (MQOD, MQMD, MQPMO, MQGMO) et ordre des paramètres de chaque appel ; forme sur le fil non | non | structures repérées par marqueur et version, dans une fenêtre bornée |
| Taille des versions récentes de MQOD, MQPMO, MQCSP | dépend de la taille des pointeurs (« MQOD_CURRENT_LENGTH : value differs by platform ») | — | champs de la version 1 seulement ; tailles candidates (pointeurs de 0, 4 ou 8 octets) |
| Longueur des données d'un message avant celles-ci | non | non | lue seulement si cohérente avec le segment |
| Messages plus grands qu'un segment | « Large messages can exceed the transmission segment size » (plusieurs flux) | non | longueur annoncée et octets du premier segment ; suite comptée en phase 2 (hypothèse) |
| MQXQH en tête de chaque message d'une file de transmission | oui | — | repérée par marqueur dans les 64 premiers octets des segments de type non documenté |
| Mot de passe de MQCSP | protégé par IBM MQ 8.0 et plus sur un canal sans TLS (« MQCSP password protection », algorithme non publié) ; en clair si un côté est antérieur à 8.0 | — | jamais déchiffré, type d'authentification seulement |
| Nom de serveur TLS (SNI) d'un canal : nom du canal transformé, suivi de `.chl.mq.ibm.com` | oui (règle de transformation et exemples) | — | oui (`channel_from_sni`) |
| Jeux de caractères : CCSID des données et des structures | oui | — | ASCII, UTF-8 (1208), EBCDIC (caractères invariants) |
| Noms d'objets : 48 caractères (20 pour un canal), `A-Z a-z 0-9 . / _ %` | oui | — | contrôle strict de la détection |
| Règles CHLAUTH par défaut (canaux `SYSTEM.*` bloqués, `SYSTEM.ADMIN.SVRCONN` permis hors administrateurs) | oui | — | signalements |

### Périmètre retenu

- **Décodé** : en-têtes `TSH ` et `TSHM` dans les deux ordres d'octets ; données initiales des deux côtés
  (canal, gestionnaire demandé et répondu, niveau FAP, version annoncée, tailles négociées, pulsation,
  conversations partagées, erreurs de négociation) ; données d'utilisateur (utilisateur, présence et
  longueur du mot de passe) ; appels MQI par leur type (les 24 appels du tableau IBM, requête et
  réponse), avec code d'achèvement et code raison ; MQCONN (gestionnaire, application, type, MQCSP) ;
  MQOPEN (objet ouvert : nom, type, gestionnaire, utilisateur alternatif) ; MQPUT, MQPUT1, MQGET (MQMD :
  format, type, persistance, priorité, identifiants, file de réponse, utilisateur, application, date ;
  options ; taille et extrait du message) ; MQXQH des canaux de messages (file et gestionnaire de
  destination, MQMD d'origine) ; nom du canal d'une session TLS par son SNI.
- **Non décodé** (écarts assumés) : contenu de MQINQ, MQSET, MQSUB, MQSUBRQ, MQSTAT, MQCMIT, MQBACK et des
  appels XA (type, codes et horodatage seulement) ; segments de type non documenté (pulsations, statut,
  resynchronisation, consommation asynchrone) : comptés par numéro ; structure `FCNO` et reste de MQCNO ;
  mot de passe MQCSP (protégé ou chiffré par TLS) ; données compressées (compression de canal négociée
  dans les données initiales : liste non interprétée, données non décodées) ; propriétés de message
  (MQRFH2), en-têtes MQDH, MQDLH ; reprise d'un message découpé au-delà du premier segment (octets
  comptés seulement).
- **Hypothèses non publiées** (à vérifier sur une capture réelle, décision 1). Ce sont les seules règles
  de déduction du parseur ; hors d'elles, il ne devine jamais une valeur, et une structure absente ou
  incohérente est rapportée absente :
  1. ordre des octets de l'en-tête d'API : celui de l'encodage du segment (sinon `ByteOrder`), ou l'autre
     si seul l'autre rend plausibles code d'achèvement (0 à 2), code raison (au plus `0xFFFF`) et longueur
     (au plus 200 Mo) ;
  2. champs fixes de MQCONN (dont le type d'application) lus dans l'ordre retenu pour l'en-tête d'API,
     sans autre essai ;
  3. ordre des octets d'une structure MQI : celui où son champ `Version` est une version publiée ;
  4. position des structures : la première d'un appel dans les 64 octets qui suivent l'en-tête d'API (sur
     un multiple de 4), MQMD après le MQOD d'un MQPUT1 entre 168 et 424 octets, MQPMO et MQGMO juste après
     le MQMD, MQCSP à tout décalage après les champs fixes de MQCONN, MQXQH dans les 64 premiers octets
     d'un segment de type non documenté ; chacune reconnue par marqueur et version ;
  5. champ de longueur de 4 octets avant les données d'un message (MQPUT, MQPUT1, réponse MQGET), retenu
     seulement s'il vaut les octets restants du segment ou plus (message continué, 100 Mo au plus) ; sinon
     aucun message n'est rapporté ;
  6. continuation d'un message sur les segments suivants du même appel (analyseur, phase 2) ;
  7. identifiants de conversation et de requête de `TSHM` lus en gros-boutiste, comme écrits par
     Metasploit (valeurs opaques, seulement comparées).

## Référence

Aucune. La plateforme d'origine n'a pas d'onglet IBM MQ. Les blocs ci-dessous reprennent l'organisation de
l'onglet MQTT (bandeau de chiffres, signalements expliqués, sous-onglets, transcription d'une connexion).
Onglet séparé de MQTT (décision 8 de `docs/specs/mqtt.md`) : le modèle est différent (gestionnaires de
files, canaux, files, pas de topics).

## But

Répondre à « quelles applications parlent à quels gestionnaires de files, par quels canaux, sous quelle
identité, sur quelles files elles écrivent et lisent, combien et quelle taille, avec quelles versions et
plateformes, avec quels refus, et qu'est-ce qui passe en clair ? ». IBM MQ relie les applications des
banques, assureurs, industriels et administrations (souvent avec des mainframes) : un gestionnaire de
files reçoit des connexions d'applications clientes (canaux MQI, `SVRCONN`) et échange avec d'autres
gestionnaires (canaux de messages, émetteur vers récepteur). Sans TLS, les noms de files, les
utilisateurs et le contenu des messages sont lisibles.

## Données

### Rappel du protocole (ce qui est décodé)

- **Segment** : en-tête `TSH ` (28 octets) ou `TSHM` (36 octets, conversations partagées d'une même
  instance de canal, `SHARECNV`), puis les données. `MQSegmLen` (octets 4 à 7, gros-boutiste) compte
  l'en-tête. Puis, pour `TSHM`, l'identifiant de conversation et celui de requête (4 octets chacun) ;
  ensuite `ByteOrder` (1 gros-boutiste, 2 petit-boutiste, toute autre valeur : pas un segment), le type
  de segment (10e octet d'un `TSH `), deux octets de drapeaux, l'identifiant d'unité de travail (8),
  l'encodage `MQENC_*` (4), le CCSID (2) et 2 octets réservés, dans l'ordre `ByteOrder`.
- **Types** : `0x01` données initiales, `0x08` données d'utilisateur, `0x81` à `0x8F` et `0xA1` à `0xAA`
  requêtes MQCONN, MQDISC, MQOPEN, MQCLOSE, MQGET, MQPUT, MQPUT1, MQSET, MQINQ, MQCMIT, MQBACK, MQSTAT,
  MQSUB, MQSUBRQ et `xa_*`, réponses : requête + `0x10`. Tout autre type est gardé par son numéro.
- **Données initiales** (`ID  `, dans l'ordre `ByteOrder`) : niveau FAP (1), drapeaux de capacités et
  d'erreur, taille maximale de lot (2), de segment (4), de message (4), valeur de bouclage (4), canal (20),
  CCSID (2), gestionnaire (48), pulsation en secondes (4), longueur EFL, listes de compression d'en-tête et
  de message, réinitialisation de clé TLS (4), conversations par socket (4), processus, fil et trace (4
  chacun), identifiant produit (12, `MQMM09040000` = 9.4.0.0), identifiant MQM (48). Un niveau FAP ancien
  donne des données plus courtes : chaque champ manquant est absent.
- **Données d'utilisateur** (`UID `) : utilisateur court (12), mot de passe (12, complété par des NUL),
  utilisateur long (64), longueur du SID (1).
- **Appels MQI** : en-tête d'API de 16 octets (longueur, code d'achèvement `MQCC_*`, code raison `MQRC_*`,
  descripteur d'objet), puis les paramètres de l'appel : MQCONN (gestionnaire 48, application 28, type
  `MQAT_*` 4, jeton 32, puis MQCNO dont MQCSP) ; MQOPEN (MQOD) ; MQPUT (MQMD, MQPMO, longueur, données) ;
  MQPUT1 (MQOD, MQMD, MQPMO, longueur, données) ; MQGET (requête : MQMD, MQGMO, taille du tampon ;
  réponse : MQMD, MQGMO, longueur, données).
- **Canal de messages** : chaque message d'une file de transmission commence par MQXQH (`XQH `, file et
  gestionnaire de destination, MQMD version 1 du message d'origine).
- **TLS** : un canal TLS annonce comme SNI son nom transformé suivi de `.chl.mq.ibm.com` (majuscules en
  minuscules, chiffres inchangés, autres caractères en code hexadécimal suivi d'un tiret :
  `TO.QMGR1` -> `to2e-qmgr1.chl.mq.ibm.com`), sauf si `OutboundSNI` est réglé sur le nom d'hôte.

### Parseur `netsift_dissect::ibm_mq` (phase 1, fait)

Pur, sans I/O, fuzzé (`#![forbid(unsafe_code)]`, aucune panique, aucune allocation guidée par une
longueur lue) :

- `segment_header(&[u8]) -> HeaderStatus` (`Incomplete`, `Invalid`, `Valid(SegmentHeader)`) : marqueur,
  longueur (de l'en-tête à `MAX_SEGMENT_LEN` = 1 Mio ; IBM documente des tampons de 32 Ko sur TCP), ordre
  des octets ; la longueur écarte un faux en-tête avant qu'il soit complet.
- `decode_body(&SegmentHeader, prefix) -> Body` : données initiales, données d'utilisateur, appel
  (`Call` : appel, sens, `ApiHeader`, `CallDetail`), MQXQH (`Transmission`) ou `Opaque`, sur au plus
  `MAX_PREFIX` = 64 Kio ; la taille réelle vient de l'en-tête.
- Ordre des octets des données MQI : celui de l'encodage du segment, sinon `ByteOrder` ; pour l'en-tête
  d'API, l'ordre où le code d'achèvement (0 à 2), le code raison (au plus `0xFFFF`) et la longueur (au
  plus 200 Mo) sont plausibles ; pour chaque structure, l'ordre où sa version est valide (1 à la dernière
  version IBM MQ 9.4).
- Structures repérées par marqueur et version : la première d'un appel à un décalage multiple de 4 dans
  les 64 octets qui suivent l'en-tête d'API ; MQMD après un MQOD (MQPUT1) entre la fin de la version 1 et
  la plus grande taille de la version 4 ; MQPMO et MQGMO juste après le MQMD (taille exacte selon sa
  version) ; MQCSP à n'importe quel décalage après les champs fixes de MQCONN ; MQXQH dans les 64 premiers
  octets d'un segment de type non documenté. Seuls les champs qui ne dépendent pas de la taille d'un
  pointeur sont lus.
- Données d'un message : la longueur qui précède les données est retenue si elle vaut exactement les
  octets restants du segment, ou si elle est plus grande sans dépasser 100 Mo (message continué) ; pour
  MQPUT, essayée après chaque taille candidate du MQPMO (pointeurs de 0, 4 ou 8 octets) ; sans longueur
  cohérente (MQPUT comme réponse MQGET), aucun message n'est rapporté. Extrait de `MAX_EXCERPT` = 512
  octets.
- Textes : champs de taille fixe sans le remplissage final (blancs du jeu de caractères, NUL) ; jeu de
  caractères d'après le CCSID du segment : UTF-8 (1208), EBCDIC (liste des CCSID EBCDIC d'IBM : caractères
  invariants seulement, qui couvrent les noms d'objets), sinon ASCII imprimable ; tout autre caractère,
  caractère de contrôle ou de mise en forme invisible ou bidirectionnelle devient U+FFFD.
- Mot de passe des données d'utilisateur : le remplissage final (NUL et blancs du jeu de caractères) est
  retiré par `trim_padding`, donc un mot de passe qui finit par des espaces perd ces espaces ; `text` n'est
  rempli que si chaque octet restant est un caractère imprimable du jeu de caractères (ASCII imprimable,
  caractère EBCDIC invariant, ASCII pour UTF-8), sinon seuls les octets sont gardés.
- `starts_initial_data(&[u8]) -> Detect` : détection stricte (voir « Détection »).
- `channel_from_sni(&str)` : nom du canal d'un SNI `*.chl.mq.ibm.com` (règle IBM inversée, 20
  caractères au plus).
- Tables de noms : `appl_type_name` (MQAT), `object_type_name` (MQOT), `reason_name` (codes MQRC les plus
  courants), `MqiCall::name`.
- Le mot de passe des données d'utilisateur (`Password`) n'apparaît jamais dans un `Debug`. Un `Body`
  porte quand même des données sensibles (utilisateurs, extraits de messages) : **ne jamais loguer un
  `Body`** ni un `Segment` décodé, ni en phase 1 ni dans l'analyseur.

### Analyseur `ibm_mq` (phase 2)

Dans la crate d'analyseurs du groupe `messaging` issue de P5.23. Une connexion TCP est toujours traitée
par le même shard : conversations, descripteurs d'objets et requêtes en attente n'ont besoin d'aucun état
partagé.

**Détection** (données TCP réassemblées) :

1. **Port 1414** (IANA `ibm-mqseries`, côté serveur ou côté client pour une connexion prise en cours) :
   le premier contenu de chaque sens doit commencer par un en-tête de segment valide, et deux segments
   consécutifs doivent se suivre (le second commence à `MQSegmLen`). Une connexion dont le premier
   segment n'est pas une donnée initiale est marquée `partial` (début non capturé).
2. **Tout autre port** : la connexion est IBM MQ si et seulement si le premier contenu d'un côté est une
   donnée initiale stricte (`starts_initial_data`) : en-tête `TSH ` ou `TSHM` valide, type `0x01`, segment
   d'au plus 4 Kio, données commençant par `ID  `, niveau FAP non nul, canal et gestionnaire (s'ils sont
   présents) faits des seuls caractères permis par IBM, suivis de blancs. Ce côté est le client
   (application ou gestionnaire émetteur). Les 4 premiers segments TCP et 4 Kio au plus sont accumulés
   pour décider ; la décision est définitive.
3. **Anti faux positifs** : un ClientHello TLS, une requête HTTP ou tout autre contenu sur 1414 n'est pas
   IBM MQ en clair (les sessions TLS du port vont dans l'onglet TLS et dans « Chiffré » ci-dessous).

**Découpage et pertes** : tampon par sens borné à 64 Kio plus l'en-tête ; au-delà, la suite du segment est
sautée d'après `MQSegmLen`. Un segment qui continue un message (même appel, requête et conversation) n'est
compté que par son en-tête : ses données sont sautées sans tampon (P7.8). Segment invalide : le sens se resynchronise sur un début de segment TCP suivant
qui commence par un en-tête valide suivi d'un second (64 essais au plus, puis abandon du sens ; compteurs
`malformed` et `gaps`).

**Conversations et opérations** :

- `TSHM` : état par identifiant de conversation (au plus 64 par connexion, au-delà regroupées dans la
  conversation 0) ; une requête et sa réponse sont appariées par identifiant de requête. `TSH ` : une seule
  conversation, réponse appariée à la plus ancienne requête du même appel en attente.
- Une opération stockée = une requête et sa réponse (ou l'une sans l'autre) : appel, horodatages, délai,
  descripteur d'objet, objet résolu, codes, taille et extrait du message.
- Descripteurs d'objets : la réponse à MQOPEN donne le descripteur, la requête le nom (MQOD) ; table par
  conversation (1 024 entrées) qui résout l'objet de MQPUT, MQGET, MQCLOSE. Descripteur inconnu (ouvert
  avant la capture) : objet NULL, `object_source = 'unresolved'`.
- Messages : MQPUT et MQPUT1 (requête), MQGET (réponse réussie), MQXQH (canal de messages). Un message plus
  long que son segment (longueur annoncée supérieure) : les segments suivants du même appel et de la même
  conversation sont comptés comme sa suite jusqu'à la longueur annoncée (hypothèse 6, décision 1).
- Pulsations, statut et autres types non documentés : compteurs par type sur la connexion, non stockés un
  par un.

**Identifiants** (`Record::Credential`, protocole `ibm-mq`) :

- Données d'utilisateur avec un mot de passe imprimable dans le jeu de caractères du segment : état
  `plaintext`, secret = mot de passe, utilisateur long sinon court (décision 2). Mot de passe non
  imprimable : `metadata-only` avec sa longueur. Utilisateur seul : `metadata-only`.
- MQCSP de type 1 (utilisateur et mot de passe) ou 2 (jeton) : entrée `metadata-only` « MQCSP », sans
  contenu (protégé par IBM MQ 8.0 et plus, ou chiffré par TLS).
- Détails non secrets : canal, gestionnaire, application et type, `result` (`accepted`, `rejected` d'après
  la réponse à MQCONN), code raison et libellé.
- L'utilisateur du contexte d'un message (MQMD `UserIdentifier`) et l'utilisateur alternatif (MQOD) sont
  des identités affichées dans la vue, pas des identifiants.
- Jamais dans un log ; repli des observations identiques par l'empreinte existante.

**Libellés calculés à l'import** (ADR-033 : `netsift-api-messaging` ne dépend pas de `netsift-dissect`) :
l'analyseur stocke avec chaque code son libellé tiré des tables du parseur : `rc_name` (`reason_name`),
`call_name` (`MqiCall::name`), `appl_type_name` et `put_appl_type_name` (`appl_type_name`),
`object_type_name` (`object_type_name`), `platform` (plateforme déduite) ; l'API les lit tels quels, sans
table propre. Un code sans libellé connu garde un libellé NULL et l'UI affiche le nombre.

**Sessions TLS IBM MQ** : l'analyseur TLS (groupe `web`) remplit à l'import une colonne `mq_channel` de
`tls_sessions` avec `netsift_dissect::ibm_mq::channel_from_sni(sni)` (NULL si le SNI n'est pas celui d'un
canal) : une ligne dans l'analyseur TLS, `analyze` pouvant dépendre de `dissect`. La migration
`1901_ibm_mq_tls.sql` (plage 1900-1999) ajoute la colonne et l'index partiel `tls_sessions (ts, id) WHERE
server_port = 1414 OR mq_channel IS NOT NULL`, sur lequel se lit `/ibm-mq/tls` (aucun `LIKE` sur
`tls_sessions`). Une session importée avant la phase 2 a `mq_channel` NULL jusqu'à un réimport (ADR-013) :
seules ses sessions sur 1414 apparaissent.

**Version et plateforme** : version annoncée par l'identifiant produit de chaque côté (bibliothèque cliente
et gestionnaire) ; plateforme **déduite** et présentée comme telle : type d'application `MQAT_*` de MQCONN
et des MQMD (UNIX, WINDOWS_NT, ZOS, OS400, JAVA...), encodage (gros ou petit-boutiste, flottants S/390) et
jeu de caractères (EBCDIC : z/OS ou IBM i).

**Classification du trafic** : libellé `ibm_mq` (`AppProto::IbmMq` ; `ibm-mq` dans la proposition, mais un
libellé stocké ne contient que `[a-z0-9_]`, comme `mqtt_sn` ; P7.8 aligne la spec sur le stockage, sans migration)
pour TCP 1414 dans la classification et
la palette de l'UI (Overview, Connexions). Une connexion détectée sur un autre port garde son libellé de
port, comme MQTT.

**Bornes** :

- opérations stockées par connexion : 10 000 (au-delà, `operations_truncated` ; compteurs et agrégats par
  objet continuent) ;
- extrait de message : 512 octets, taille réelle à part ;
- objets agrégés par connexion : 4 096 (au-delà, seau « autres objets ») ;
- requêtes en attente de réponse : 1 024 par connexion ;
- connexions suivies : 65 536 au total, réparties entre les shards (au moins 16 par shard), 64 Mio d'état et
  32 Mio de données de détection, comme MQTT ; au-delà, la connexion est comptée
  (`ibm_mq.connections_unfollowed` dans `meta`, « au moins n » dans la vue). Le résultat ne dépend du nombre
  de shards que lorsqu'une borne est atteinte (ADR-023).

### Tables (migration `1900_ibm_mq.sql`, plage 1900-1999)

- `mq_connections` (une ligne par connexion TCP, `flow_id` clé primaire) : `first_ts`, `last_ts`,
  `client_ip`, `client_port`, `server_ip`, `server_port`, `kind` (`client` : appels MQI ; `message` :
  MQXQH ; `unknown`), `detected_by` (`port`, `initial-data`), `partial`, `channel`, `qmgr_requested`
  (données initiales du client), `qmgr` (réponse), `fap_level`, `client_product`, `client_version`,
  `server_product`, `server_version`, `max_trans_size`, `max_msg_size`, `heartbeat`, `sharecnv`,
  `negotiation_error`, `byte_order`, `encoding`, `ccsid`, `user_id`, `long_user_id`, `has_password`,
  `password_len`, `appl_name`, `appl_type`, `appl_type_name`, `platform`, `csp_auth_type`, `conn_ts`,
  `conn_cc`, `conn_rc`, `conn_rc_name`, `login`
  (`accepted`, `rejected`, NULL sans réponse), `conversations`, `calls`, `puts`, `gets`, `put_bytes`,
  `get_bytes`, `failed_calls`, `other_segments` (JSON borné : nombre par type non documenté),
  `bytes_c2s`, `bytes_s2c`, `stored_operations`, `operations_truncated`, `malformed`, `gaps`, `end_kind`
  (`disc`, `close`, `reset`, `timeout`, `capture`).
- `mq_connect_secrets` (`flow_id`, `password`) : à part, servi seulement par le détail d'une connexion.
- `mq_operations` : `id`, `flow_id`, `seq` (unique avec `flow_id`), `conversation`, `request_id`, `ts`
  (requête, sinon réponse), `reply_ts`, `call` (code de la requête), `call_name`, `hobj`, `object_name`,
  `object_qmgr`, `object_type`, `object_type_name`, `object_source` (`mqod`, `handle`, `unresolved`),
  `alt_user`, `cc`, `rc`, `rc_name`,
  `msg_dir` (`put`, `get`, `transmit`), `msg_len`, `msg_len_known`, `msg_format`, `msg_type`,
  `persistence`, `priority`, `expiry`, `msg_ccsid`, `msg_encoding`, `msg_id`, `correl_id` (hexadécimal),
  `reply_to_q`, `reply_to_qmgr`, `md_user`, `put_appl_name`, `put_appl_type`, `put_appl_type_name`,
  `put_datetime`,
  `remote_q`, `remote_qmgr` (MQXQH), `excerpt` (BLOB, 512 octets), `excerpt_text` (rendu à l'import),
  `options` (MQPMO / MQGMO).
- `mq_objects` (agrégat par connexion, objet et gestionnaire, émis en fin de connexion) : `flow_id`,
  `object_name` (vide = seau « autres objets »), `object_qmgr`, `object_type`, `opens`, `puts`, `gets`,
  `put_bytes`, `get_bytes`, `failures`, `first_ts`, `last_ts`, `formats` (JSON borné).
- Index (différés pendant l'import, ADR-023) : `mq_connections (first_ts, flow_id)`, `(first_ts,
  last_ts)`, `(server_ip, server_port, qmgr)`, `(channel)`, `(login, client_ip, server_ip)` ;
  `mq_operations (flow_id, seq)` unique, `(ts, id) WHERE msg_dir IS NOT NULL` (messages), `(object_name,
  ts, id) WHERE msg_dir IS NOT NULL` (`messages?queue=`, même keyset `(ts, id)`) ; `mq_objects
  (object_qmgr, object_name)` (keyset de `/queues`), `(first_ts, last_ts)`, `(flow_id)` ; `tls_sessions
  (ts, id) WHERE server_port = 1414 OR mq_channel IS NOT NULL` (`1901_ibm_mq_tls.sql`).

Étape de fin d'import `ibm_mq` (P6.5, `2501_messaging_ibm_mq.sql`) : `mq_queue_managers` et `mq_queues`,
gestionnaires et files de la session entière avec les valeurs que les listes calculaient à la lecture, lues par
les listes et les statistiques sans plage (la recherche des gestionnaires filtre les connexions avant de les
regrouper : elle garde le regroupement). Sous plage, gestionnaires regroupés par ces index ; files sommées en un
parcours des lignes de `mq_objects` des connexions de la plage, qui donne aussi leur nombre.

### API (`crates/netsift-api-messaging/src/ibm_mq.rs`)

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/sessions/{id}/ibm-mq/stats` | `IbmMqStats` : connexions (par type), gestionnaires, canaux, clients, files, messages par sens et octets, MQCONN acceptés / refusés / sans réponse, top 10 des codes raison (libellé stocké `rc_name`), `unfollowed`, `encrypted` (sessions TLS), compteurs des signalements |
| GET | `/sessions/{id}/ibm-mq/connections?q=&kind=&login=&qmgr=&channel=&user=&flow=&signal=&limit=&cursor=` | `Page<MqConnectionInfo>` par début croissant (keyset `(first_ts, flow_id)`), sans secret ; `q` : adresses, canal, gestionnaire, utilisateur, application |
| GET | `/sessions/{id}/ibm-mq/connections/{flow}` | `MqConnectionDetail` : données initiales des deux côtés, données d'utilisateur, MQCONN, **mot de passe** (secret), objets de la connexion, compteurs par type de segment ; 404 si inconnue |
| GET | `/sessions/{id}/ibm-mq/connections/{flow}/operations?call=&limit=&cursor=` | `Page<MqOperationInfo>` : transcription par `seq` croissant, extrait rendu |
| GET | `/sessions/{id}/ibm-mq/queue-managers?q=&limit=&cursor=` | `Page<MqQueueManagerInfo>` : regroupés par (adresse, port, nom) : catégorie d'adresse, `public`, versions annoncées, canaux (au plus 8), clients distincts, connexions, refus, messages ; keyset `(connections, ip, port, qmgr)` |
| GET | `/sessions/{id}/ibm-mq/queues?q=&qmgr=&limit=&cursor=` | `Page<MqQueueInfo>` : regroupés par (gestionnaire, objet) depuis `mq_objects` : type, connexions, applications (au plus 4), écrits, lus, octets, formats, première et dernière activité ; keyset `(object_qmgr, object_name)` |
| GET | `/sessions/{id}/ibm-mq/messages?queue=&qmgr=&dir=&user=&flow=&q=&limit=&cursor=` | `Page<MqMessageInfo>` : messages stockés par horodatage croissant (keyset `(ts, id)`), extrait rendu |
| GET | `/sessions/{id}/ibm-mq/signals` | `Vec<MqSignal>` : signalements, au plus 50 lignes par type, avec le filtre de liste à appliquer |
| GET | `/sessions/{id}/ibm-mq/tls?q=&limit=&cursor=` | `Page<MqTlsSessionInfo>` : sessions de `tls_sessions` par l'index partiel `server_port = 1414 OR mq_channel IS NOT NULL`, raison (`port`, `sni`), canal `mq_channel` (stocké à l'import), champs de `/tls/sessions` |

Valeurs invalides : 400 problem+json. `total_estimate` est le compte exact des lignes filtrées. Aucune
liste ne sert de secret.

**Rendu des extraits** (côté Rust, testé par snapshot) : comme MQTT (`len`, `excerpt_len`, `truncated`,
`hex`, `text`). Le décodage selon le CCSID du MQMD se fait **à l'import** (ADR-033) : l'analyseur stocke
`excerpt_text` (UTF-8 et ASCII imprimables tels quels, EBCDIC décodé par ses caractères invariants avec
les tables de `netsift_dissect::ibm_mq`, NULL s'il en manque ou pour des données binaires) à côté de
`excerpt` ; l'API n'échappe que les caractères de contrôle et de mise en forme, comme MQTT. L'UI affiche
le texte comme texte React, jamais comme HTML.

**Compteur de module** : `MODULES` `("ibm-mq", ...)` = connexions IBM MQ en clair plus sessions TLS IBM MQ.

## Signalements (définitions)

Calculés à la lecture, sans liste externe ni accès réseau.

| Signalement | Définition | Explication affichée |
|---|---|---|
| `cleartext-password` | Données d'utilisateur avec un mot de passe | Le mot de passe du canal passe sans TLS ; lien vers Credentials filtré sur `ibm-mq` |
| `system-channel` | MQCONN accepté sur un canal `SYSTEM.*` autre que `SYSTEM.ADMIN.SVRCONN` | Les règles CHLAUTH par défaut bloquent ces canaux : elles sont désactivées ou contournées |
| `admin-channel` | Connexion sur `SYSTEM.ADMIN.SVRCONN` | Canal d'administration utilisé (console, scripts) |
| `privileged-user` | Utilisateur `mqm` ou `MUSR_MQADMIN` (données d'utilisateur ou MQCONN accepté) | Compte administrateur d'IBM MQ, bloqué par défaut sur les canaux clients |
| `public-qmgr` | Gestionnaire (côté serveur) d'adresse publique joint en clair | Messages et utilisateurs traversent Internet sans chiffrement |
| `auth-failures` | Au moins 5 MQCONN refusés (`MQRC_NOT_AUTHORIZED` 2035, `MQRC_SECURITY_ERROR` 2063) d'une même adresse vers un même gestionnaire | Essais d'identifiants ou d'utilisateurs répétés |

## Filtre temporel (ADR-030)

Le manifeste de la vue déclare `timeRange: true` dès sa création ; ses routes passent par `ApiRange`.

| Route | Règle |
|---|---|
| `/ibm-mq/connections`, `/ibm-mq/queue-managers` | *chevauche(`first_ts`, `last_ts`)* ; compteurs des connexions entières |
| `/ibm-mq/queues` | lignes de `mq_objects` qui *chevauchent* ; compteurs de ces lignes entières |
| `/ibm-mq/messages`, `/ibm-mq/connections/{flow}/operations` | *ponctuel(`ts`)* |
| `/ibm-mq/stats`, `/ibm-mq/signals` | connexions qui *chevauchent* ; messages *ponctuels* ; `unfollowed` session entière |
| `/ibm-mq/tls` | *ponctuel(`ts`)*, comme `/tls/sessions` |
| `/ibm-mq/connections/{flow}` | non filtrée : détail par identifiant |

Colonnes de valeurs repliées sous plage : `WholeSessionHeader` / `WholeSessionLine`, comme MQTT.

## Mise en page (proposition)

Onglet « IBM MQ » dans le groupe « Plus » de la barre latérale (icône lucide `Inbox`, `order` 250), route
`/ibm-mq`. Sous-onglet initial dans l'URL (`?tab=connections|queue-managers|queues|messages|tls`), comme
MQTT. Renvoi croisé dans l'en-tête des onglets MQTT et IBM MQ quand les deux protocoles sont présents
(lien discret « Voir aussi MQTT » / « Voir aussi IBM MQ »).

Ordre des blocs (une colonne sous 768 px) :

1. **En-tête** : titre « IBM MQ », sous-titre (nom de session), compteur de connexions.
2. **Bandeau de chiffres** (`StatCard`, 2 colonnes sous `sm`, 3 jusqu'à `xl`, 6 au-delà) : Connexions
   (indice « clients / canaux de messages »), Gestionnaires de files, Canaux, Files, Messages (indice :
   octets), Refus (ambre s'il y en a). Note ambre « au moins n connexions non suivies » si besoin.
3. **Carte « Signalements »** (absente sans signalement) : une ligne par type présent (libellé, phrase
   d'explication, compteur, bouton « Voir » qui ouvre le sous-onglet filtré, lien « Voir dans
   Credentials » pour les mots de passe). Trois lignes par type, les suivantes comptées.
4. **Sous-onglets** (`SegmentedControl` avec compteurs ; liste déroulante sous 640 px) : Connexions,
   Gestionnaires, Files, Messages, Chiffré. Chaque sous-onglet est une `Card` avec sa bande `filters`.

### Connexions (sous-onglet par défaut)

- Filtres : `SearchInput` ; liste « Type » (Toutes, Applications, Canaux de messages) ; liste « Résultat »
  (Toutes, Acceptées, Refusées, Sans réponse) ; pastilles `FilterChip` des filtres venus d'ailleurs
  (gestionnaire, canal, utilisateur, signalement).
- `ExpandableList` paginée (200 lignes) : début (`Timestamp`), client -> gestionnaire (`Endpoint`), canal
  (mono, `MiddleTruncate`), gestionnaire, utilisateur, application, badge de type, résultat (« Acceptée »,
  « Refusée : NOT_AUTHORIZED »), messages écrits et lus, durée. Sous `md`, cartes (titre = canal, puis
  client -> gestionnaire, puis compteurs sur une ligne).
- Détail déplié (deux colonnes à partir de `lg`) :
  - **Négociation** (libellé / valeur) : canal, gestionnaire demandé et répondu, niveau FAP, versions
    annoncées client et gestionnaire, taille maximale de segment et de message, pulsation, conversations
    partagées, ordre des octets, CCSID et jeu de caractères, erreur de négociation ;
  - **Identité** : utilisateur (court et long), mot de passe (`SecretValue`, masqué par défaut, « Voir
    dans Credentials »), MQCSP (type d'authentification, « protégé, non extrait »), application, type et
    plateforme déduite (mention « déduite »), résultat de MQCONN (code et libellé) ;
  - **Objets ouverts** : objet (mono), type, gestionnaire, utilisateur alternatif, écrits, lus, octets,
    échecs ;
  - **Transcription** : bloc à chasse fixe (comme MQTT : `whitespace-pre-wrap`, sans défilement propre),
    une ligne par opération : décalage (`+1,234 s`, heure complète en infobulle), conversation si plus
    d'une, appel en gras, objet (accent), codes (`MQRC` en rouge si échec), taille, délai de réponse ; une
    ligne de message se déplie sur son MQMD et son extrait (Texte / Hexa). « Charger la suite » par 500.
    Mentions « 10 000 opérations stockées, suite comptée seulement », « octets manquants », « segments non
    documentés : n » (détail par type en infobulle).

### Gestionnaires

`DataTable` (cartes sous `md`) : gestionnaire (nom, mono), adresse et port (`Endpoint`), badge « Public »,
versions annoncées, canaux, clients distincts, connexions, refus, messages, première et dernière activité.
Clic : Connexions filtré sur ce gestionnaire.

### Files

- Filtres : `SearchInput` (nom de file), liste « Gestionnaire ».
- `DataTable` (cartes sous `md`) : file (mono, `MiddleTruncate`), gestionnaire, type d'objet, applications,
  écrits, lus, octets, formats (`MQSTR`, `MQHRF2`...), dernière activité. Clic : Messages filtré sur la file.

### Messages

- Filtres : `SearchInput` (file, utilisateur, application), contrôle segmenté du sens (Tous, Écrits, Lus,
  Transmis), pastilles (file, gestionnaire, connexion).
- `ExpandableList` paginée (200 lignes, cartes sous `md`) : heure, sens, file, gestionnaire, utilisateur du
  MQMD, application, format, taille, persistance.
- Détail : MQMD (type, priorité, expiration, identifiants de message et de corrélation en hexadécimal, file
  de réponse, date de dépôt, CCSID et encodage des données), MQXQH (destination) pour un message transmis,
  extrait Texte / Hexa (« extrait des 512 premiers octets sur n », vue hexa sur 16 octets, 8 sous `sm`),
  « Voir la connexion ».

### Chiffré

Phrase d'en-tête : « Sessions TLS vers le port 1414 ou annonçant un canal IBM MQ par SNI ; le contenu
n'est pas déchiffré. » `ExpandableList` : début, client -> serveur (`Endpoint`), canal déduit du SNI (mono)
ou « SNI absent », version TLS, JA4 (tronqué, copie), certificat (CN, badges), raison (« Port 1414 »,
« SNI »). Détail : composant existant de l'onglet TLS.

### États et largeurs

- États : chargement (squelettes), erreur (Réessayer), `SessionGate`, aucune donnée (« Aucune connexion
  IBM MQ »), sous-onglet vide, plage vide (« Rien dans la plage », « Effacer la plage »).
- 375 px : chiffres sur 2 colonnes, sous-onglets en liste déroulante, listes en cartes, détail en une
  colonne, hexa sur 8 octets.
- 768 px : tableaux en mode tableau, colonnes secondaires masquées (versions, formats, première activité).
- 1280 px : détail de connexion en deux colonnes. 1920 px : toutes les colonnes.
- Aucun graphique : volumes en colonnes chiffrées ; les relations entre hôtes restent dans Network.

## Écarts assumés

- Format non publié : décodage limité au périmètre ci-dessus, hypothèses listées (décision 1).
- Pas de déchiffrement TLS ni du mot de passe MQCSP ; données compressées non décodées.
- Appels autres que MQCONN, MQOPEN, MQPUT, MQPUT1, MQGET : type, codes et horodatage seulement.
- Message découpé : extrait du premier segment, suite comptée.
- Détection hors 1414 seulement par une donnée initiale en premier ; une connexion prise en cours hors
  1414 n'est pas reconnue.
- Plateforme déduite, version annoncée : indices déclaratifs.
- Les gestionnaires sont un rôle de Servers et un service détecté (`ibm-mq`) d'Open Ports depuis P6.9 (ADR-053).

## Critères d'acceptation (phase 2)

- Fixtures `netsift_fixtures::ibm_mq` (phase 1) : application petit-boutiste avec `TSHM`, données
  d'utilisateur, MQCONNX avec MQCSP, MQOPEN, deux MQPUT (MQPMO version 2 et 3), MQGET réussi et
  `MQRC_NO_MSG_AVAILABLE`, MQCLOSE, MQDISC ; client mainframe gros-boutiste EBCDIC avec MQPUT1 et MQOD
  version 3 ; MQCONN refusé (2035) ; canal de messages avec MQXQH ; client sur le port 1415 ; trafic non
  IBM MQ sur 1414 et faux `TSH ` sur 1416. À ajouter en phase 2 : message plus long qu'un segment,
  connexion prise en cours sur 1414, plusieurs conversations sur une connexion, refus répétés, utilisateur
  `mqm` sur `SYSTEM.DEF.SVRCONN`, session TLS avec SNI `*.chl.mq.ibm.com`.
- Tests de l'analyseur (snapshots `insta` des enregistrements) : appariement requête / réponse,
  descripteurs résolus, messages, identifiants (secret absent de `Debug`), signalements, bornes,
  resynchronisation.
- Test d'équivalence fichier unique / chunks avec 1, 4 et 7 shards sur toutes les tables IBM MQ :
  `mq_connections` et `mq_connect_secrets` comparées par `flow_id`, `mq_operations` par `(flow_id, seq)`
  (jamais par `id`, qui dépend de l'ordre d'écriture des shards), `mq_objects` par `(flow_id, object_qmgr,
  object_name)`, `tls_sessions.mq_channel` par `flow_id`.
- Tests du store et de l'API (compteurs égaux entre liste, `stats` et module, filtres, 400, plage
  ponctuelle et chevauchement, plage couvrant la session identique à sans plage, keyset sans doublon ni
  trou, détail avec secret, 404, aucune liste avec secret, rendu des extraits EBCDIC et `<script>`
  échappés).
- Fuzz : cible `ibm_mq` étendue à l'analyseur (sélecteur sans bit 7, ports 1414 / 1415).
- UI (Vitest) : sous-onglets et URL, connexion dépliée avec mot de passe masqué puis révélé,
  transcription, Texte / Hexa, pastilles, signalements, mention « Session entière ».
- `./x.sh shots ibm-mq all`, `ibm-mq-range`, `ibm-mq-connection`, `ibm-mq-messages`, `ibm-mq-tls` verts à
  375, 768, 1280 et 1920 px, en `en` et `fr`, sans mot de passe en clair sur les captures.
- Moins de 300 ms par requête sur une session synthétique volumineuse (100 000 connexions, 1 M de messages),
  mesure dans `docs/perf/ibm-mq.md`.

## Notes d'implémentation (phase 1)

- Parseur : `crates/netsift-dissect/src/ibm_mq.rs` (en-têtes, types, données initiales et d'utilisateur,
  appels, détection, SNI), `ibm_mq/structs.rs` (MQOD, MQMD, MQPMO, MQGMO, MQXQH, MQCSP), `ibm_mq/text.rs`
  (jeux de caractères) ; tests `ibm_mq/tests.rs` (chaque forme d'en-tête et ordre d'octets, tableau IBM des
  appels, chaque version de MQOD, MQPMO et MQGMO avec pointeurs de 0, 4 et 8 octets, messages continués et
  incohérents, préfixe coupé, MQXQH, détection stricte, SNI avec les exemples d'IBM, propriétés « jamais de
  panique » sur octets quelconques et segments mutés) et snapshots `ibm_mq/snapshots/` (vitrine entière
  décodée segment par segment, corps détaillés).
- Générateur : `crates/netsift-fixtures/src/ibm_mq.rs` (encodeur `wire` des segments et structures,
  sessions et `ibm_mq_showcase`). Là où la forme n'est pas publiée, il choisit une valeur dont le parseur
  ne dépend pas (type `0x04` pour les messages d'un canal de messages, MQCSP sans utilisateur ni mot de
  passe, pointeurs nuls).
- Fuzz : cible `ibm_mq` (parseur pur sur les deux sens d'une conversation ; bit 6 du sélecteur :
  `channel_from_sni` sur le reste de l'entrée), graines `fuzz/examples/gen_corpus/ibm_mq.rs` (vitrine,
  segments écrits à la main, SNI des exemples d'IBM).

## Notes d'implémentation (phase 2)

- Analyseur : `crates/netsift-analyze-messaging/src/ibm_mq/` (`mod.rs` : réglages, détection, enregistrements ;
  `conn.rs` : découpage des segments, conversations, appariement, descripteurs, messages continués, agrégats,
  identifiants) ; tests et instantané de la vitrine dans `ibm_mq/tests.rs`. Un message continué (hypothèse 6)
  est suivi par les segments suivants du même sens, de même type, conversation et identifiant de requête ;
  l'extrait vient du premier segment, `msg_seen` compte les octets vus de tout le message.
- Écarts de détail avec les sections ci-dessus, tous mineurs :
  - libellé de classification `ibm_mq` (et non `ibm-mq`) : les libellés de `AppProto` ne prennent que
    `[a-z0-9_]` (test `labels_are_stable_and_unique`) ; le protocole des identifiants reste `ibm-mq`, et le
    filtre `protocol=` de `/credentials` accepte désormais le tiret ;
  - types d'identifiants `ibm-mq` (données d'utilisateur) et `ibm-mq-csp` (MQCSP), clés de détail `channel`,
    `queue_manager`, `application`, `application_type`, `result`, `reason`, `auth_type`, `password_length` ;
  - colonne `msg_seen` en plus dans `mq_operations` (« octets manquants » de la transcription) ;
  - `/ibm-mq/messages` rend des `MqOperationInfo` (le même DTO que la transcription, avec `peer`) ; la partie
    message est `MqMessageInfo` ; `/connections` filtre un gestionnaire par `qmgr`, `server` et `server_port` ;
    `/operations?call=` prend le code de la requête (129 pour MQCONN) ; `IbmMqStats.object_qmgrs` sert la liste
    « Gestionnaire » des files ; `/ibm-mq/tls` rend les champs d'une ligne de `/tls/sessions` sous leurs noms,
    pour le composant de détail de l'onglet TLS ;
  - « sans réponse » : MQCONN vu (type d'application connu) sans réponse ;
  - index : `mq_connections_qmgr` porte sur `(server_ip, server_port, coalesce(qmgr, qmgr_requested, ''))`
    (regroupement des gestionnaires sans tri), `mq_connections_client (client_ip)` en plus (clients
    distincts), `mq_operations_messages` couvre `msg_dir` et `msg_len` (compteurs des messages),
    `mq_operations_reasons (rc, ts) WHERE rc != 0` (codes raison des statistiques) ;
  - plateforme stockée par son code (`unix`, `windows`, `zos`, `ibmi`, `ebcdic` pour « z/OS ou IBM i »,
    `java`, `nonstop`, `openvms`), traduite par l'UI ;
  - `mq_channel` est calculé par `TlsSession::mq_channel()` (analyseur TLS) et écrit par la traduction du
    moteur ;
  - bandeau de chiffres sur 6 colonnes à partir de `2xl` (1536 px) et non de `xl` : à 1280 px, six cartes
    tronquent les libellés français ; tableaux à 1280 px sans les colonnes secondaires (clients et dernière
    activité des gestionnaires, applications des files) ;
  - renvoi croisé : le lien « Voir aussi MQTT » est dans l'en-tête de l'onglet IBM MQ ; le lien inverse dans
    l'onglet MQTT n'est pas fait ici (fichier modifié par `feat/mqtt-sn`, suivi après fusion).
- Mesures : `docs/perf/ibm-mq.md`. Décision de provenance des formats : ADR-037.

## Découpage

- **Phase 1** (faite, sans toucher `netsift-analyze*`, `netsift-store*`, `netsift-api*`,
  `netsift-engine` ni l'UI) : vérification de la documentation, spec, parseur, générateur, cible de fuzz.
- **Phase 2** (après P5.22 et P5.23) : analyseur `ibm_mq`, libellé `ibm-mq`, migration `1900_ibm_mq.sql`,
  API, vue (`ui/src/views/ibmMq/`), démonstration (`crates/netsift-cli/src/demo/ibm_mq.rs`, rang 120),
  test d'équivalence, captures, mesure.

## Décisions

Retenues le 2026-12-02 (les recommandations de la proposition) :

1. **Validation sur une capture réelle** : avant la fusion de la phase 2, l'utilisateur rejoue localement
   une capture réelle (client IBM MQ 9.x en clair et canal émetteur, jamais commitée) et l'implémentation
   ajuste les hypothèses ; sans capture, le sous-titre de l'onglet porte la mention « décodage partiel d'un
   protocole non publié ».
2. **Mot de passe des données d'utilisateur** : `plaintext` (masqué comme tout secret) s'il est imprimable,
   `metadata-only` avec sa longueur sinon ; jamais de tentative de déprotéger MQCSP.
3. **Canaux de messages** : dans l'onglet, type « Canal de messages », messages comptés par leur MQXQH.
4. **Extrait de message** : 512 octets, rendu EBCDIC par caractères invariants si le CCSID du MQMD est EBCDIC.
5. **Sessions TLS** : sous-onglet « Chiffré » (port 1414 ou SNI de canal), canal déduit du SNI à l'import.
6. **Opérations stockées** : 10 000 par connexion ; pulsations, statut et types non documentés comptés.
7. **Signalements** : les six du tableau ; seuil de refus répétés à 5.
8. **Classification** : libellé `ibm-mq` pour TCP 1414 seulement.
9. **Plateforme** : affichée comme « déduite », jamais comme un fait.
10. **Barre latérale** : icône lucide `Inbox`, groupe « Plus », `order` 250.
11. **ADR-037** : provenance des formats des protocoles sans RFC (documentation de l'éditeur d'abord, puis
    sources publiques sous licence permissive comme description de format, jamais de code GPL, hypothèses
    écrites dans la spec et validées sur capture réelle), écrit en phase 2.
