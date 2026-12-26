# MQTT-SN (sous-onglet de MQTT)

Tâche ROADMAP P5.16 (`feat/mqtt-sn`, vague 5.B). Spécification suivie : *MQTT For Sensor Networks (MQTT-SN)
Protocol Specification, Version 1.2* (A. Stanford-Clark, H. L. Truong, IBM, 14 novembre 2013), publiée par le
comité technique MQTT d'OASIS. Aucun code GPL (Wireshark ou autre) n'est porté. L'onglet parent est décrit par
[`mqtt.md`](mqtt.md) (décision 8 : MQTT-SN en sous-onglet de MQTT).

**Statut : décisions retenues par l'orchestrateur le 2026-12-02** (les recommandations des questions 1 à 11,
section « Décisions », et les corrections de revue de la phase 1 : déterminisme des fins de session et de
l'héritage des topics, reprise d'une session sur un autre port). La tâche est faite en deux phases, à cause des découpages en cours de
`netsift-analyze` (P5.23) et de `netsift-store` (P5.22) :

- **phase 1** (cette branche) : cette spec, le parseur pur `netsift_dissect::mqtt_sn`, les fixtures
  `netsift_fixtures::mqtt_sn` et la cible de fuzz `mqtt_sn` ;
- **phase 2** (après P5.22 et P5.23) : analyseur, migration, API, sous-onglet, démonstration, captures.

Numéros réservés pour la phase 2 : migrations **1800-1899** (`1800_mqttsn.sql`, propriétaire de la plage), rang
de démonstration **110** (`crates/netsift-cli/src/demo/mqtt_sn.rs`), **ADR-038** (état d'une session qui
survit à son flux UDP, décision 11). Pas de nouvel `order` de barre latérale :
c'est un sous-onglet de MQTT.

## Référence

Aucune. La plateforme d'origine n'a ni MQTT ni MQTT-SN. La disposition (section « Mise en page ») reprend celle
des sous-onglets MQTT (`mqtt.md`) pour qu'un utilisateur retrouve les mêmes repères : sessions dépliables,
transcription, clients, passerelles (à la place des brokers), topics, messages.

## But

Répondre à « quels capteurs parlent MQTT-SN, par quelles passerelles, sur quels topics (noms résolus), lesquels
dorment et se réveillent, qui publie sans connexion, quelles passerelles s'annoncent (et sous quel identifiant),
et qu'est-ce qui passe en clair ou vers Internet ? ».

MQTT-SN est la variante de MQTT pour les réseaux de capteurs : datagrammes UDP courts, noms de topics remplacés
par des identifiants de 2 octets, découverte des passerelles par diffusion, clients endormis dont la passerelle
garde les messages. Une **passerelle** relaie vers un broker MQTT (sa connexion TCP au broker apparaît dans les
autres sous-onglets de MQTT si elle est capturée). **MQTT-SN 1.2 n'a aucune authentification** : pas de nom ni
de mot de passe, et la publication en QoS -1 ne demande même pas de connexion.

## Données

### Rappel du protocole (ce qui est décodé)

- **Transport** : un message par datagramme UDP. Aucun port n'est fixé par la spécification ; en pratique
  **1883** (port IANA `mqtt`, enregistré en TCP et en UDP) et **1884** (passerelle MQTT-SN de RSMB et de ses
  dérivés). D'autres ports se rencontrent (10000, passerelle Paho par défaut) : voir « Détection ».
- **En-tête** : longueur (1 octet de 2 à 255 ; ou `0x01` suivi de 2 octets, de 4 à 65 535), qui compte tout le
  message, champ de longueur compris ; puis le type (1 octet). La forme longue d'une longueur qui tient sur un
  octet est tolérée (`non_minimal`). Longueur 0, ou plus courte que les champs de longueur et de type :
  malformé.
- **Types** (code, émetteur, champs) :

  | Code | Type | Émetteur | Champs après le type |
  |---|---|---|---|
  | 0x00 | ADVERTISE | passerelle (diffusion) | GwId (1), Duration (2, secondes jusqu'à la prochaine annonce) |
  | 0x01 | SEARCHGW | client (diffusion) | Radius (1, sauts) |
  | 0x02 | GWINFO | passerelle, ou client qui répond pour elle | GwId (1), GwAdd (n, seulement s'il vient d'un client) |
  | 0x04 | CONNECT | client | Flags (1), ProtocolId (1, `0x01`), Duration (2, keep alive), ClientId (n, 1 à 23 caractères) |
  | 0x05 | CONNACK | passerelle | ReturnCode (1) |
  | 0x06 / 0x08 | WILLTOPICREQ / WILLMSGREQ | passerelle | aucun |
  | 0x07 | WILLTOPIC | client | Flags (1 : QoS, Retain), WillTopic (n) ; message vide = testament supprimé |
  | 0x09 | WILLMSG | client | WillMsg (n) |
  | 0x0A | REGISTER | client ou passerelle | TopicId (2 ; 0 venant d'un client), MsgId (2), TopicName (n) |
  | 0x0B | REGACK | client ou passerelle | TopicId (2), MsgId (2), ReturnCode (1) |
  | 0x0C | PUBLISH | client ou passerelle | Flags (1), TopicId (2), MsgId (2), Data (n) |
  | 0x0D | PUBACK | client ou passerelle | TopicId (2), MsgId (2), ReturnCode (1) |
  | 0x0E / 0x0F / 0x10 | PUBCOMP / PUBREC / PUBREL | client ou passerelle | MsgId (2) |
  | 0x12 / 0x14 | SUBSCRIBE / UNSUBSCRIBE | client | Flags (1), MsgId (2), TopicName (n) ou TopicId (2) |
  | 0x13 | SUBACK | passerelle | Flags (1 : QoS accordée), TopicId (2), MsgId (2), ReturnCode (1) |
  | 0x15 | UNSUBACK | passerelle | MsgId (2) |
  | 0x16 | PINGREQ | client ou passerelle | ClientId (n, facultatif : réveil d'un client endormi) |
  | 0x17 | PINGRESP | client ou passerelle | aucun |
  | 0x18 | DISCONNECT | client ou passerelle | Duration (2, facultative : mise en veille pour cette durée) |
  | 0x1A / 0x1C | WILLTOPICUPD / WILLMSGUPD | client | comme WILLTOPIC / WILLMSG |
  | 0x1B / 0x1D | WILLTOPICRESP / WILLMSGRESP | passerelle | ReturnCode (1) |
  | 0xFE | encapsulation | forwarder | Ctrl (1 : rayon en bits 1-0), WirelessNodeId (n), puis le message encapsulé |

  Codes réservés (0x03, 0x11, 0x19, 0x1E à 0xFD, 0xFF) : message compté, non décodé (`ReservedType`).
  MQTT-SN 2.0 (travaux OASIS en cours, identifiant de protocole 2, type 0x03 AUTH) n'est pas décodé : un CONNECT
  dont l'identifiant de protocole n'est pas 1 est rendu comme `UnsupportedProtocol`.
- **Flags** : DUP (bit 7), QoS (bits 6-5 : `00` 0, `01` 1, `10` 2, `11` **-1**), Retain (bit 4), Will
  (bit 3), Clean Session (bit 2), type d'identifiant de topic (bits 1-0 : `00` normal, `01` prédéfini, `10`
  nom court, `11` réservé = malformé).
- **Identifiants de topic** : *normal* (attribué par REGISTER / REGACK, ou par le SUBACK d'un abonnement à un
  nom sans joker ; dans SUBSCRIBE et UNSUBSCRIBE, `00` signifie « nom de topic en clair ») ; *prédéfini* (connu
  d'avance des deux côtés, son nom n'est jamais transmis) ; *nom court* (deux caractères portés à la place de
  l'identifiant). 0x0000 et 0xFFFF sont réservés.
- **Codes de retour** : 0x00 accepté, 0x01 refusé (congestion), 0x02 refusé (identifiant de topic invalide),
  0x03 refusé (non pris en charge), autres réservés.
- **Testament** : un CONNECT avec Will déclenche WILLTOPICREQ, WILLTOPIC, WILLMSGREQ, WILLMSG avant le CONNACK ;
  WILLTOPICUPD et WILLMSGUPD le modifient en cours de session.
- **Veille** (section 6.14 de la spec) : états actif, endormi, réveillé, déconnecté, perdu. DISCONNECT avec
  durée : le client s'endort, la passerelle garde ses messages ; PINGREQ avec l'identifiant client : il se
  réveille, la passerelle lui remet les messages gardés (PUBLISH, et REGISTER des topics nouveaux), puis
  PINGRESP : il se rendort. Un CONNECT le rend actif ; DISCONNECT sans durée le déconnecte.
- **QoS -1** : PUBLISH sans connexion ni enregistrement préalable, vers un identifiant prédéfini ou un nom court
  (MsgId 0). N'importe quel hôte qui joint la passerelle peut le faire.
- **Forwarder** (section 5.5) : un relais radio vers UDP encapsule chaque message (type 0xFE) avec
  l'identifiant du nœud sans fil (adresse 802.15.4 longue ou courte, ZigBee...) ; la passerelle répond encapsulé.
  Le client réel est alors (adresse du forwarder, identifiant du nœud).
- **Identifiants** : aucun en 1.2. La passerelle s'authentifie elle-même auprès du broker en MQTT (onglet
  MQTT, Credentials).

### Parseur `netsift_dissect::mqtt_sn` (phase 1, fait)

Pur, sans I/O, fuzzé (cible `mqtt_sn`), `forbid(unsafe_code)`, aucune panique (lints du crate).

- `header(&[u8]) -> Result<Header, ParseError>` : longueur, longueur de l'en-tête (2 ou 4), code et type ;
  `Truncated` (octets manquants) distinct de `Malformed`.
- `parse_datagram(&[u8]) -> Result<Datagram, DatagramError>` : encapsulation facultative (`Forwarder` : octet
  de contrôle, rayon, identifiant du nœud gardé sur 64 octets avec sa longueur, bits réservés signalés), puis un
  message ; les octets après le message sont comptés (`trailing`) ; `exact()` = un message entier, rien après.
  Une encapsulation dans une encapsulation est malformée. Quand l'en-tête d'encapsulation se lit mais pas le
  message qu'il porte, l'erreur (`DatagramError { error, forwarder }`) garde le `Forwarder` : l'analyseur
  rattache le datagramme illisible au nœud sans fil qui l'a émis.
- `parse_message(&[u8]) -> Result<(Message, usize), ParseError>` : un message en tête de tampon.
- Messages de taille fixe : taille exacte exigée, sinon `Malformed`. Datagramme plus court que la longueur
  annoncée (longueur de capture) : les champs fixes présents sont décodés, la charge est ce qui reste
  (`truncated`), sinon `Truncated`.
- Chaînes (ClientId, TopicName, WillTopic) en UTF-8 : invalide ou contenant U+0000 -> `Malformed` (une
  passerelle les reporte en MQTT, qui l'exige) ; caractère coupé par la fin du datagramme toléré. Bornes :
  ClientId 256 octets, topics 1 024, charge et testament 512 octets d'extrait (`Excerpt`, longueur réelle à
  part), GwAdd 64 octets (`GwAddress::ip()` lit 4, 6, 16 ou 18 octets comme IPv4 / IPv6 avec ou sans port).
- La limite de 23 du ClientId (« 1 à 23 caractères » dans la spec) se compte en **octets** UTF-8 : choix
  plus strict pour un identifiant non ASCII, le même que pour la détection, et la limite d'un ClientId
  MQTT 3.1 qu'une passerelle doit pouvoir reporter.
- `protocol_error` (décodé mais contraire à la spec) : ClientId vide ou de plus de 23 octets, bits de Flags
  inutilisés dans CONNECT, QoS -1 avec un identifiant normal, MsgId 0 en QoS 1 ou 2 (ou non nul en QoS 0 et -1),
  DUP en QoS 0 ou -1, identifiant normal 0x0000 ou 0xFFFF dans un PUBLISH, REGISTER vide ou avec joker, QoS -1
  demandée dans un SUBSCRIBE ou accordée dans un SUBACK, WILLTOPIC sans topic ou en QoS -1.
- `is_strict_connect(&[u8])` : règle de détection hors ports MQTT-SN (ci-dessous).
- `Debug` n'affiche jamais une charge (taille seulement) ; les identifiants de nœud en hexadécimal.

### Analyseur `mqtt_sn` (phase 2)

Dans la crate d'analyseurs du groupe `messaging` issue de P5.23, à côté de `mqtt`. Il travaille par datagramme
(`on_packet`, flux UDP).

**Détection** :

1. **Ports 1883 et 1884** (d'un côté ou de l'autre) : le flux est retenu au premier datagramme qui se décode
   exactement (`exact()`, type non réservé). Jusqu'à 4 datagrammes qui ne se décodent pas avant celui-là :
   flux abandonné (compté `not_mqtt_sn` dans `meta`). Une fois retenu, un datagramme illisible est compté
   (`malformed`) sans abandonner le flux (chaque datagramme est indépendant).
2. **Autres ports** : la décision est prise au premier datagramme du flux, et elle est définitive. Le flux est
   retenu si ce datagramme :
   - est un CONNECT strict (`is_strict_connect` : identifiant de protocole 1, seuls Will et Clean Session
     posés, ClientId de 1 à 23 octets sans caractère de contrôle, longueur exacte, encapsulé ou non) ;
   - ou appartient à une session **vivante** de même clé (ci-dessous) : un nouveau flux UDP qui reprend une
     session après l'expiration du précédent (60 s sans paquet), cas du capteur endormi qui se réveille vers
     une passerelle sur le port 10000. Le flux est sur le même shard que la session (ADR-032 : même paire
     d'adresses) ;
   - ou est un PINGREQ avec ClientId qui réveille une session vivante endormie de ce ClientId entre les mêmes
     adresses et vers le même port de passerelle (port du client changé, voir « Réveil depuis un autre port »).

   ADVERTISE, SEARCHGW et GWINFO (3 à 5 octets) ne sont pas assez distinctifs pour être reconnus hors 1883 /
   1884.
3. **Rôles** : la passerelle est le côté du port 1883 / 1884 (les deux : le destinataire du premier
   datagramme), ou le destinataire du CONNECT. Un type envoyé par le mauvais côté (`MsgType::sender`) est gardé
   et compté dans `protocol_errors`.
4. **Diffusion** : un datagramme vers une adresse de diffusion ou de multicast n'appartient à aucune session ;
   seuls ADVERTISE, SEARCHGW et GWINFO y sont attendus (les autres sont comptés `protocol_errors`).

**Sessions** (une session = un client vu par une passerelle, de son CONNECT à sa déconnexion) :

- Clé : (adresse et port du client, adresse et port de la passerelle, identifiant du nœud s'il est encapsulé).
  Une session survit au flux UDP (expiration de 60 s sans paquet) : un client endormi revient souvent après
  plusieurs minutes. `shard_hash` place toujours la même paire d'adresses sur le même shard (ADR-032, ports
  ignorés) : l'état d'une session ne demande aucun partage entre shards. Un test de l'analyseur vérifie cette
  propriété (garde-fou si le routage change).
- Identifiant : index de trame du message qui ouvre la session (unique, ADR-022).
- Ouverture : un CONNECT ouvre toujours une nouvelle session (la précédente de même clé se termine
  `reconnect`). Tout autre message sans session ouverte en ouvre une `partial` (connexion non capturée), ou
  `connectionless` si c'est un PUBLISH en QoS -1 (elle le reste tant qu'elle n'a que des PUBLISH en QoS -1).
- Réveil depuis un autre port (NAT, port éphémère) : un PINGREQ avec ClientId sans session vivante de même clé
  est rattaché à la session vivante endormie du même ClientId entre les mêmes adresses et vers le même port de
  passerelle (`port_changes` incrémenté) ; jamais entre adresses différentes (aucune garantie de shard).
- **Échéance** (déterminisme sur 1, 4 et 7 shards) : après chaque message, la session reçoit
  `expires_ts` = horodatage de ce message + délai de l'état où il la laisse : endormie, 1,5 × la durée de
  veille annoncée ; active ou réveillée, 1,5 × le keep alive ; au moins 60 s, au plus 24 h (keep alive 0 :
  24 h) ; `partial` et `connectionless` (keep alive inconnu) : 300 s. Une session est **vivante** pour un
  message d'horodatage `t` si et seulement si `t <= expires_ts`. Un message arrivé après l'échéance ne la
  prolonge jamais, que le shard l'ait encore en mémoire ou non : le shard peut la retirer à n'importe quel
  moment après l'échéance (au paquet suivant de son flux de paquets, ou à `finish`), le résultat ne dépend donc
  pas de son horloge.
- Fin : DISCONNECT sans durée du client (`disconnect`) ; DISCONNECT de la passerelle hors réponse au client
  (`gateway`) ; nouveau CONNECT de même clé pendant que la session est vivante (`reconnect`). Ces trois fins
  viennent d'un message et sont écrites par l'analyseur. Sinon la session est émise avec `end_kind` NULL, son
  `expires_ts` et son dernier état (`last_state` : `active`, `asleep`, `awake`) ; l'étape de fin d'import
  `mqttsn` résout la fin contre le **dernier horodatage de la capture** (celui du résumé de la session,
  identique quel que soit le découpage) : `capture` si `expires_ts` le dépasse (encore vivante en fin de
  capture), sinon `asleep` si elle dormait, sinon `timeout`. Aucun état de fin ne dépend de l'horloge d'un
  shard.
- Veille : chaque DISCONNECT avec durée compte un cycle (`sleeps`, `sleep_max_s`, `last_sleep_s`) ; chaque
  PINGREQ avec ClientId un réveil (`wakeups`) ; les messages de la passerelle entre ce PINGREQ et le PINGRESP sont
  marqués `buffered` (remis au réveil). PINGREQ sans ClientId et PINGRESP : compteurs seulement (`pings`,
  `last_ping_ts`), comme la décision 3 de MQTT.

**Table des topics par session** :

- Sources : REGISTER du client puis REGACK accepté (identifiant du REGACK, source `client`) ; REGISTER de la
  passerelle (identifiant du REGISTER, source `gateway`, noté refusé si le REGACK du client refuse) ; SUBACK
  accepté d'un SUBSCRIBE par nom sans joker (identifiant du SUBACK, source `suback`). Les accusés sont appariés
  par MsgId au message en attente de l'autre côté.
- Un CONNECT avec Clean Session à 0 reprend la table de la session précédente du même ClientId, entre les
  mêmes adresses et vers la même passerelle (adresse et port), si le `last_ts` de cette session est dans la
  **fenêtre d'héritage** : `connect_ts - INHERIT_WINDOW <= last_ts`, avec `INHERIT_WINDOW` = 1 h fixe en temps
  paquet, quelle que soit la fin de cette session (source `inherited`) ; sinon table vide. Le shard garde la
  table d'une session finie jusqu'à `last_ts + INHERIT_WINDOW` au moins et ne la purge que sur ce critère
  (après, à n'importe quel moment) : comme le test d'héritage porte sur les horodatages et non sur la présence
  en mémoire, le résultat ne dépend pas de l'horloge du shard. Seule exception, bornée et comptée comme les
  autres (ADR-023) : une table refusée faute de budget d'état (`state_dropped`).
- Résolution d'un PUBLISH : identifiant normal -> table (`topic_source` = la source de l'entrée, ou
  `unresolved` : topic NULL, identifiant gardé) ; prédéfini -> `predefined` (topic NULL, identifiant gardé ; le
  nom est configuré hors trafic) ; nom court -> `short` (topic = les deux caractères, nettoyés).
- Un REGISTER pour un identifiant déjà connu le remplace (valeur au moment de chaque PUBLISH, jamais réécrite
  après coup).

**Accusés** (fusion, comme MQTT) : PUBACK (QoS 1, ou refus quel que soit la QoS), PUBREC / PUBREL / PUBCOMP
(QoS 2), REGACK, SUBACK, UNSUBACK, WILLTOPICRESP, WILLMSGRESP sont rattachés à leur message par MsgId (un PUBACK
de refus d'un PUBLISH en QoS 0, MsgId 0, au dernier PUBLISH de même TopicId dans les 10 s). Le message porte
`ack_state` (`none` QoS 0 et -1, `acked`, `received` PUBREC sans PUBCOMP, `missing`, `rejected` code non nul),
`ack_code`, `ack_ns`. Accusé sans message d'origine : gardé à part.

**Découverte** : ADVERTISE, SEARCHGW et GWINFO sont agrégés par flux UDP (un flux vers l'adresse de diffusion
par émetteur) et par (type, GwId) : nombre, premier et dernier horodatage, dernière durée annoncée, rayon,
adresse GwAdd.

**Identifiants** : aucun `Record::Credential` (MQTT-SN 1.2 n'en transporte pas). L'onglet Credentials n'est pas
concerné ; la note « aucune authentification » du sous-onglet le dit.

**Bornes** (globales, réparties entre les shards par le moteur comme MQTT, au moins 16 sessions et 1 Mio par
shard, ADR-023) :

- 65 536 sessions suivies en même temps (vivantes, plus les tables de sessions finies gardées pour la fenêtre
  d'héritage) ; au-delà, ou budget d'état épuisé, une nouvelle session n'est pas suivie
  et elle est comptée (`mqtt_sn.sessions_unfollowed` dans `meta`, « au moins n » dans la vue).
- 32 Mio d'état des sessions (part fixe d'environ 1 Kio par session, puis tables de topics, abonnements, testament,
  accusés en attente) ; refus comptés dans `state_dropped`.
- Messages stockés par session : 10 000 ; au-delà `messages_truncated`, compteurs et agrégats continuent.
- Table de topics : 1 024 identifiants par session (au-delà, non gardés, PUBLISH `unresolved`, compté).
- Abonnements gardés : 256 par session. Accusés en attente : 256 par session.
- Topics agrégés par session et par sens : 1 024, puis un seau « autres topics ».
- Agrégats de découverte : 16 (type, GwId) par flux, puis un seau.
- Champs : extrait de charge et de testament 512 octets, topic 1 024, ClientId 256, nœud 64, GwAdd 64
  (bornes du parseur). Textes nettoyés comme MQTT (contrôles et caractères bidirectionnels ou invisibles
  remplacés par U+FFFD).

### Classification du trafic

Nouveau libellé `mqtt_sn` (`AppProto::MqttSn` ; `mqtt-sn` dans la proposition, mais un libellé stocké ne
contient que `[a-z0-9_]`, comme `non_ip`) pour UDP 1883 et 1884 dans `classify.rs` et la palette de l'UI
(Overview, Connexions). Un flux détecté sur un autre port garde son libellé de port, comme MQTT.

### Tables (migration `1800_mqttsn.sql`, plage 1800-1899)

- `mqttsn_sessions` (une ligne par session, `id` clé primaire, `INSERT ... ON CONFLICT DO NOTHING`) : `first_ts`,
  `last_ts`, `client_ip`, `client_port`, `gateway_ip`, `gateway_port`, `node_id` (hexadécimal, NULL sans
  forwarder), `kind` (`connected`, `partial`, `connectionless`), `client_id`, `clean_session`, `keep_alive`,
  `will_topic`, `will_qos`, `will_retain`, `will_payload_len`, `will_payload` (BLOB, 512 octets), `will_updates`,
  `connack_ts`, `connack_code`, `result` (`accepted`, `rejected`, NULL sans CONNACK), `last_state` (`active`,
  `asleep`, `awake`), `expires_ts` (échéance après le dernier message), `end_kind` (`disconnect`, `gateway`,
  `reconnect` écrits à l'import ; `asleep`, `timeout`, `capture` résolus par l'étape `mqttsn`), `end_ts`, `sleeps`, `sleep_max_s`, `last_sleep_s`,
  `wakeups`, `port_changes`, `inherited_from` (session dont la table a été reprise, ADR-038), `inherited_topics`,
  `pings`, `last_ping_ts`, `flows` (flux UDP traversés), compteurs `datagrams_c2g`,
  `datagrams_g2c`, `bytes_c2g`, `bytes_g2c`, `publish_c2g`, `publish_g2c`, `qos_m1`, `payload_bytes_c2g`,
  `payload_bytes_g2c`, `registered`, `unresolved`, `subscribe_count`, `rejections`, `stored_messages`,
  `messages_truncated`, `malformed`, `protocol_errors`.
- `mqttsn_messages` : `id` (pagination), `session_id`, `seq` (unique avec `session_id`), `ts`, `frame`, `dir`
  (`c` client vers passerelle, `g` passerelle vers client), `mtype` (code), `qos` (-1 à 2), `retain`, `dup`,
  `topic_type` (`normal`, `predefined`, `short`, `name`), `topic_id`, `topic`, `topic_source` (`client`,
  `gateway`, `suback`, `inherited`, `predefined`, `short`, `name`, `unresolved`), `msg_id`, `return_code`,
  `duration` (keep alive d'un CONNECT, veille d'un DISCONNECT), `client_id` (PINGREQ de réveil), `size`,
  `payload_len`, `payload` (BLOB, 512 octets), `ack_state`, `ack_code`, `ack_ns`, `buffered`, `malformed`.
  Stockés : tous les types sauf PINGREQ sans ClientId et PINGRESP.
- `mqttsn_registry` : `session_id`, `topic_id`, `topic`, `source` (`client`, `gateway`, `suback`), `ts`,
  `return_code` ; unique `(session_id, topic_id, ts, source)`. Les entrées héritées ne sont pas réécrites :
  `inherited_from` de la session, table recomposée par la route de détail (source `inherited`).
- `mqttsn_subscriptions` : `session_id`, `seq`, `ts`, `topic_type`, `filter` (nom ou filtre), `topic_id`
  (prédéfini ou court), `qos`, `granted_qos`, `granted_topic_id`, `return_code`, `wildcard`, `unsubscribed_ts`.
- `mqttsn_topic_sessions` (agrégat par session, sens et topic, émis à la fin de la session) : `session_id`, `dir`,
  `tkey` (clé triée de la liste des topics, index `(tkey, first_ts, last_ts)` pour la liste sous plage),
  `topic_type`, `topic_id`, `topic` (résolu, nom court, ou NULL : prédéfini ou non résolu, identifiés par
  `topic_id`), `messages`, `payload_bytes`, `qos_m1`, `qos0`, `qos1`, `qos2`, `retained`, `buffered`,
  `max_payload`, `first_ts`, `last_ts`. Compte tous les PUBLISH, même au-delà de la borne des messages stockés.
- `mqttsn_discovery` (agrégat par flux UDP, émis à sa fin) : `flow_id`, `mtype` (0, 1, 2), `src_ip`, `src_port`,
  `dst_ip`, `dst_port`, `broadcast`, `gw_id` (NULL pour SEARCHGW), `duration` (dernière annonce), `radius`,
  `gw_add` (texte `ip:port` si lisible, sinon hexadécimal), `messages`, `first_ts`, `last_ts`.
- Index (différés pendant l'import, ADR-023) : `mqttsn_sessions (first_ts, id)`, `(first_ts, last_ts)`,
  `(gateway_ip, gateway_port)`, `(client_id, first_ts)`, `(client_ip, node_id)` ; `mqttsn_messages (session_id,
  seq)` unique, `(ts, id) WHERE mtype = 12`, `(topic, ts) WHERE mtype = 12` ; `mqttsn_registry (session_id,
  topic_id)` ; `mqttsn_subscriptions (session_id, seq)`, `(filter)` ; `mqttsn_topic_sessions (topic_type, topic,
  topic_id)`, `(first_ts, last_ts)`, `(session_id)` ; `mqttsn_discovery (src_ip, gw_id)`, `(first_ts, last_ts)`.

### Étape de fin d'import `mqttsn`

Après `indexes`. Résout `end_kind` des sessions émises sans fin explicite (`WHERE end_kind IS NULL`) contre le
dernier horodatage de la capture (voir « Échéance ») ; une seule requête `UPDATE`. Rejouée à l'ouverture si
elle manque (ADR-014) ; une session sans MQTT-SN la marque faite sans rien écrire. La liste des passerelles et
celle des topics restent des regroupements à la lecture (tables petites ou indexées) ; si la mesure de la
phase 2 dépasse 300 ms sur la session volumineuse, cette étape matérialisera aussi `mqttsn_gateways` et
`mqttsn_topics` (à noter dans cette spec). **Fait en phase 2** : la mesure dépassait 300 ms (topics 1,1 s, passerelles
0,5 s) ; l'étape remplit `mqttsn_topics` et `mqttsn_gateways` pour la session entière, lues par les listes sans
plage (sous plage, regroupement à la lecture ; `docs/perf/mqtt-sn.md`).

### API (`netsift-api-messaging`, module `mqtt_sn`)

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/sessions/{id}/mqtt/sn/stats` | `MqttSnStats` : sessions (par `kind`), clients, passerelles (utilisées, annoncées), passerelles publiques, sessions endormies en fin de capture, cycles de veille, réveils, PUBLISH par sens, QoS -1, octets de charge, topics enregistrés, topics, PUBLISH non résolus, refus, découverte (ADVERTISE, SEARCHGW, GWINFO), `unfollowed` (au moins ; session entière même sous plage), compteurs des signalements |
| GET | `/sessions/{id}/mqtt/sn/sessions?q=&kind=&result=&end=&gateway=&gateway_port=&client=&signal=&limit=&cursor=` | `Page<MqttSnSessionInfo>` par début croissant (keyset `(first_ts, id)`) ; `q` cherche dans les adresses, le ClientId et l'identifiant de nœud ; `kind`, `result` (`accepted`, `rejected`, `none`), `end` (une valeur de `end_kind`) ; `client` = clé de `/clients` |
| GET | `/sessions/{id}/mqtt/sn/sessions/{sid}` | `MqttSnSessionDetail` : la session, CONNECT, testament (extrait rendu), CONNACK, cycles de veille (au plus 100 : début, durée annoncée, réveil, messages remis), table des topics, abonnements, 50 topics principaux ; 404 si inconnue |
| GET | `/sessions/{id}/mqtt/sn/sessions/{sid}/messages?type=&limit=&cursor=` | `Page<MqttSnMessageInfo>` : transcription par `seq` croissant (keyset `seq`), extrait rendu |
| GET | `/sessions/{id}/mqtt/sn/clients?q=&limit=&cursor=` | `Page<MqttSnClientInfo>` : sessions regroupées par ClientId (vide ou inconnu : par adresse et nœud) : adresses (au plus 8), nœuds (au plus 4), passerelles (au plus 4), sessions, acceptées / refusées, cycles de veille, PUBLISH par sens, topics publiés, abonnements, première et dernière activité ; keyset `(client_key)` |
| GET | `/sessions/{id}/mqtt/sn/gateways?q=&limit=&cursor=` | `Page<MqttSnGatewayInfo>` : regroupées par (adresse, port) sur les sessions et la découverte : catégorie d'adresse, `public`, GwId annoncés (au plus 4), ADVERTISE (nombre, dernière durée), GWINFO, SEARCHGW reçus, sessions, clients, forwarders, PUBLISH, `mqtt_client` (l'adresse est aussi cliente d'une connexion MQTT), `id_conflict` ; tri par sessions décroissantes (keyset `(sessions, ip, port)`) |
| GET | `/sessions/{id}/mqtt/sn/discovery?gateway=&limit=&cursor=` | `Page<MqttSnDiscoveryInfo>` : agrégats de découverte par début (keyset `(first_ts, flow_id, mtype, gw_id)`) |
| GET | `/sessions/{id}/mqtt/sn/topics?q=&type=&limit=&cursor=` | `Page<MqttSnTopicInfo>` : liste plate par topic (noms résolus et courts, puis identifiants prédéfinis, puis non résolus ; keyset `(topic_type, topic, topic_id)`) : messages par sens, QoS -1, sessions, clients, octets, dernière activité, `in_mqtt_tree` (même nom dans l'arbre MQTT) |
| GET | `/sessions/{id}/mqtt/sn/messages?topic=&topic_type=&topic_id=&dir=&qos=&session=&client=&gateway=&q=&limit=&cursor=` | `Page<MqttSnMessageInfo>` : PUBLISH stockés par horodatage (keyset `(ts, id)`) ; `q` cherche dans le topic et le ClientId |
| GET | `/sessions/{id}/mqtt/sn/signals` | `Vec<MqttSnSignal>` : signalements (ci-dessous), au plus 50 lignes par type |

Valeurs invalides (`kind`, `result`, `end`, `type`, `topic_type`, `dir`, `qos`, `signal`, curseur) : 400
problem+json. `total_estimate` est le compte exact. Charges rendues par la même fonction que MQTT (`MqttPayload` :
texte si lisible, hexadécimal sinon, caractères de contrôle et bidirectionnels échappés).

**Compteur de module** : `MODULES ("mqtt", ...)` ajoute les sessions MQTT-SN et les agrégats de découverte, pour
qu'une capture qui n'a que du MQTT-SN n'estompe pas l'onglet ; sous plage, sessions et agrégats qui chevauchent.

## Signalements (définitions)

Calculés à la lecture, sans liste externe. « Public » = catégorie `Public` de `netsift_geo::AddressCategory`.

| Signalement | Définition | Explication affichée |
|---|---|---|
| `public-gateway` | Passerelle (côté passerelle d'une session, ou émetteur d'ADVERTISE) d'adresse publique | Les messages des capteurs traversent Internet en clair, sans authentification |
| `exposed-gateway` | Passerelle d'adresse non publique avec une session d'un client d'adresse publique | Une passerelle locale est joignable depuis Internet |
| `connectionless` | Au moins un PUBLISH en QoS -1 accepté par une passerelle (session `connectionless`) | Tout hôte qui joint la passerelle peut publier sur les topics prédéfinis, sans connexion |
| `gateway-id-conflict` | Un même GwId annoncé (ADVERTISE, ou GWINFO d'une passerelle) par au moins deux adresses | Passerelle de secours, ou usurpation : les clients peuvent être détournés |
| `wildcard` | Abonnement dont le filtre est `#` ou `+/#` | Un client lit tous les messages de la passerelle |

Une note fixe sous le bandeau du sous-onglet, sans couleur d'alerte : « MQTT-SN 1.2 ne prévoit aucune
authentification. »

## Filtre temporel (ADR-030)

Le manifeste de la vue MQTT déclare déjà `timeRange: true` ; les routes MQTT-SN passent par `ApiRange`.

| Route | Règle |
|---|---|
| `/mqtt/sn/sessions`, `/mqtt/sn/clients` | *chevauche(`first_ts`, `last_ts`)* ; compteurs de la session entière |
| `/mqtt/sn/gateways` | sessions et agrégats de découverte qui *chevauchent* ; compteurs entiers |
| `/mqtt/sn/discovery` | *chevauche(`first_ts`, `last_ts`)* |
| `/mqtt/sn/topics` | lignes de `mqttsn_topic_sessions` qui *chevauchent* ; compteurs de ces lignes entières |
| `/mqtt/sn/messages`, `/mqtt/sn/sessions/{sid}/messages` | *ponctuel(`ts`)* (transcription avec la mention « messages de la plage ») |
| `/mqtt/sn/stats`, `/mqtt/sn/signals` | sessions et agrégats qui *chevauchent* ; `unfollowed` : session entière |
| `/mqtt/sn/sessions/{sid}` | non filtrée : détail par identifiant |

Colonnes de valeurs repliées sous plage : `WholeSessionHeader` / `wholeSessionHeader()`, `WholeSessionLine` sous
un compteur de carte.

## Mise en page

### Dans l'onglet MQTT

- **Sous-onglet** « MQTT-SN » ajouté en dernier au `SegmentedControl` de MQTT (après « Messages » et, avec
  P5.15b, « Chiffré »), avec son compteur (sessions) ; `?tab=sn`. Sous 640 px, il rejoint la liste déroulante
  existante. Si la session n'a aucune connexion MQTT mais des sessions MQTT-SN, l'onglet s'ouvre sur `sn`.
- **Bandeau de chiffres** de l'onglet : une carte « MQTT-SN » s'ajoute (sessions ; indice « n passerelles,
  n en veille »), absente sans MQTT-SN. Grille : 2 colonnes sous `sm`, 3 jusqu'à `xl`, 4 à `xl`, 7 à partir de
  `2xl` (avec la carte de P5.15b) : jamais de ligne de 6 + 1.
- **Carte « Signalements »** : les signalements MQTT-SN s'y ajoutent, libellés préfixés « MQTT-SN : » ; « Voir »
  ouvre `?tab=sn` sur la section concernée avec le filtre en pastille.

### Contenu du sous-onglet « MQTT-SN »

De haut en bas (une colonne sous 768 px) :

1. **Bande de chiffres** du sous-onglet, une ligne de `StatCard` compactes (2 colonnes sous `sm`, 3 jusqu'à
   `lg`, 6 au-delà) : Sessions (indice « n sans connexion »), Clients (indice « n via forwarder »), Passerelles
   (indice « n publiques », ambre s'il y en a), Messages publiés (indice : octets), Topics (indice « n non
   résolus »), Veille (cycles ; indice « n réveils »). Dessous, la note « aucune authentification », et la note
   ambre « au moins n sessions non suivies » s'il y en a.
2. **Sections** : un `SegmentedControl` secondaire, de taille réduite, dans l'en-tête de la `Card` (liste
   déroulante sous 640 px) : Sessions, Clients, Passerelles, Topics, Messages ; `?tab=sn&sn=sessions|clients|
   gateways|topics|messages`. Mêmes sections et mêmes composants que les sous-onglets MQTT, pour les mêmes
   gestes.

### Sessions (section par défaut)

- Filtres : `SearchInput` ; liste « Type » (Toutes, Connectées, Prises en cours, Sans connexion) ; liste
  « Résultat » (Toutes, Acceptées, Refusées, Sans réponse) ; liste « Fin » (Toutes, Déconnectées, En veille,
  Expirées, Fin de capture...) ; pastilles `FilterChip` (passerelle, client, signalement).
- `ExpandableList` paginée (200 lignes) : début (`Timestamp`), client -> passerelle (`Endpoint`, port grisé ;
  badge « via forwarder » et identifiant de nœud en mono tronqué avec infobulle), ClientId (mono,
  `MiddleTruncate`), type (badge « Sans connexion » ambre, « Prise en cours »), résultat (« Acceptée » /
  « Refusée : congestion »), état de fin (« En veille » neutre), PUBLISH envoyés et reçus, cycles de veille,
  durée. Sous `md`, cartes empilées (titre = ClientId, puis client -> passerelle, puis compteurs sur une ligne).
  Sous plage, colonnes de compteurs avec `WholeSessionHeader`.
- Détail déplié, en deux colonnes à partir de `lg`, une sous `lg` :
  - **Connexion** (liste libellé / valeur) : ClientId (copie), Clean Session, keep alive, forwarder (adresse,
    nœud en hexadécimal, rayon), CONNACK (code et libellé, ou « CONNACK non vu ») ;
  - **Testament** : topic, QoS, retain, extrait en Texte / Hexa, mises à jour (WILLTOPICUPD / WILLMSGUPD et
    réponses) ; « Aucun testament » sinon ;
  - **Veille** : une ligne par cycle (« Endormi à 12:00:01 pour 300 s, réveillé à 12:05:01, 2 messages
    remis »), au plus 100, état en fin de session ; « Jamais en veille » sinon ;
  - **Topics enregistrés** : tableau identifiant (mono, aligné à droite), nom (mono, `MiddleTruncate`), source
    (« Client », « Passerelle », « SUBACK », « Session précédente »), résultat ; puis les identifiants utilisés
    sans enregistrement vu (« id 3 : inconnu, enregistré avant la capture ») ;
  - **Abonnements** : topic ou filtre (mono ; « prédéfini n° 20 », « court t1 »), QoS demandée et accordée,
    identifiant attribué, résultat, désabonnement daté ;
  - **Transcription** : bloc à chasse fixe comme MQTT (fond `subtle`, `whitespace-pre-wrap`, coupure des mots
    longs, aucun défilement horizontal), une ligne par message : décalage (`+12,345 s`, heure en infobulle), sens
    en mot (« Client », « Passerelle »), type en gras, puis topic résolu (couleur d'accent) suivi de
    l'identifiant en gris (« id 1 », « prédéfini 20 », « court ») ou « topic inconnu (id 3) » en ambre, QoS
    (« QoS -1 » compris), retain, dup, MsgId, taille, accusé et délai (« PUBACK 3 ms », « refusé : identifiant de
    topic invalide » en rouge), « veille 300 s », « réveil », « remis au réveil ». Une ligne PUBLISH se déplie sur
    son extrait (Texte / Hexa). Pagination « Charger la suite » par 500. Mentions « 10 000 messages stockés, suite
    comptée seulement » et « datagramme illisible ».

### Clients

- `DataTable` (mode `cards` sous `md`) : ClientId (mono ; « inconnu » en italique pour les sessions sans
  CONNECT), adresses (`Endpoint`, « +n »), nœuds, passerelles, sessions (acceptées / refusées), cycles de veille,
  publiés, reçus, topics publiés, abonnements, première et dernière activité, badges des signalements. Clic :
  section Sessions filtrée sur ce client (pastille).

### Passerelles

- `DataTable` (mode `cards` sous `md`) : passerelle (`Endpoint` adresse et port, drapeau), GwId (badges), badges
  « Publique » / « Exposée » / « GwId partagé », annonces (ADVERTISE : nombre et intervalle annoncé), réponses
  GWINFO, recherches reçues, sessions, clients, forwarders, messages, première et dernière activité, lien « Aussi
  client MQTT » (sous-onglet Connexions filtré sur cette adresse) quand la passerelle relaie vers un broker
  capturé. Clic : section Sessions filtrée sur cette passerelle.
- Sous le tableau, liste repliable « Découverte » : les agrégats ADVERTISE / SEARCHGW / GWINFO (émetteur,
  destination ou « diffusion », GwId, nombre, durée ou rayon, adresse annoncée), 50 lignes puis « Charger la
  suite ».

### Topics

- Liste plate (pas d'arbre : les noms MQTT-SN sont peu nombreux par passerelle et une partie n'a pas de nom) :
  `SearchInput`, liste « Type » (Tous, Enregistrés, Courts, Prédéfinis, Non résolus).
- `DataTable` (mode `cards` sous `md`) : topic (mono, `MiddleTruncate` ; « prédéfini n° 20 », « court t1 »,
  « id 3 non résolu » en italique), type (badge), messages du client, messages de la passerelle, QoS -1, sessions,
  clients, octets, dernière activité, lien « Voir dans l'arbre MQTT » si le même nom y figure (la passerelle le
  relaie). Clic : section Messages filtrée sur ce topic.

### Messages

- Comme les Messages MQTT : filtres (`SearchInput`, sens Tous / Publiés par un client / Remis par la
  passerelle, liste QoS avec -1, pastilles topic, session, client, passerelle) ; `ExpandableList` (200 lignes,
  cartes sous `md`) : heure, sens, ClientId, topic (mono, `MiddleTruncate`, identifiant en gris), QoS, badges
  `retain` / `dup` / « remis au réveil », taille, accusé. Détail : extrait Texte / Hexa (vue hexa sur 16
  octets, 8 sous `sm`), accusé, « Voir la session » (section Sessions, ligne dépliée).

### États et largeurs

- États : chargement (squelettes de la taille finale), erreur (Réessayer), session en import ou en échec
  (`SessionGate`), aucune donnée (« Aucun trafic MQTT-SN »), section vide (« Aucune passerelle annoncée »...),
  plage vide (état commun « Rien dans la plage »). Une session antérieure à la migration : sous-onglet « non
  analysé » (ADR-013).
- 375 px : chiffres sur 2 colonnes, sous-onglet et sections en listes déroulantes, toutes les listes en
  cartes, détail en une colonne, hexa sur 8 octets.
- 768 px : tableaux avec colonnes secondaires masquées (nœuds, forwarders, première activité, QoS -1), détail en
  une colonne.
- 1280 px : détail de session en deux colonnes.
- 1920 px : toutes les colonnes.
- Aucun graphique.

## Écarts assumés

- UDP seulement : MQTT-SN sur 802.15.4, ZigBee ou BLE n'est vu que relayé par un forwarder (encapsulation) ou
  par une passerelle sur IP.
- Noms des topics prédéfinis inconnus (configuration des équipements) : affichés par leur numéro.
- Un identifiant enregistré avant le début de la capture reste « non résolu » pour toute la session.
- Un message arrivé après l'échéance d'une session (client silencieux plus longtemps que son keep alive ou sa
  veille annoncés) ouvre une nouvelle session `partial`, même si la passerelle l'a accepté ; la table de topics
  n'est reprise que par un CONNECT sans Clean Session dans la fenêtre d'héritage.
- MQTT-SN 2.0 non décodé (CONNECT compté `UnsupportedProtocol`).
- Messages de découverte non reconnus hors 1883 / 1884.
- Pas d'arbre de topics MQTT-SN : liste plate, avec renvoi vers l'arbre MQTT.
- Compteurs d'une session sous plage : ceux de la session entière.

## Critères d'acceptation

- Fixtures `netsift_fixtures::mqtt_sn` (encodeur `wire`, `mqtt_sn_showcase`, `mqtt_sn_round`, phase 1) :
  1. découverte : ADVERTISE et SEARCHGW en diffusion, GWINFO de la passerelle et GWINFO d'un client avec
     l'adresse de la passerelle ;
  2. capteur endormi : CONNECT avec testament (WILLTOPICREQ ... CONNACK), REGISTER, PUBLISH en QoS 0, 1 et 2
     avec accusés, statut retenu, abonnement joker puis REGISTER de la passerelle et livraison, abonnement à un
     nom court, PINGREQ, deux cycles de veille de 300 s (plus longs que l'expiration UDP de 60 s) avec réveil,
     REGISTER et PUBLISH remis au réveil, puis CONNECT sans Clean Session (retour à l'état actif avant toute
     émission, section 6.14 de la spec), PUBLISH sur un identifiant enregistré avant la veille (hérité), mises
     à jour du testament, DISCONNECT ;
  3. actionneur : identifiant de topic donné par un SUBACK, abonnement à un topic prédéfini, UNSUBSCRIBE ;
  4. deux nœuds derrière un forwarder (EUI-64 et adresse courte), dont un refusé (congestion), veille d'une
     heure ;
  5. publications en QoS -1 (prédéfini et nom court) vers une passerelle d'adresse publique ;
  6. refus : REGACK non pris en charge, PUBACK identifiant invalide, SUBACK congestion ;
  7. passerelle sur le port 10000 (détectée par le CONNECT), veille de 120 s (plus longue que l'expiration UDP)
     et réveil depuis le même port dans un nouveau flux UDP (retenu parce qu'il reprend une session vivante) ;
  8. session prise en cours (PUBLISH sur un identifiant inconnu) ;
  9. second hôte annonçant le même GwId ;
  10. non MQTT-SN : octets quelconques sur 1884, datagramme en forme de SEARCHGW, CONNECT de protocole 2 et
      CONNECT suivi d'un octet sur d'autres ports.
- Tests du parseur (phase 1) : chaque type et chaque forme (snapshot `insta`), longueurs sur 1 et 3 octets,
  tailles fixes exactes, types réservés, règles de CONNECT, PUBLISH, REGISTER, SUBSCRIBE, encapsulation,
  adresses GWINFO, datagrammes coupés, détection stricte, transcription de la vitrine (snapshot), proptest sans
  panique et bornes.
- Fuzz (phase 1) : cible `mqtt_sn` (parseur) ; la phase 2 y ajoute l'analyseur derrière le sélecteur (bit 7 :
  parseur seul ; bit 0 : port 1884 ou 10000).
- Tests de l'analyseur (phase 2, snapshots des enregistrements) : rôles, sessions au-delà de l'expiration UDP,
  réveil depuis un autre port, reprise d'une session par un nouveau flux sur le port 10000, échéances (message
  juste avant et juste après `expires_ts`), fenêtre d'héritage (CONNECT juste avant et juste après 1 h),
  table de topics (REGISTER des deux côtés, SUBACK, session précédente), résolution
  (normal, prédéfini, court, non résolu), accusés fusionnés, découverte, détection (et non-détection) sur chaque
  port, bornes, garde-fou `shard_hash`.
- Test d'équivalence fichier unique / chunks avec 1, 4 et 7 shards sur toutes les tables MQTT-SN
  (`crates/netsift-engine/tests/ingest/mqtt_sn.rs`), une coupure de chunk pendant une veille comprise, étape
  `mqttsn` comprise (mêmes `end_kind` quel que soit le nombre de shards), avec une capture dont un shard reçoit
  beaucoup de trafic après l'échéance d'une session et un autre aucun.
- Tests de l'API : compteurs égaux entre liste, `stats` et module, filtres, validation 400, plage ponctuelle et
  chevauchement, plage couvrant la session identique à sans plage, pages keyset sans doublon ni trou, 404, rendu
  des charges.
- UI (Vitest) : sous-onglet et sections dans l'URL, ouverture sur `sn` sans MQTT, dépliage d'une session
  (veille, topics enregistrés, transcription), topics non résolus et prédéfinis, pastilles, signalements MQTT-SN
  dans la carte commune, mention « Session entière » sous plage.
- `./x.sh shots` : `mqtt-sn` (section Sessions), `mqtt-sn-session` (capteur endormi déplié),
  `mqtt-sn-gateways`, `mqtt-sn-range`, verts à 375, 768, 1280 et 1920 px, en `en` et `fr`, déclarés dans
  `ui/tests/visual/views/mqtt-sn.spec.ts` (fichier à part, sans toucher à celui de MQTT).
- Démonstration : `crates/netsift-cli/src/demo/mqtt_sn.rs`, rang 110 : vitrine puis `mqtt_sn_round` toutes les
  30 s.
- Moins de 300 ms par requête sur une session synthétique volumineuse (100 000 sessions, 1 M de messages
  stockés, 10 000 topics), mesure notée dans `docs/perf/mqtt-sn.md`.

## Décisions

Retenues par l'orchestrateur le 2026-12-02 (les recommandations de la proposition) :

1. **Sous-onglet à sections** plutôt qu'une bascule « MQTT / MQTT-SN » dans l'en-tête : conforme à la décision 8
   de `mqtt.md`, sans changer la vue MQTT existante ; le contrôle secondaire est plus petit et dans la `Card`,
   pour ne pas se confondre avec le premier.
2. **Carte « MQTT-SN » dans le bandeau MQTT** (absente sans MQTT-SN), grille 2 / 3 / 4 / 7 : seule trace de
   MQTT-SN visible depuis les autres sous-onglets.
3. **Topics MQTT-SN en liste à part**, avec renvoi « Voir dans l'arbre MQTT » : une passerelle republie souvent
   les mêmes messages vers un broker capturé (double compte dans l'arbre), les identifiants prédéfinis et non
   résolus n'ont pas de nom, et l'étape `mqtt` reste indépendante de MQTT-SN.
4. **Ports 1883 et 1884** ; les autres ports par le CONNECT strict, ou par la reprise d'une session vivante
   (règle de détection 2). Pas de port 10000 fixe (UDP 10000 sert à d'autres usages) ; une passerelle sur 10000
   dont aucun CONNECT n'est capturé n'est pas vue (écart).
5. **Aucun `Record::Credential`** : MQTT-SN 1.2 ne transporte pas d'identifiants ; pas de lien vers
   Credentials, une note fixe le dit ; MQTT-SN 2.0 (AUTH) serait une tâche à part.
6. **Topics prédéfinis affichés par leur numéro**, sans table « identifiant -> nom » saisie par l'utilisateur
   dans P5.16 (suivi possible avec un réglage par session).
7. **Réveil depuis un autre port** rattaché à la session vivante endormie du même ClientId entre les mêmes
   adresses et vers le même port de passerelle (`port_changes`), comportement normal derrière un NAT ; jamais
   entre adresses différentes (pas de garantie de shard).
8. **Clean Session à 0** : héritage de la table de topics de la session précédente du même client dans la
   fenêtre fixe de 1 h en temps paquet (« Table des topics par session »), sinon identifiants non résolus.
9. **Libellé `mqtt_sn`** pour UDP 1883 et 1884 (nouvelle couleur de la palette), comme `mqtt` pour TCP 1883
   (`mqtt-sn` dans la proposition ; un libellé stocké ne contient que `[a-z0-9_]`, P7.8 aligne la spec sur le
   stockage).
10. **PINGREQ et PINGRESP seulement comptés**, sauf le PINGREQ de réveil (avec ClientId), stocké parce qu'il
    structure la transcription d'un client endormi (comme la décision 3 de MQTT).
11. **ADR-038** (phase 2) : état d'une session qui survit à l'expiration de son flux UDP, en s'appuyant sur
    `shard_hash` (ADR-032), avec échéances et fenêtre d'héritage en temps paquet pour rester indépendant du
    nombre de shards.

## Notes d'implémentation (phase 1)

- Parseur : `crates/netsift-dissect/src/mqtt_sn.rs` (tests `mqtt_sn/tests.rs`, snapshots `mqtt_sn/snapshots/`) ;
  il réutilise `mqtt::Text` et `mqtt::Excerpt` (même rendu des charges en phase 2).
- Fixtures : `crates/netsift-fixtures/src/mqtt_sn.rs` (`wire`, `mqtt_sn_hosts`, scénarios, `mqtt_sn_showcase`,
  `mqtt_sn_round`).
- Fuzz : `fuzz/fuzz_targets/mqtt_sn.rs`, graines `fuzz/examples/gen_corpus/mqtt_sn.rs` (flux de la vitrine sur
  1883, 1884 et 10000, et un message par type écrit à la main).

## Notes d'implémentation (phase 2)

- Analyseur : `crates/netsift-analyze-messaging/src/mqtt_sn/` (`mod.rs` : détection, flux, table des sessions du shard,
  héritage, découverte ; `session.rs` : une session, accusés, veille, bornes ; `tests.rs`). ADR-038.
- Store : migration `1800_mqttsn.sql`, `crates/netsift-store-messaging/src/mqtt_sn.rs` (lignes, étape `mqttsn`) et
  `mqtt_sn/queries.rs` ; compteur de module : tables `mqttsn_sessions` et `mqttsn_discovery` ajoutées au module
  `mqtt` (`MODULE_EXTRAS` de `netsift-api-traffic/src/overview.rs`, `ModuleRows::MqttSn*`).
- API : `crates/netsift-api-messaging/src/mqtt_sn.rs` ; les charges passent par le rendu de `mqtt.rs`.
- UI : `ui/src/views/mqtt/sn/` (sous-onglet, sections, chaînes `mqttSn.i18n.ts` fusionnées dans `views.mqtt.sn`),
  `ui/src/api/mqttSn*.ts` ; captures `ui/tests/visual/views/mqtt-sn.spec.ts`.
- Écarts avec la mise en page :
  - le contrôle des sections est dans l'en-tête de la `Card` de chaque section (même contrôle que les sous-onglets,
    liste déroulante sous 640 px) ;
  - bandeau MQTT : 6 cartes (`xl` : 6 colonnes) tant que P5.15b n'ajoute pas la sienne ;
  - « Voir dans l'arbre MQTT » ouvre les Messages MQTT filtrés sur ce topic (l'arbre n'a pas de sélection par
    URL) ; « Aussi client MQTT » est un badge, sans lien filtré (le filtre d'adresse des connexions MQTT n'existe pas) ;
  - « Voir la session » filtre la liste sur la session (pastille), sans la déplier ;
  - l'indice « n non résolus » de la carte Topics compte les PUBLISH non résolus ;
  - « Voir la session » et l'ajout de chunks : une session vivante au moment de l'ajout n'est pas reprise
    (ADR-040), l'étape `mqttsn` recalcule les fins qu'elle avait résolues ;
  - démonstration : les échanges courts de la vitrine et un capteur endormi pendant la pause de la capture découpée
    (la vitrine dure 12 minutes et changerait la longueur et les chunks de la démo), absents du fichier unique.
