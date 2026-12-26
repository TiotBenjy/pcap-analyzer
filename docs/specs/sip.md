# SIP

Tâche ROADMAP P5.6 (`feat/sip`, vague 5.A). Référence : `docs/reference/private/sip.png` (non publiée).

## Référence

La plateforme d'origine montre un histogramme « SIP Methods Usage » (une barre par méthode, abscisse
étiquetée par l'URI de l'émetteur en diagonale, échelle fractionnaire pour des comptes entiers), puis une
liste de paires source -> destination dont chaque ligne se déplie sur les messages bruts en police à
chasse fixe, en-têtes colorés. L'exemple est un balayage `friendly-scanner` (SIPVicious) : des `OPTIONS`
sans réponse. On reprend les **fonctionnalités** (méthodes, échanges par paire, messages bruts), pas le
graphique, et on ajoute ce que la référence n'a pas : appels et dialogues, enregistrements, user-agents
et scanners, flux RTP, identifiants.

## But

Répondre à « qui téléphone à qui sur ce réseau, avec quel équipement, les appels aboutissent-ils, qui
s'enregistre auprès de quel serveur, et le réseau est-il balayé par un outil d'attaque SIP ? ». SIP
(RFC 3261) signale les appels de la téléphonie IP ; son corps SDP (RFC 4566) annonce les adresses et
ports des flux RTP de la voix, sans qu'il soit besoin de lire l'audio.

## Données

### Parseur `netsift_dissect::sip` (pur, sans I/O, fuzzé)

- Message SIP texte (RFC 3261, section 7) : ligne de requête `<méthode> <URI> SIP/2.0` ou ligne de
  statut `SIP/2.0 <code> <raison>`, en-têtes, ligne vide, corps. Fins de ligne CRLF ou LF seul, lignes
  d'en-tête repliées (continuation par espace ou tabulation) rattachées à l'en-tête précédent, formes
  compactes (section 7.3.3 : `i` Call-ID, `f` From, `t` To, `m` Contact, `v` Via, `c` Content-Type,
  `l` Content-Length, `s` Subject, `k` Supported, `e` Content-Encoding) reconnues. Un contenu dont la
  première ligne n'est ni une requête ni un statut SIP n'est pas un message SIP (`None`).
- Bornes : 16 Kio lus par message (`MAX_PARSE`), 64 en-têtes au plus (au-delà, les suivants sont
  ignorés et le message est marqué `headers_truncated`), chaque champ extrait coupé à 512 octets
  (`MAX_FIELD`) sur une frontière de caractère, Call-ID à 256 octets, message brut conservé sur 4 096
  octets (`MAX_RAW`) : UTF-8 avec remplacement, fins de ligne en LF, caractères de contrôle autres que
  tabulation et LF, et caractères de mise en forme bidirectionnelle ou invisibles (U+200B à U+200F,
  U+202A à U+202E, U+2066 à U+2069, U+FEFF), remplacés par U+FFFD. Jamais interprété : l'UI l'affiche
  comme texte.
- Secrets masqués dans le brut, **avant stockage** (`redact_auth`) : dans la tête du message, la valeur
  des en-têtes `Authorization`, `Proxy-Authorization`, `WWW-Authenticate`, `Proxy-Authenticate` et
  `Authentication-Info`, lignes repliées comprises (rejointes à leur en-tête), est réécrite. Schéma
  `Digest` : `username`, `realm`, `uri`, `algorithm`, `qop`, `stale` et `domain` restent lisibles, toute
  autre valeur (`response`, `nonce`, `cnonce`, `opaque`, `nc`...) devient `<masked>`. `Basic`, schéma
  inconnu et `Authentication-Info` : toute la valeur devient `<masked>`. Une valeur non citée s'arrête
  à la première virgule ou espace. Message malformé (P7.1) : un paramètre dont la clé n'est pas un
  `token` (`response "abc", nonce=...` se lit comme une seule clé) devient `<masked>` en entier ; un
  paramètre gardé dont le guillemet n'est jamais fermé, ou dont la valeur non citée contient `=` ou `"`
  (elle a avalé les paramètres suivants), devient `clé=<masked>` et n'est pas extrait non plus. Un retour chariot isolé devient U+FFFD (jamais une fin de ligne,
  comme pour le parseur) : un en-tête d'authentification ne peut pas passer pour du corps. Ni le stockage, ni l'API, ni
  l'UI (affichage et copie) ne voient donc ces secrets ; les `Debug` des types qui portent le brut ne
  l'impriment jamais.
- Champs extraits : méthode ou code et raison, URI de requête, Call-ID, From et To (nom affiché, URI,
  `tag`), CSeq (numéro et méthode), `User-Agent`, `Server`, `Contact` (URI), premier `Via` (transport et
  émetteur), `Expires`, `Content-Type`, `Content-Length`, `Reason`, royaume du défi
  (`WWW-Authenticate` / `Proxy-Authenticate`), et l'en-tête `Authorization` / `Proxy-Authorization` de
  schéma `Digest` (RFC 3261 section 22, RFC 2617) : `username`, `realm`, `uri`, `algorithm`, `qop`.
- Découpage TCP (`message_len`) : fin des en-têtes puis `Content-Length` (absent = 0, section 18.3) ;
  au-delà de 64 Kio (`MAX_MESSAGE`) le message est refusé. Les battements de maintien CRLF
  (RFC 5626, section 4.4.1) entre deux messages sont sautés.
- SDP (`Content-Type: application/sdp`, corps borné à 8 Kio) : seules les lignes utiles sont lues,
  `c=` de session et de média (`IN IP4` / `IN IP6`, adresse ; une adresse multicast avec TTL garde
  l'adresse), `m=` (type de média, port, protocole, formats), `a=rtpmap:` (nom des codecs),
  `a=sendrecv` / `sendonly` / `recvonly` / `inactive`. Au plus 8 médias par corps SDP et 16 codecs
  par média (et 16 médias distincts par dialogue, `MAX_DIALOG_MEDIA`). Un
  port 0 (média refusé) est conservé mais jamais joint aux flux.

### Analyseur `sip` (`crates/netsift-analyze-messaging/src/sip/`)

- UDP : tout datagramme dont le port source **ou** destination est 5060 et qui est un message SIP
  (un datagramme = un message, section 18.1.1 ; le corps est coupé à `Content-Length`). Un datagramme
  qui n'est pas du SIP n'est pas enregistré (balayage de port brut : vue Connexions). Hors 5060, sur un flux
  dont aucun port n'est connu, un datagramme est retenu s'il est un message SIP complet et strict
  (`sip::parse_strict` : méthode connue, Via `SIP/2.0/`, CSeq cohérent, Call-ID, From, To ; ADR-056).
- TCP hors 5060 : connexion dont aucun port n'est connu, reconnue sur un premier message SIP complet et
  strict, puis traitée comme sur 5060 (segments lus avant la décision rejoués).
- TCP 5060 (l'un ou l'autre côté) : flux réassemblé découpé par `message_len`, tampon borné à 128 Kio
  par sens (un message de 64 Kio au plus et la suite) ; une livraison plus grande est lue par morceaux,
  les messages complets étant découpés après chaque morceau. Un sens est abandonné après un trou
  (`gap_before`), un contenu non SIP ou un message trop grand. SIP sur TLS (5061) n'est pas déchiffré : la session apparaît dans la vue TLS.
- SIP sur WebSocket (RFC 7118, P7.11) : voir « SIP sur WebSocket » plus bas ; transport `ws`.
- Un enregistrement par message (`MessagingRecord::Sip`), sans état partagé entre flux.
- Scanners : un `User-Agent` (ou `Server`) contenant le nom d'un outil de balayage SIP connu marque le
  message (`scanner`, nom canonique de l'outil) : `friendly-scanner`, `sipvicious` et `sipvicious_*`
  (SIPVicious), `sipsak`, `sipcli`, `sip-scan` / `sipscan`, `smap`, `iWar`, `sundayddr`,
  `VaxSIPUserAgent`. Indice, pas preuve : l'en-tête est déclaratif (un outil peut le changer, un
  logiciel légitime pourrait le reprendre) ; l'UI le dit.
- Identifiants : chaque requête portant `Authorization` ou `Proxy-Authorization: Digest` émet un
  `MessagingRecord::Credential` de type `sip-digest`, état `metadata-only` : identifiant (`username`), domaine
  (`realm`), détails `method`, `uri`, `algorithm`, `qop`, `header`. Masqués par défaut comme tous les
  identifiants (vue Credentials). Au plus 128 par flux (`credentials::MAX_PER_FLOW`).
  La ligne de récupération hors ligne n'est **pas** produite par cette tâche (voir « Écarts »).
  `Authorization` ou `Proxy-Authorization: Bearer` (P7.11) émet un identifiant `sip-bearer` : voir
  « Authentification OAuth 2.0 » plus bas.

### SIP sur WebSocket (P7.11, ADR-067)

- L'analyseur `sip` reconnaît lui-même l'ouverture WebSocket, comme `mqtt` (ADR-044), **sur tout port** :
  une connexion TCP dont les données du client commencent par `GET ` (sans trou avant) est lue comme une
  requête HTTP/1.1 `Upgrade: websocket` (`netsift_dissect::websocket`). C'est du SIP quand la requête
  propose le sous-protocole `sip` (`Sec-WebSocket-Protocol`) et que la réponse `101` le choisit, ou n'en
  choisit aucun (certains serveurs l'omettent). Une autre application WebSocket (sous-protocole autre,
  réponse non 101) est abandonnée sans rien produire.
- Chaque message WebSocket, texte ou binaire, est un message SIP (RFC 7118 section 5.2), lu comme un
  datagramme (`sip::parse`) et enregistré avec le transport `ws` : mêmes champs, mêmes masquages, mêmes
  identifiants. Trames décodées au fil de l'eau : masquage des trames du client, messages fragmentés, trames
  de contrôle entre deux fragments. Un message de plus de 64 Kio (`MAX_MESSAGE`) est sauté, de même qu'un
  message compressé (`permessage-deflate` n'est pas décompressé). Une trame invalide arrête le sens.
- Trou de réassemblage : le sens abandonne son message partiel et cherche la frontière de la trame suivante
  dans ses 64 segments suivants (`websocket::resync_offset`) ; un nouveau décodeur repart de là.
- Mémoire (ADR-023) : têtes, octets du client envoyés avant la réponse (64 Kio au plus) et messages partiels
  des connexions d'un shard sont comptés sur `SipConfig::max_ws_bytes` (32 Mio pour l'import, partagés entre
  shards, 1 Mio au moins par shard) ; au-delà, une nouvelle connexion n'est pas suivie et un message en cours
  est sauté.
- WSS (WebSocket sur TLS, habituellement 7443) et SIP sur TLS (5061) ne sont pas déchiffrés : `/sip/stats`
  compte les sessions TLS vers ces deux ports (`encrypted_sessions`, lu dans `tls_sessions` par l'index
  partiel `tls_sessions_sip` de la migration 4200, ADR-053) et la
  vue le signale en une ligne ; rien n'est inventé sur leur contenu.

### Authentification OAuth 2.0 / OIDC (RFC 8898, P7.11, ADR-067)

- Défi : `WWW-Authenticate` / `Proxy-Authenticate: Bearer` lu dans chaque réponse (`realm`, `scope`,
  `authz_server`, `error`) ; les schémas de tous les défis d'une réponse sont gardés (`challenge_schemes`,
  minuscules, triés, 4 au plus). Ces paramètres ne sont pas secrets : ils restent lisibles dans le brut
  (avec `error_description` et `error_uri`), tout autre paramètre d'un défi `Bearer` devient `<masked>`.
- Jeton : `Authorization` / `Proxy-Authorization: Bearer <jeton>` (valeur d'en-tête lue jusqu'à 8 Kio,
  `MAX_BEARER`, au lieu de 512 octets pour les autres en-têtes ; un jeton plus long est marqué coupé). Le
  jeton est un **secret** : il devient `Bearer <masked>` dans le brut avant stockage, n'est jamais dans
  `sip_messages` ni `sip_dialogs`, et n'est gardé que comme secret de l'identifiant `sip-bearer` (masqué par
  défaut, ADR-057), coupé à 512 caractères comme les jetons OAuth de HTTP (P7.5).
  Défense en profondeur (`jwt::mask_tokens`) : toute autre copie du jeton dans le brut (corps, URI avec
  `access_token=`, en-tête maison comme `X-Auth-Token`, même coupée en fin de texte à partir de 16 octets) et
  tout JWT compact (`eyJ` suivi d'au moins 8 caractères base64url, d'un point et de la suite) deviennent aussi
  `<masked>`. Une requête qui porte à la fois `Digest` et `Bearer` donne les deux identifiants.
- JWT (`netsift_analyze_core::credential::jwt`) : en-tête et charge utile décodés (base64url, 6 Kio au plus
  par partie, profondeur JSON 1, `aud` lu aussi dans les éléments d'un tableau de premier niveau, jamais dans
  un objet imbriqué) pour en garder les revendications non secrètes : `iss`, `aud` (8 au plus),
  `azp`, `sub`, `preferred_username`, `scope` (ou `scp`), `exp`, `iat`, `typ` (charge utile, sinon en-tête),
  `alg` ; chaque valeur coupée à 256 caractères, caractères de contrôle remplacés. La signature n'est ni
  gardée à part ni vérifiée : l'UI dit que les revendications ne sont pas vérifiées. Jeton opaque : longueur
  et forme seulement.
- Fournisseur : hôte de `authz_server` d'un défi, sinon de l'`iss` du jeton (`url_host` : `http` ou `https`,
  minuscules, sans port ni identifiant).
- Identifiant `sip-bearer` (une requête qui porte un jeton) : état `plaintext`, identifiant
  `preferred_username`, sinon `sub` (non vérifiés), domaine = fournisseur, détails `method`, `header`,
  `token_format` (`jwt` / `opaque`), `token_length`, `token_cut`, `iss`, `azp`, `sub`, `scope`, `typ`, `alg`,
  `aud`, `iat` et `exp` (UTC, `AAAA-MM-JJTHH:MM:SSZ`).
- Digest inchangé (métadonnées seulement).
- Échanges avec le fournisseur (lus à la demande par `/sip/dialogs`, requête SQL entre groupes, ADR-053) :
  transactions HTTP en clair dont `Host` est le fournisseur (avec ou sans port) et sessions TLS dont le nom de
  serveur (SNI) est le fournisseur, d'une heure avant le début du dialogue à une minute après sa fin, au plus
  8 de chaque, celles du client du dialogue d'abord, puis par heure. Le chemin nomme le point d'entrée OIDC
  quand il est reconnu : chemins Keycloak `/realms/<realm>/protocol/openid-connect/{token,auth,certs,userinfo,
  logout,token/introspect}`, `/.well-known/openid-configuration`, chemins `/oauth2/.../token|authorize`. Seul
  ce qui est observé est montré : rien n'est déduit pour un fournisseur dont aucun échange n'est capturé.
- Rien d'offensif : pas d'export de cassage, pas de rejeu, pas de vérification de signature auprès d'un tiers.

### RTP compté exactement (P7.11, ADR-067)

- L'analyseur `sip` découpe les paquets RTP de chaque flux UDP en **séquences** (`sip_rtp_runs`) : une
  source (SSRC) sans silence de plus de 5 s. Un datagramme est pris pour du RTP (RFC 3550 section 5.1)
  quand ses deux ports sont 1024 ou plus et aucun n'est un port SIP, qu'il contient l'en-tête fixe et sa
  liste CSRC, en version 2, et que son type de charge n'est pas celui de RTCP (72 à 76). Une séquence est
  confirmée par un second paquet de la même SSRC dont le numéro suit le précédent de 1 à 100 (modulo
  2^16) : seules les séquences confirmées sont écrites. L'audio n'est jamais lu (en-tête de 12 octets).
- Bornes (ADR-023) : 131 072 flux suivis pour l'import, partagés entre shards (1 024 au moins par shard),
  4 SSRC par flux (au-delà, la plus ancienne séquence est close). Une séquence ne dépend que des paquets de
  son flux, vus dans l'ordre par un seul shard : même résultat quels que soient le nombre de shards et le
  découpage en chunks.
- Étape `sip` (version 4) : chaque séquence d'un flux joint à un média est donnée au média de ce même
  flux dont la fenêtre `[annonce, fin du dialogue + 10 s]` la chevauche et dont l'annonce est la plus
  récente avant son début (sinon la plus ancienne). `sip_media` reçoit `rtp_streams`, `rtp_packets` et
  `rtp_bytes` (octets sur le fil) ; `NULL` quand ses flux n'ont aucune séquence (pas du RTP, flux non suivi,
  session importée avant P7.11) : les compteurs du flux entier restent alors la référence.

### Tables (migration `1300_sip.sql`, plage réservée 1300-1399)

- `sip_messages` : un enregistrement par message (`ts`, extrémités, `transport` `udp` / `tcp`,
  `flow_id`, `kind` `request` / `response`, `method` (méthode de la requête, ou méthode du CSeq pour une
  réponse), `status`, `reason`, `request_uri`, `call_id`, `from_name`, `from_uri`, `from_tag`,
  `to_name`, `to_uri`, `to_tag`, `cseq`, `user_agent`, `server`, `software` (`User-Agent`, sinon
  `Server`), `scanner`, `contact`, `via`, `expires`, `content_type`, `auth_user`, `auth_realm`,
  `challenge_realm`, `media` (JSON des médias SDP), `size`, `raw`, `raw_truncated`).
- `sip_dialogs` (étape de fin d'import `sip`) : un enregistrement par Call-ID. Les messages d'un même
  Call-ID passent par des flux et donc des shards différents (requête et réponse UDP sur des ports
  distincts, re-INVITE, BYE de l'autre côté) : le regroupement se fait après l'import, sur la table
  complète, en un parcours par l'index `(call_id, ts)` avec un départage total (`ts`, adresse et port
  source, CSeq, type, brut) : le résultat ne dépend ni de l'ordre d'arrivée ni du nombre de shards.
  Colonnes : `call_id`, `method` (`INVITE` si le dialogue en a un, sinon la méthode de la première
  requête), `first_ts`, `last_ts`, client et serveur (émetteur et destinataire de la première requête),
  `from_uri`, `from_name`, `to_uri`, `to_name`, `user_agent` (première valeur côté client),
  `server_agent` (première valeur côté serveur), `requests`, `responses`, `invite_ts`, `ringing_ts`
  (premier 180 / 183), `answer_ts` (premier 2xx à un INVITE), `bye_ts`, `cancelled` (CANCEL vu),
  `final_status` (INVITE : le premier 2xx, sinon la dernière réponse finale ; autres méthodes : la
  dernière réponse finale), `state`, `duration_ns`, `auth_user`, `challenged` (401 / 407 vu), `scanner`,
  `media_count`.
- `state` :
  - INVITE : `completed` (2xx puis BYE ; durée = BYE - 2xx), `answered` (2xx sans BYE ; durée = dernier
    message - 2xx, signalée « en cours ou fin non vue »), `cancelled` (CANCEL ou 487), `rejected`
    (réponse finale >= 300, y compris un 401 / 407 resté sans suite), `no-answer` (aucune réponse
    finale) ;
  - autres méthodes (REGISTER, OPTIONS, MESSAGE...) : `ok` (dernière réponse finale 2xx), `rejected`
    (>= 300), `no-answer`.
- `sip_media` (même étape) : un enregistrement par (dialogue, type de média, adresse, port) annoncé
  dans un SDP du dialogue : protocole, codecs, direction, émetteur de l'offre et heure de la première
  annonce, puis les flux UDP dont une extrémité est cette adresse et ce port et qui chevauchent
  `[première annonce, fin du dialogue + 10 s]`, quel que soit leur début : un appel vu en cours de route
  (capture en tampon tournant commencée pendant l'appel) n'a comme premier SDP qu'un re-INVITE de
  rafraîchissement (RFC 4028), bien après le début de son RTP, et garde son flux. Résultat : nombre de
  flux, paquets, octets, premier flux (celui qui a commencé le premier). Aucune lecture du contenu RTP.
  Jointure linéaire en nombre de flux : extrémités distinctes dans une table temporaire, flux en
  destination par l'index `flows_service`, flux en source par un seul parcours de `flows` (une
  passerelle média peut émettre des centaines de milliers de flux d'une même adresse), puis un
  parcours des candidats et des médias groupés par extrémité, chaque média étant résolu par recherches
  dichotomiques et sommes préfixes : le coût ne dépend pas du nombre d'appels qui réutilisent un même
  port.
- Index (différés pendant l'import, ADR-023, sauf ceux des tables remplies par l'étape) :
  `(ts)` pour la liste, `(call_id, ts)` pour l'étape et le filtre de dialogue, `(kind, method, ts)` et
  `(status, reason, ts)` pour les compteurs et filtres, `(software, scanner, ts)` pour les user-agents,
  `(scanner, src_ip, dst_ip, method, ts)` pour les scanners, `(src_ip, ts)` pour le filtre d'émetteur ;
  `sip_dialogs (first_ts, last_ts, method, state, duration_ns)` (ordre de la liste, chevauchement et
  compteurs sous plage, couvrant), `(method, first_ts)` (liste d'un type), `(method, state, duration_ns)`
  (compteurs sans plage, couvrant) ; `sip_media (dialog_id, ...)` (contrainte d'unicité).
- `sip_bucket_methods`, `sip_bucket_statuses`, `sip_bucket_agents`, `sip_bucket_scanners` (même étape, version 2,
  P6.5, `2502_messaging_sip.sql`) : messages comptés par minute, heure et jour (`width` en secondes, `bucket`)
  pour `/sip/stats` : une plage est lue en jours entiers, puis en heures et minutes entières de ses côtés, et le
  reste (moins d'une minute de chaque côté, messages d'avant 1970) dans `sip_messages`. Version 3 (P7.8,
  `3903_protocol_followups_sip.sql`) : chaque ligne de `sip_bucket_statuses` garde la raison de la dernière
  réponse du seau qui en a une et son temps (`reason_ts`) ; la raison d'un code est celle de la ligne la plus
  récente. Choix de la dernière raison plutôt que la plus fréquente : elle se compose exactement sur les seaux
  sans y garder un compte par raison (un serveur hostile peut envoyer autant de raisons que de réponses), et
  dit ce que la capture a montré en dernier ; la plus petite (avant P7.8) affichait `Busy` pour un serveur qui
  répond `Busy Here` dès qu'un autre répondait `Busy`.

### Ajouts de la migration `4200_sip_oauth.sql` (P7.11, plage 4200-4299)

- `sip_messages` : `auth_scheme` (schéma de l'autorisation, minuscules), `challenge_schemes` (schémas des
  défis, séparés par des virgules), `bearer` (JSON : en-tête, `jwt`, longueur, coupe, revendications ; jamais
  le jeton), `bearer_challenge` (JSON des paramètres du défi), `provider`.
- `sip_dialogs` : `auth_scheme` (`bearer`, sinon `digest`, sinon un autre schéma de ses requêtes ; une
  session antérieure, sans schéma, prend `digest` d'après son identifiant Digest), `auth_provider`,
  `auth_info` (JSON : premier jeton, premier défi `Bearer` ou le dernier qui porte une erreur, schémas des
  défis).
- `sip_rtp_runs` (`flow_id`, `ssrc`, `payload_type`, `first_ts`, `last_ts`, `packets`, `bytes`, index
  `(flow_id, first_ts)`) et `sip_media.rtp_streams`, `rtp_packets`, `rtp_bytes`.
- Une session antérieure reçoit ces colonnes vides à sa première ouverture, puis l'étape `sip` (version 4)
  rejouée : schéma `digest` des dialogues retrouvé, compteurs RTP exacts inconnus (`NULL`).

### API (`crates/netsift-api-messaging/src/sip.rs`)

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/sessions/{id}/sip/stats` | `SipStats` : `messages`, `requests`, `responses`, `dialogs`, `calls` et leur répartition par état, `registrations`, `scanner_messages`, `senders`, top 10 des méthodes (requêtes), des codes de réponse (avec la raison de leur dernière réponse qui en a une, à égalité de temps la plus grande ; P7.8), des user-agents (avec `scanner`) |
| GET | `/sessions/{id}/sip/dialogs?type=call\|register\|other&state=&q=&limit=&cursor=` | `Page<SipDialogInfo>` : dialogues par début croissant (keyset `(first_ts, id)`), avec leurs médias (au plus 8, une requête pour la page) ; `q` cherche dans le Call-ID, From, To, user-agent, identifiant |
| GET | `/sessions/{id}/sip/messages?kind=&method=&call_id=&src=&scanner=&q=&limit=&cursor=` | `Page<SipMessageInfo>` : messages par horodatage croissant (keyset `(ts, id)`), message brut compris ; `q` cherche dans le Call-ID, From, To, URI de requête et user-agent |
| GET | `/sessions/{id}/sip/scanners` | `Vec<SipScannerInfo>` : émetteurs marqués scanner (outil, adresse, messages, méthodes distinctes, cibles distinctes, première et dernière activité), au plus 50 |

P7.11 : `SipStats.encrypted_sessions` ; `SipMessageInfo` : `transport` `ws`, `auth_scheme`,
`challenge_schemes`, `bearer` (`SipBearerTokenInfo` : en-tête, `jwt`, longueur, coupe, revendications
`SipTokenClaimsInfo`, horodatages en µs), `bearer_challenge`, `provider` ; `SipDialogInfo.auth`
(`SipDialogAuth` : `scheme`, `provider`, `token`, `challenge`, `challenge_schemes`, `provider_links`,
`SipProviderLinkInfo` : `http` ou `tls`, heure, flux, client, serveur et port, même client, méthode, chemin,
statut, point d'entrée OIDC, SNI) ; `SipMediaInfo.rtp_streams`, `rtp_packets`, `rtp_bytes`. Aucune route ne
renvoie un jeton : seul le détail de l'identifiant (vue Credentials) sert le secret.

Valeurs invalides (`type`, `state`, `kind`, `src`, `scanner`, curseur) : 400 problem+json.
`total_estimate` est le compte exact des lignes filtrées.

### Compteur de module

`MODULES` : `("sip", "sip_messages")` ; sous plage, `ModuleRows::Sip` = messages dont `ts` est dans la
plage (`scope: "range"`).

## Filtre temporel (ADR-030)

Le manifeste de la vue (`ui/src/views/<vue>/<id>.view.ts`) déclare `timeRange: true` dès sa création ; ses routes passent par `ApiRange` et la
normalisation commune.

| Route | Règle |
|---|---|
| `/sip/messages` | *ponctuel(`ts`)* |
| `/sip/stats` | messages, méthodes, codes, user-agents, émetteurs sur les messages *ponctuel(`ts`)* ; `dialogs`, `calls`, états et `registrations` = dialogues qui *chevauchent(`first_ts`, `last_ts`)* |
| `/sip/dialogs` | dialogues qui *chevauchent(`first_ts`, `last_ts`)* ; compteurs de messages, état et durée **de la session** |
| `/sip/scanners` | messages *ponctuel(`ts`)* regroupés par émetteur |

Un dialogue est un élément replié : il est compté en entier s'il chevauche la plage, avec la mention
« session entière » sous l'en-tête de la colonne Messages (composant commun d'en-tête de colonne
repliée) et dans la carte mobile. Ses messages, eux, suivent la plage (bouton « Voir les messages »).

## Mise en page

Ordre des blocs (une colonne sous 768 px) :

1. En-tête : titre « SIP », sous-titre (nom de session), compteur de messages.
2. Bandeau de chiffres (`StatCard`, 2 colonnes sous `sm`, 3 jusqu'à `xl`, 6 au-delà) : Messages,
   Appels (indice « aboutis / échoués »), Durée cumulée des appels terminés, Enregistrements,
   User-agents, Messages de scanners.
3. Trois cartes de classement (`BarList`, grille auto-fit de 320 px minimum) : « Méthodes » (requêtes
   par méthode, à la place de l'histogramme de la référence), « Réponses » (codes avec leur raison
   standard), « User-agents » (mention « scanner » sur les outils). Un clic sur une méthode ou un
   user-agent filtre la liste des messages (pastille retirable).
4. Carte « Scanners » (absente sans scanner) : phrase d'explication (outil de balayage SIP, recherche
   d'extensions et de mots de passe faibles ; en-tête déclaratif), puis une ligne par émetteur : outil,
   `Endpoint`, messages, méthodes, cibles, première et dernière activité, bouton « Voir les messages ».
5. Carte « Appels et dialogues » : bande `filters` avec `SearchInput` et contrôle segmenté (Appels,
   Enregistrements, Autres ; liste déroulante sous 640 px). Liste dépliable paginée (rangées : début,
   From -> To, état en badge, statut final, durée, messages ; cartes empilées sous `md`). Détail :
   Call-ID (copie), client et serveur (`Endpoint`), étapes datées (INVITE, sonnerie, réponse, BYE ou
   CANCEL), user-agents des deux côtés, identifiant d'authentification, flux RTP associés (média,
   `Endpoint` adresse et port, codecs, direction, flux, paquets, octets ; « aucun flux observé » sinon),
   bouton « Voir les messages » (filtre la liste des messages sur le Call-ID et y fait défiler).
   Les enregistrements montrent l'AOR (To), le contact, le serveur, l'identifiant et le résultat.
   P7.11 : authentification (aucune, Digest, Bearer ou le schéma envoyé, avec les schémas demandés par les
   défis), fournisseur, jeton Bearer (en-tête, JWT ou opaque, longueur ; revendications sous la mention « non
   vérifiées » : émetteur, audience, client, utilisateur, sujet, portée, algorithme, émission, expiration),
   défi Bearer (domaine, portée, serveur d'autorisation, erreur et sa description), listes imbriquées marquées
   d'un filet à gauche ; l'identifiant d'authentification d'un dialogue Bearer porte « (non vérifié) ». Puis
   « Échanges avec le fournisseur » (HTTP ou TLS, point d'entrée OIDC, requête ou nom de serveur, statut HTTP
   dans son propre élément jamais tronqué, `Endpoint` du serveur, client s'il n'est pas celui du dialogue,
   flux, heure). Média d'un appel : compteurs exacts de ses séquences RTP (une par SSRC ; en français
   « séquences », « flux » étant réservé aux flux réseau) quand ils sont connus (séquences, paquets, octets),
   avec « flux partagé avec d'autres appels : N paquets en tout » quand le flux en porte davantage.
6. Carte « Messages » : bande `filters` avec `SearchInput`, contrôle segmenté (Tous, Requêtes,
   Réponses), pastilles des filtres actifs (méthode, Call-ID, émetteur, user-agent, scanners). Liste
   paginée (`ExpandableList`, 200 lignes par page) : heure, badge (méthode, ou code et méthode du CSeq),
   source -> destination (`Endpoint`, port grisé), transport, Call-ID tronqué. Détail : message brut dans
   un bloc à chasse fixe défilable à l'intérieur, texte React échappé, bouton de copie, mention
   « tronqué à 4 096 octets » le cas échéant ; P7.11 : schéma, schémas des défis, fournisseur, jeton (sans
   sa valeur) et défi Bearer du message.
   Sous le bandeau de chiffres (P7.11) : une ligne discrète quand des sessions TLS visent les ports 5061 ou
   7443 (« 1 session TLS vers un port SIP (5061, 7443) : SIP chiffré, non analysé », pluriel géré).

États : chargement (squelettes), erreur (réessayer), session en import ou en échec (`SessionGate`),
aucune donnée SIP (« Aucun message SIP »), plage vide (« Rien dans la plage » avec « Effacer la plage »),
dialogues en attente (P7.7) : tant que l'étape `sip` n'a pas tourné (session servie en lecture seule avant ses
étapes, étape en échec), `/sip/stats` renvoie `dialogs_pending: true`, les chiffres Appels, Durée et
Enregistrements affichent « En attente » et la carte « Appels et dialogues » l'explique au lieu d'une liste vide ;
les messages restent listés.

## Améliorations par rapport à la référence

- Histogramme illisible remplacé par trois classements `BarList` (méthodes, réponses, user-agents).
- Appels reconstitués par Call-ID avec état, statut final et durée ; enregistrements ; flux RTP
  associés d'après le SDP ; scanners expliqués ; identifiants Digest dans Credentials.
- En-têtes non colorés, message brut en texte simple ; source et destination en `Endpoint`.
- Bouton flottant « To Details » supprimé.

## Écarts assumés

- Identifiants Digest en `metadata-only` : identifiant, domaine et URI, sans ligne de récupération hors
  ligne. À décider avec l'utilisateur dans une tâche à part (suivi).
- Pas de graphe d'échanges (« ladder diagram ») : les étapes datées du dialogue en tiennent lieu.
- SIP sur TLS (5061) et WSS non déchiffrés (seulement comptés) ; SIP sur WebSocket en clair analysé sur tout
  port (P7.11) ; SIP sur un port autre que 5060 reconnu seulement si aucun port du flux n'est connu
  (ADR-056).
- Revendications d'un JWT non vérifiées (signature ni gardée ni contrôlée) ; échanges avec le fournisseur
  rapprochés par nom d'hôte et fenêtre de temps, sans preuve que le jeton vient de cet échange.
- Pas de lecture ni d'export audio du RTP (hors périmètre, ROADMAP).
- Les flux RTP joints restent comptés en entier dans `packets` / `bytes` : un flux UDP qui porte plusieurs
  appels (même adresse et même port réutilisés en moins de 60 s, délai d'expiration des flux UDP) est
  rattaché à chacun avec tous ses paquets. Depuis P7.11, `rtp_packets` / `rtp_bytes` donnent à chaque appel
  ses seules séquences RTP ; ils manquent pour un flux qui n'est pas du RTP, au-delà des bornes, ou dans une
  session importée avant.
- Mots de passe dans les URI SIP (`sip:user:password@host`, RFC 3261 section 19.1.1) : masqués
  (`<masked>`) dans la ligne de requête et les en-têtes du brut, et dans l'URI de requête, From, To,
  Contact et l'`uri` du Digest extraits, avant toute coupe à `MAX_FIELD`. Texte coupé (P7.1) : quand le
  brut s'arrête à `MAX_RAW` ou que la tête n'a pas de ligne vide (datagramme coupé), et quand une valeur
  d'en-tête atteint sa borne ou est la dernière d'une tête coupée, une URI qui va jusqu'à la fin du texte
  sans son `@` est masquée à partir de son premier `:` (un `hôte:port` en fin de texte coupé perd donc son
  port, jamais un mot de passe n'apparaît).

## Critères d'acceptation

- Fixtures synthétiques `netsift_fixtures::sip` : appel complet (INVITE, 100, 180, 200 avec SDP, ACK,
  RTP dans les deux sens, BYE, 200), appel rejeté (486), appel annulé (CANCEL, 487), REGISTER avec défi
  401 puis Digest et 200, balayage `friendly-scanner` (OPTIONS sans réponse vers plusieurs adresses),
  appel sur TCP (messages coupés entre segments et deux messages dans un segment), message aux en-têtes
  surdimensionnés.
- Tests du parseur : requêtes, réponses, formes compactes, lignes repliées, LF seul, SDP, Digest,
  découpage TCP, malformés (binaire, première ligne invalide, `Content-Length` invalide), bornes.
- Tests de l'analyseur (snapshot `insta`), du store (étape `sip` : états, durées, médias joints) et
  test d'équivalence fichier unique / chunks avec 1, 4 et 7 shards sur les tables SIP.
- Tests d'API : compteurs égaux entre liste, `stats` et module, filtres, validation, plage ponctuelle
  et chevauchement, plage couvrant la session identique à sans plage, pages keyset sans doublon ni
  trou, snapshot `insta`.
- UI (Vitest) : rendu des blocs, segmenté des dialogues, dépliage d'un appel avec ses flux RTP, message
  brut échappé, pastilles de filtre, mention « session entière » sous plage.
- P7.11 : fixtures `netsift_fixtures::sip_oauth` (REGISTER sur WebSocket fragmentés et masqués avec défi
  Bearer et faux JWT Keycloak, échanges Keycloak en clair, session TLS vers le fournisseur, jeton opaque
  refusé par `invalid_token`, WebSocket d'une autre application, session TLS vers 7443, deux appels sur un
  même flux RTP) ; tests du parseur (défis et en-têtes Bearer hostiles, jetons longs), du JWT (malformé,
  bornes), de l'analyseur (WebSocket coupé, trou, trames hostiles, séquences RTP), du store (authentification
  du dialogue, échanges du fournisseur, attribution RTP, rejeu), d'équivalence 1, 4 et 7 shards et chunks, de
  l'API, de la mise à niveau d'une session antérieure (`upgrade_tests.rs`), d'absence de jeton dans les
  journaux et le texte stocké (`secrets_logs.rs`), de l'UI (Vitest).
- `./x.sh shots sip all`, `sip-range` (plage active) et `sip-call` (premier appel déplié) verts à 375,
  768, 1280 et 1920 px, en `en` et `fr`.
- Moins de 300 ms par requête sur une session synthétique volumineuse (mesure notée ci-dessous).

## Notes d'implémentation

- Parseur : `crates/netsift-dissect/src/sip.rs` (+ `sdp.rs`), fuzzé par la cible `udp_services` ;
  analyseur : `crates/netsift-analyze-messaging/src/sip/` ; store : `crates/netsift-store-messaging/src/sip.rs` (étape
  `sip`) ; API : `crates/netsift-api-messaging/src/sip.rs` ; UI : `ui/src/views/sip/`.
- Démonstration : `crates/netsift-cli/src/demo/sip.rs` (vitrine, vitrine OAuth de
  `netsift_fixtures::sip_oauth`, puis un appel toutes les `SIP_EVERY_SECONDS`, et un renouvellement
  d'enregistrement un tour sur deux).
- Mesure (`sip::tests::timings`, ignoré, mode release, 1 M de messages et 325 000 flux UDP, machine de
  développement chargée) : `/sip/stats` 249 à 283 ms sur la session, 32 ms sur 1 h, 275 à 288 ms sur la
  moitié ; pages de messages 3 à 26 ms, d'appels 14 à 40 ms ; scanners 2 à 30 ms ; étape `sip` 8,3 à
  9,4 s, dont 1,6 à 2,7 s pour joindre 250 000 médias aux flux (`docs/perf/sip.md`).
