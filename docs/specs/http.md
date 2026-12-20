# HTTP

Référence : `docs/reference/private/http.png`.

## But

Voir les transactions HTTP en clair : qui parle à qui, quoi, résultat, contenu transféré.

## Données

Analyseur `http` sur le flux TCP réassemblé (détection par contenu, pas seulement par port) :
- HTTP/1.0 et 1.1, pipelining et keep-alive, `Transfer-Encoding: chunked`, `Content-Encoding` gzip/deflate/br,
  y compris empilés (`gzip, br` : défaits dans l'ordre inverse, 3 codages au plus, sinon corps non décodé ; un
  emplacement de décodeur partagé par codage ; chaque étage intermédiaire borné à la taille de corps maximale),
  corps décompressé borné à 64 Mio, ratio de décompression borné contre les bombes (sur la plus grande sortie
  de la chaîne), requête sans réponse.
- Aperçu des corps (`req_preview`, `resp_preview`) : premiers octets du corps décodé, pris dans le budget global
  des corps retenus (ADR-023). 4 Kio au plus avant P7.5 ; depuis, jusqu'à 64 Kio, bornés sur disque de deux façons :
  - par corps : `min(64 Kio, max(4 Kio, 64 × octets du corps reçus))`, pour qu'un petit corps compressé ne
    donne pas un aperçu de 64 Kio ; les octets reçus ne comptent ni ceux perdus dans un trou TCP ni le cadrage
    chunked ;
  - par import : les octets au-delà des 4 premiers Kio de chaque aperçu sont pris dans un budget
    (`max_preview_total`, 1 Gio par défaut) partagé entre les shards (ADR-023, `HttpConfig::for_import`) ; une
    fois épuisé, les aperçus suivants sont coupés à 4 Kio (sur une limite de caractère). Le budget vaut pour un
    import : chaque ajout de chunks, dont ceux d'une surveillance de dossier, repart d'un budget entier, comme
    les bornes globales de FTP et SMB ;
  - l'aperçu est masqué (ci-dessous) avant d'être borné : le texte masqué (`"x"` devient `"<masked>"`) est
    recoupé à la limite du corps sur une limite de caractère, et ne prend donc jamais plus que sa part du budget.
- Connexion prise en cours de route (ni SYN ni SYN-ACK vus) : le flux est orienté par son premier paquet, puis
  l'analyseur réoriente la connexion si le premier message lu est une réponse (`HTTP/1.x` envoyé par le côté
  pris pour le client) ; client et serveur des transactions sont alors ceux du contenu.
- `http_transactions` : ts requête/réponse, flux, client, serveur, méthode, host, chemin, query, version, statut,
  raison, content-type, tailles (en-têtes, corps sur le fil, corps décodé), user-agent, referer, sha256 objet.
- `http_headers` : (transaction, direction, ordre, nom, valeur) + FTS sur nom/valeur.
- Corps de réponse et de requête -> `objects` (blob SHA-256) si taille ≤ borne ; type MIME par **contenu**
  (magic) et par en-tête, les deux conservés.
- Émet `WebRecord::Credential` pour Authorization Basic et Digest (identité seule, `metadata-only` comme SIP
  Digest : ni `response` ni nonces conservés), formulaires (champs `pass`, `pwd`, `password`...) en `x-www-form-urlencoded`, en JSON
  (clés imbriquées) ou reconnus à leur forme quel que soit le type déclaré (64 premiers Kio du corps), et jetons d'une réponse OAuth 2.0 2xx
  (`access_token`, `refresh_token`, `id_token`), utilisés par l'onglet Credentials (`docs/specs/credentials.md`).
- Secrets des URI masqués **avant stockage** (P7.1, ADR-057, `netsift_analyze_core::credential::uri`, appliqué
  par `http::redact`) : dans la cible de la requête (`uri`, `query` et leur index FTS), dans les valeurs des
  en-têtes `Referer`, `Location` et `Content-Location` et de tout autre en-tête dont la valeur contient `?`, `#`,
  `//` ou `sip:` (`Refresh`, `Link`, `X-Original-URL`, `X-Rewrite-URL`, `Destination`...), sauf
  `Authorization`, `Proxy-Authorization`, `Cookie` et `Set-Cookie` (`http_headers`, `referer`, et leur index
  FTS), et dans l'aperçu d'un corps de requête ou de réponse en formulaire (`application/x-www-form-urlencoded`,
  ou reconnu à sa forme quel que soit le type déclaré : une ligne de paires `nom=valeur` séparées par `&`), sont
  masqués :
  - le mot de passe de **chaque** URI à autorité du texte (après chaque `://`, et un `//` en tête) : les
    informations d'utilisateur vont jusqu'au dernier `@` avant le prochain `?`, `#`, blanc, `<`, `>`, `"` ou
    `://` (au-delà d'un `?` ou `#`, jusqu'au premier `@` sans `/` avant lui : `http://u:<masked>@h/` pour
    `http://u:pa?ss@h/`), et ce qui suit leur premier `:` est masqué si ce `:` précède tout `/` (`http://bob:<masked>@h.test/`,
    `/r?url=http://u:<masked>@h/`, `//u:<masked>@h/a`, `http://u:<masked>@h/` pour `http://u:pa/ss@h/`) ; un
    port suivi d'un `@` dans le chemin (`http://h:8080/a/@b`) est masqué aussi (sens sûr) ;
  - le mot de passe des URI `sip:` d'un en-tête (règles de `docs/specs/sip.md`) ;
  - la valeur d'un paramètre sensible d'un segment du chemin (`/cart;jsessionid=<masked>/item`), de la query
    ou du fragment. `&`, `;`, `?` et `#` servent à **repérer** une paire ; une fois le nom reconnu sensible, sa
    valeur court jusqu'au prochain `&` ou `#` (jusqu'au prochain `/` dans le chemin), ou jusqu'à la fin : un
    `;`, un blanc ou un guillemet d'un mot de passe est masqué avec lui (`password=ab;cd&x=1` donne
    `password=<masked>&x=1`). Le nom du paramètre reste visible, un segment sans `;` (`/password=x`) n'est pas
    un paramètre. Dans la valeur d'un en-tête seulement, une valeur s'arrête aussi à un blanc, `<`, `>` ou `"`
    (URI entourée de texte : `<https://h/a?token=<masked>>; rel=next`).

  Paramètre sensible (nom décodé ; un nom de plus de 128 octets est comparé par son début et par sa fin ;
  `token_type`, `expires_in` et `scope`, qui décrivent un jeton sans en être un, ne le sont jamais, `-` lu
  comme `_`) :
  - égal, sans casse, à `access_key`, `accesskey`, `auth`, `authorization`, `code` (code d'autorisation OAuth à
    usage unique d'une redirection), `key`, `private_key`, `sid`, `sig` ou `ticket` ;
  - ou dont un mot vaut `newpass`, `newpwd`, `oldpass`, `oldpwd`, `otp`, `pass`, `passcode`, `pin`, `pincode`,
    `psw`, `pswd`, `pw`, `pwd`, `pword` ou `userpass`, ou se termine par `pass`, `pwd` ou `pswd` (sauf `bypass`,
    `compass`, `encompass`, `impass`, `overpass`, `surpass`, `trespass`, `underpass`). Les mots sont séparés
    par tout ce qui n'est pas une lettre ou un chiffre et par un passage de minuscule à majuscule, chiffres
    finaux ignorés : `new_pass`, `pass1`, `user[pwd]`, `pin_code`, `userPwd`, `adminPass`, `mypass`, jamais
    `passenger` ni `spin` ;
  - ou contenant, sans casse, `adgangskode`, `api-key`, `api_key`, `apikey`, `contrasena`, `contraseña`,
    `haslo`, `hasło`, `heslo`, `jwt`, `kennwort`, `lösenord`, `losenord`, `mot-de-passe`, `mot_de_passe`,
    `motdepasse`, `passcode`, `passord`, `passphrase`, `passwd`, `passwort`, `password`, `pincode`, `salasana`,
    `secret`, `senha`, `sessid`, `session`, `signature`, `sifre`, `şifre`, `token`, `wachtwoord` ou `пароль`
    (mêmes langues que les invites de Telnet).

  L'aperçu est lu selon sa forme, avant son type déclaré (même lecture que les identifiants, `redact::body_shape`) :
  GraphQL par son type, puis JSON s'il commence par `{` ou `[`, après des blancs et une marque d'ordre des octets
  (U+FEFF) éventuels (quel que soit le type : jeton envoyé en `text/javascript` ou `text/html`, JSON posté avec un
  type de formulaire) ou par un type JSON, puis formulaire par son type ou sa forme, puis JavaScript
  (`text/javascript`, `application/javascript`...), puis XML (`application/xml`, `text/xml`, `+xml` comme SOAP,
  `application/graphql`, ou corps sans type ou `text/plain` qui commence par `<`), enfin texte libre (sans type ou
  `text/plain`). Un autre type (HTML, CSV...) qui n'a ni la forme JSON ni celle d'un formulaire est laissé tel
  quel. Un JSON, un JavaScript et un texte libre passent par les règles JSON puis par celles du balisage (ci-dessous),
  un texte libre aussi par celle des paires : un préfixe anti-XSSI (`)]}',`), un appel JSONP (`cb({...})`) ou un
  littéral d'objet n'empêchent pas le masquage, et une requête GraphQL envoyée en JSON
  (`{"query":"... password: \"x\" ..."}`) a ses arguments sensibles masqués.

  Dans l'aperçu d'un corps JSON, la valeur de chaque clé sensible (même règle de noms, à toute profondeur) est remplacée par
  `"<masked>"` ; une valeur composée (objet, tableau) d'une clé sensible est masquée en entier. Le parcours est
  borné (64 niveaux, au-delà tout est masqué) et tolérant : un JSON tronqué par la borne de l'aperçu ou invalide
  est masqué jusqu'où il peut être lu, une chaîne coupée d'une clé sensible est masquée jusqu'à la fin. Les jetons
  d'une réponse OAuth (`access_token`, `refresh_token`, `id_token`) sont ainsi masqués dans l'aperçu. Une clé de plus
  de 256 caractères est comparée par ses 128 premiers et ses 128 derniers.

  Dans l'aperçu XML, SOAP ou GraphQL, et dans celui d'un texte libre (`netsift_analyze_core::credential::markup`,
  une passe linéaire bornée, même règle de noms, préfixe d'espace de noms ignoré) : le texte d'un élément au nom
  sensible jusqu'au `<` suivant ou une section `<![CDATA[...]]>` entière (`<wsse:Password Type="...">x</wsse:Password>`),
  et une valeur entre guillemets après un nom sensible, nu ou entre guillemets, et `=` ou `:` (attribut
  `password="x"`, argument GraphQL `password: "x"`, membre `"password": "x"` ou `{'password':'x'}`, chaîne
  échappée `password: \"x\"` dans une chaîne JSON). Un `\` n'échappe qu'après `:`, jamais dans un attribut XML ; la
  valeur d'un nom non sensible n'est pas sautée, si bien qu'un guillemet jamais fermé (`path="C:\temp\"`) ne cache
  rien de ce qui suit. Dans un texte libre s'y ajoutent les paires `nom=valeur` au nom sensible (blancs admis
  autour de `=`), où qu'elles commencent (après un blanc, `&`, `?`, `;` ou `,`) : la valeur est masquée jusqu'au
  `&` suivant ou la fin de la ligne ; une valeur qui commence comme du JSON (`data={"password":...}`) a ses clés
  sensibles masquées.

  Limites connues (règles textuelles simples, sans analyse complète) : un attribut XML sans guillemets
  (`password=x` dans une balise), le YAML (`password: x` sans guillemets), une valeur libre sur plusieurs lignes
  (masquée jusqu'à la fin de sa première ligne) et le HTML (`<input name="password" value="...">`, laissé tel
  quel) ne sont pas masqués.

  La même règle, sans les jetons ni les clés (`is_password_name`), désigne le champ de mot de passe d'un
  formulaire de connexion lu pour Credentials (`userPwd`, `adminPass`, `pswd`...). Les identifiants sont lus
  avant le masquage : un mot de passe passé en query ou en formulaire reste dans Credentials (masqué par défaut
  dans l'UI). Les en-têtes `Authorization`, `Proxy-Authorization`, `Cookie` et `Set-Cookie` restent stockés tels
  quels, indexés par la recherche des en-têtes (voulu : retrouver une session par son cookie), et masqués par
  défaut à l'affichage, comme tout en-tête nommé comme un secret (`ui/src/lib/secretNames.ts`, même règle de
  noms, plus un dernier mot `key` : `Private-Token`, `X-Goog-Api-Key`, `Ocp-Apim-Subscription-Key`,
  `X-Amz-Security-Token`, `Api-Key`...). Sessions importées avant P7.1 : rien n'est réécrit, il faut les
  réimporter pour masquer leurs URI.

  Limites assumées : un mot de passe encodé dans une URI elle-même encodée (`url=http%3A%2F%2Fu%3Apw%40h`) n'est
  pas reconnu ; un mot de passe d'autorité qui contient à la fois `/` et `?` (ou `#`) non encodés reste en clair ;
  les valeurs des en-têtes nommés comme un secret sont stockées telles quelles,
  masquées à l'affichage seulement.
- Réponse `101 Switching Protocols` : la transaction est gardée, la suite de la connexion n'est plus lue
  (tunnel). MQTT sur WebSocket est reconnu par l'analyseur `mqtt` (groupe `messaging`), qui lit lui-même
  l'ouverture WebSocket (ADR-044, `docs/specs/mqtt.md`).

API : `/http/stats` (méthodes, classes de statut, statuts, content-types top 10 + autres, top hosts,
top user-agents), `/http/transactions` (paginé, filtres méthode/statut/host/texte), `/http/transactions/{id}`,
`/http/methods?status=&host=&q=` (méthodes des transactions qui passent les autres filtres de la liste : compteurs
des bascules de méthode sous une recherche, P7.5).

## Mise en page

1. Rangée de graphiques : Méthodes (donut ≤ 5 sinon barres), Codes de réponse (barres groupées par classe
   2xx/3xx/4xx/5xx, couleur par classe), Types de contenu (barres top 10 + Autres).
2. Rangée « Tops » (remplace le nuage de mots) : Hôtes les plus contactés, User-Agents, Noms d'en-têtes
   rares/notables — listes classées avec barre de proportion, 10 entrées, « voir tout » vers la liste filtrée.
3. Barre de filtres : bascules de méthode avec compteurs (GET, POST, HEAD, OPTIONS, PUT, PATCH, DELETE, CONNECT,
   autres), Tout activer / Tout désactiver, recherche texte. Les compteurs suivent la recherche et les filtres de
   statut et d'hôte (`/http/methods`), ceux de la session sans filtre.
4. Liste des transactions (virtualisée) : heure, client `Endpoint`, serveur `Endpoint` + host, méthode (badge),
   chemin (mono, tronqué), statut (badge par classe), taille, content-type. Ligne dépliée :
   onglets Requête / Réponse (en-têtes en table clé/valeur mono), Corps (aperçu texte échappé ≤ 64 Kio,
   ou vignette si image, ou bouton Télécharger), Flux (5-tuple, durées).

Sous 768 px : lignes compactes sur deux lignes (méthode + chemin / endpoints + statut).

## Améliorations par rapport à la référence

- Nuage de mots « 3D » supprimé au profit de listes classées lisibles.
- Légendes non tronquées ; ports colorés supprimés (le port reste en gris dans `Endpoint`).

## Critères d'acceptation

- Fixtures : keep-alive avec 3 requêtes, chunked + gzip, réponse coupée entre deux chunks, requête sans réponse ->
  transactions exactes (snapshot insta).
- Bombe gzip synthétique -> corps tronqué à la borne, pas de dépassement mémoire (test).
- `./x.sh shots http` vert.
