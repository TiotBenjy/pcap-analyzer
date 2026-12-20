# HTTP

Référence : `docs/reference/private/http.png`.

## But

Voir les transactions HTTP en clair : qui parle à qui, quoi, résultat, contenu transféré.

## Données

Analyseur `http` sur le flux TCP réassemblé (détection par contenu, pas seulement par port) :
- HTTP/1.0 et 1.1, pipelining et keep-alive, `Transfer-Encoding: chunked`, `Content-Encoding` gzip/deflate/br
  (corps décompressé borné à 64 Mio, ratio de décompression borné contre les bombes), requête sans réponse.
- `http_transactions` : ts requête/réponse, flux, client, serveur, méthode, host, chemin, query, version, statut,
  raison, content-type, tailles (en-têtes, corps sur le fil, corps décodé), user-agent, referer, sha256 objet.
- `http_headers` : (transaction, direction, ordre, nom, valeur) + FTS sur nom/valeur.
- Corps de réponse et de requête -> `objects` (blob SHA-256) si taille ≤ borne ; type MIME par **contenu**
  (magic) et par en-tête, les deux conservés.
- Émet `WebRecord::Credential` pour Authorization Basic et formulaires (champs `pass`, `pwd`, `password`...),
  utilisé par l'onglet Credentials.
- Secrets des URI masqués **avant stockage** (P7.1, ADR-057, `netsift_analyze_core::credential::uri`, appliqué
  par `http::redact`) : dans la cible de la requête (`uri`, `query` et leur index FTS), dans les valeurs des
  en-têtes `Referer`, `Location` et `Content-Location` et de tout autre en-tête dont la valeur contient `?`, `#`
  ou `://` (`Refresh`, `Link`, `X-Original-URL`, `X-Rewrite-URL`, `Destination`...), sauf `Authorization`,
  `Proxy-Authorization`, `Cookie` et `Set-Cookie` (`http_headers`, `referer`, et leur index FTS), et dans
  l'aperçu d'un corps de requête `application/x-www-form-urlencoded`, sont masqués :
  - le mot de passe de l'autorité : ce qui suit le premier `:` des informations d'utilisateur, jusqu'au dernier
    `@` (`http://bob:<masked>@h.test/`, `ftp://u:<masked>@...`) ;
  - la valeur d'un paramètre sensible d'un segment du chemin (`/cart;jsessionid=<masked>/item`), de la query
    ou du fragment, dont les paramètres sont séparés par `&` ou `;` (`/login?user=bob&password=<masked>`,
    `/a?x=1;password=<masked>`, `#access_token=<masked>`) ; le nom du paramètre reste visible, un segment sans
    `;` (`/password=x`) n'est pas un paramètre. Une valeur s'arrête aussi à un blanc, `<`, `>` ou `"`
    (URI dans un en-tête : `<https://h/a?token=<masked>>; rel=next`).

  Paramètre sensible (nom décodé, sans casse ; un nom de plus de 128 octets est comparé par son début et par
  sa fin) :
  - égal à `access_key`, `accesskey`, `auth`, `authorization`, `code` (code d'autorisation OAuth à usage
    unique d'une redirection), `key`, `private_key`, `sid`, `sig` ou `ticket` ;
  - ou dont un mot (séparé par tout ce qui n'est pas une lettre ou un chiffre, chiffres finaux ignorés) vaut
    `newpass`, `newpwd`, `oldpass`, `oldpwd`, `otp`, `pass`, `passcode`, `pin`, `pincode`, `pw`, `pwd`, `pword`
    ou `userpass` (`new_pass`, `pass1`, `user[pwd]`, `pin_code`, jamais `bypass`, `compass`, `spin`) ;
  - ou contenant `adgangskode`, `api-key`, `api_key`, `apikey`, `contrasena`, `contraseña`, `haslo`, `hasło`,
    `heslo`, `jwt`, `kennwort`, `lösenord`, `losenord`, `mot-de-passe`, `mot_de_passe`, `motdepasse`,
    `passcode`, `passord`, `passphrase`, `passwd`, `passwort`, `password`, `pincode`, `salasana`, `secret`,
    `senha`, `sessid`, `session`, `signature`, `sifre`, `şifre`, `token`, `wachtwoord` ou `пароль` (mêmes
    langues que les invites de Telnet).

  Les identifiants sont lus avant le masquage : un mot de passe passé en query ou en formulaire reste dans
  Credentials (masqué par défaut dans l'UI). Les en-têtes `Authorization`, `Proxy-Authorization`, `Cookie` et
  `Set-Cookie` restent stockés tels quels, indexés par la recherche des en-têtes (voulu : retrouver une session
  par son cookie), et masqués par défaut à l'affichage. Sessions importées avant P7.1 : rien n'est réécrit, il
  faut les réimporter pour masquer leurs URI.
- Réponse `101 Switching Protocols` : la transaction est gardée, la suite de la connexion n'est plus lue
  (tunnel). MQTT sur WebSocket est reconnu par l'analyseur `mqtt` (groupe `messaging`), qui lit lui-même
  l'ouverture WebSocket (ADR-044, `docs/specs/mqtt.md`).

API : `/http/stats` (méthodes, classes de statut, statuts, content-types top 10 + autres, top hosts,
top user-agents), `/http/transactions` (paginé, filtres méthode/statut/host/texte), `/http/transactions/{id}`.

## Mise en page

1. Rangée de graphiques : Méthodes (donut ≤ 5 sinon barres), Codes de réponse (barres groupées par classe
   2xx/3xx/4xx/5xx, couleur par classe), Types de contenu (barres top 10 + Autres).
2. Rangée « Tops » (remplace le nuage de mots) : Hôtes les plus contactés, User-Agents, Noms d'en-têtes
   rares/notables — listes classées avec barre de proportion, 10 entrées, « voir tout » vers la liste filtrée.
3. Barre de filtres : bascules de méthode avec compteurs (GET, POST, HEAD, OPTIONS, PUT, PATCH, DELETE, CONNECT,
   autres), Tout activer / Tout désactiver, recherche texte.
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
