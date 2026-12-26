# Credentials

Référence : `docs/reference/private/credentials.png`.

## But

Recenser, pour un audit défensif, les éléments d'authentification qui transitent en clair ou de façon
récupérable dans une capture — afin de démontrer quels protocoles exposent des secrets et de prioriser
leur remplacement (chiffrement, désactivation des protocoles hérités). C'est la fonction centrale des
outils forensiques réseau ; NetSift ne fait qu'observer une capture fournie, sans aucune action réseau.

## Modèle

Chaque protocole concerné émet un `Credential` (variante `Credential` de l'enum de son groupe, ADR-034 ; l'onglet ne fait qu'agréger) :

| Source | Type | Contenu enregistré |
|---|---|---|
| HTTP Basic / Proxy-Auth | `http-basic` | identifiant et secret décodés (base64) |
| HTTP Digest (Authorization / Proxy-Authorization) | `http-digest` | `metadata-only`, comme SIP Digest : identifiant, realm (détail, pas un domaine), algorithme, qop, URI (paramètres sensibles masqués) ; ni `response`, ni `nonce` / `cnonce` / `nc` ne sont conservés (P7.5) |
| Formulaires HTTP | `http-form` | champs ressemblant à un couple identifiant/secret : corps `x-www-form-urlencoded` (déclaré, ou reconnu à sa forme sans `Content-Type`), JSON (clés imbriquées comprises, `source=json`), chaîne de requête |
| Réponse de jeton OAuth 2.0 (HTTP 2xx) | `oauth-token` | un identifiant par `access_token`, `refresh_token`, `id_token` (JSON au premier niveau ou formulaire, reconnus à leur forme quel que soit le type déclaré, 64 premiers Kio du corps) : secret = jeton, champ (affiché dans le type : « Jeton OAuth (refresh_token) »), `token_type`, `scope`, statut (P7.5) |
| FTP | `ftp` | USER / PASS |
| SMTP AUTH, POP3, IMAP | `mail` | mécanisme et éléments transmis ; IMAP `LOGIN` avec arguments littéraux `{n}` / `{n+}` (1 Kio au plus) ; POP3 `APOP` : utilisateur et empreinte (secret `recoverable`, masqué), sans ligne de récupération |
| SASL `NTLM`, `GSSAPI`, `GSS-SPNEGO` (SMTP, POP3, IMAP, LDAP) | `ntlm` / `kerberos` | métadonnées seules : compte, domaine et station d'un NTLMSSP AUTHENTICATE ; realm (détail) et principal de service du ticket Kerberos, sans identifiant (le nom du client est chiffré : l'UI affiche « Indisponible ») ; mécanisme (P7.5) |
| SNMP v1/v2c | `snmp` | community string, version, message, accès (`read`, `write` pour un SetRequest, `notify` pour traps et informs ; une réponse prend celui de la dernière requête du flux) |
| LDAP simple bind | `ldap` | DN et secret |
| SIP Digest (Authorization / Proxy-Authorization) | `sip-digest` | identifiant, domaine et URI, sans matériel de récupération (`docs/specs/sip.md`) |
| SIP Bearer (Authorization / Proxy-Authorization, RFC 8898, UDP, TCP ou WebSocket) | `sip-bearer` | secret = jeton (en clair, masqué par défaut, coupé à 512 caractères), identifiant `preferred_username` sinon `sub` du JWT et domaine = fournisseur (hôte d'`authz_server` sinon d'`iss`), détails `method`, `header`, `token_format`, `token_length`, `token_cut` et revendications non vérifiées, dans l'ordre de la vue SIP, `iss`, `aud`, `azp`, `sub`, `token_scope`, `alg`, `typ`, `iat`, `exp` (UTC, affichées à l'heure locale comme les autres dates) ; identifiant et domaine marqués « non vérifié » ; signature ni gardée ni vérifiée (P7.11, `docs/specs/sip.md`) |
| Telnet | `telnet` | reconstitution de la saisie (phase 5) |
| MQTT (CONNECT) | `mqtt` | nom d'utilisateur et mot de passe en clair (`plaintext`), nom seul ou méthode d'authentification 5.0 en `metadata-only` ; jeton passé en nom d'utilisateur : secret, jamais nom (P7.1, ADR-057) ; résultat du CONNACK (`docs/specs/mqtt.md`) |
| NTLM (depuis SMB/HTTP) | `ntlm` | métadonnées (domaine, compte, station) et matériel de défi/réponse |

FTP, SMTP, POP3, IMAP et LDAP sont lus sur leurs ports connus et, sur une connexion TCP dont aucun port n'est
connu, après reconnaissance stricte de leur contenu ; SNMP sur un datagramme strict (message complet, PDU
connue, community imprimable) hors 161/162 (ADR-056). Une connexion passée en TLS (STARTTLS) n'est plus lue.

Champs communs : protocole, flux, source, destination, horodatage, identifiant (si présent),
état du secret (`plaintext` / `recoverable` / `metadata-only`), et, le cas échéant, un identifiant de mode
de récupération hors ligne (numéro de mode hashcat) pour les types qui le permettent — information d'inventaire,
NetSift ne réalise aucune récupération.

## Traitement des secrets (règles strictes)

- Tout secret est **masqué par défaut** dans l'UI (`SecretValue` : mention « Masqué (n caractères) », bouton
  Révéler, bouton Copier). Décision P7.7 : la longueur reste affichée plutôt que des points de longueur fixe ; elle
  sert au tri (secret vide, très court, longueur d'un mot de passe par défaut ou d'un jeton) sans rien montrer du
  contenu, et la valeur elle-même n'est jamais rendue avant le clic sur Révéler (captures comprises).
- Les secrets ne sont **jamais écrits dans les logs** ni envoyés nulle part (aucune sortie réseau).
- L'export (CSV, ou format pour outil de récupération hors ligne) est une action explicite par entrée ou par
  sélection, confirmée, et tracée dans un bandeau « contient des données sensibles ».
- Les blobs de handshake exportables sont comptés mais produits uniquement sur action explicite.

## Mise en page

1. Mini-graphe source -> protocole -> destination (comme la référence, mais libellés lisibles et agrégés),
   ou simple liste si peu d'entrées.
2. Quatre `StatCard` : secrets en clair, entrées récupérables hors ligne, exports de handshake disponibles,
   pagination.
3. Liste de cartes repliées : badge de protocole, source -> destination (`Endpoint`), identifiant (ou « indisponible »),
   état du secret (badge : clair = ambre, récupérable = neutre, métadonnées = gris). Carte dépliée : détail complet,
   `SecretValue` pour le secret, actions d'export.

## API (ADR-019)

- `GET /sessions/{id}/credentials` : liste paginée (keyset), filtres `protocol`, `state`, `mode` ; jamais de secret.
- `GET /sessions/{id}/credentials/stats` : compteurs par état, par mode hashcat et par protocole, `analyzed`.
- `GET /sessions/{id}/credentials/paths` : chemins client -> protocole -> serveur agrégés (top N + autres).
- `GET /sessions/{id}/credentials/{entry}` : détail avec secret et ligne hashcat (dépliage d'une carte).
- `GET /sessions/{id}/credentials/export?format=csv|hashcat` : export en pièce jointe (sélection `ids=` ou
  filtres ; hashcat : un mode par fichier).

Les observations identiques (même protocole, type, client, serveur, identité et secret) sont repliées en une
entrée avec un nombre d'observations. Une community SNMP est repliée par accès : un SetRequest donne une entrée
« (écriture) » distincte de la lecture de la même community ; une identité HTTP Digest ou Kerberos l'est par
realm, comme SIP Digest (P7.5).

L'accès SNMP entre dans l'empreinte de repli (P7.5) : une session importée avant n'a pas ce détail et garde ses
entrées telles quelles (aucune étape de fin d'import ne les recalcule, il faut réimporter pour les voir par
accès). Un ajout de chunks (ADR-040) à une telle session crée, pour une community déjà vue, une seconde entrée
(avec accès) à côté de l'ancienne (sans accès) : doublon apparent, sans perte, qui disparaît au réimport.

Pas de nouveau format de cassage (P7.5) : les identifiants défi-réponse ajoutés (APOP, SASL NTLM des protocoles
mail et de LDAP) sont affichés comme données de la capture, masqués par défaut, sans ligne hashcat ni john ;
seuls NTLM sur SMB et HTTP (5500 / 5600) et CRAM-MD5 (16400) en ont une, comme avant. HTTP Digest n'est qu'une
identité (`metadata-only`) : ni secret, ni détail de défi, ni export, ni rapport n'en portent la réponse (elle
reste dans l'en-tête `Authorization` stocké tel quel et masqué par l'UI, ADR-057). La carte « Récupérables hors
ligne » compte les entrées `recoverable`, avec ou sans ligne de récupération (HTTP Digest n'en est pas).

Limites : un message LDAP du client n'est lu que jusqu'à 4 Kio, un `BindRequest` jusqu'à 16 Kio (ticket
Kerberos avec ses données d'autorisation) ; au-delà il est sauté sans être mis en mémoire ;
seuls les mécanismes SASL ci-dessus donnent une entrée (`sicily` de Microsoft et les autres sont ignorés).

## Critères d'acceptation

- Fixtures : un FTP USER/PASS, un HTTP Basic, une community SNMP -> trois entrées, secrets masqués par défaut.
- Aucun secret présent dans les fichiers de logs après un import (test qui scanne la sortie `tracing`).
- `./x.sh shots credentials` vert ; les captures ne montrent aucun secret en clair (valeurs masquées).
