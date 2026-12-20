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
| Formulaires HTTP | `http-form` | champs ressemblant à un couple identifiant/secret |
| FTP | `ftp` | USER / PASS |
| SMTP AUTH, POP3, IMAP | `mail` | mécanisme et éléments transmis |
| SNMP v1/v2c | `snmp` | community string et version |
| LDAP simple bind | `ldap` | DN et secret |
| SIP Digest (Authorization / Proxy-Authorization) | `sip-digest` | identifiant, domaine et URI, sans matériel de récupération (`docs/specs/sip.md`) |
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

- Tout secret est **masqué par défaut** dans l'UI (`SecretValue` : points, bouton Révéler, bouton Copier).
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
entrée avec un nombre d'observations.

## Critères d'acceptation

- Fixtures : un FTP USER/PASS, un HTTP Basic, une community SNMP -> trois entrées, secrets masqués par défaut.
- Aucun secret présent dans les fichiers de logs après un import (test qui scanne la sortie `tracing`).
- `./x.sh shots credentials` vert ; les captures ne montrent aucun secret en clair (valeurs masquées).
