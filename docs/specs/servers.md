# Servers

Référence : `docs/reference/private/servers.png`.

## But

Identifier les hôtes jouant un rôle d'infrastructure (DNS, DHCP, LDAP, et par extension NTP, Kerberos, SMB,
HTTP, brokers MQTT et gestionnaires de files IBM MQ), avec la preuve observée, et signaler ce qui mérite une
vérification (serveur DHCP pirate).

## Données

Déduit des analyseurs et des flux, à la lecture (vue SQL `server_evidence`, ADR-017) :
- DNS : IP ayant répondu à des requêtes DNS unicast (analyseur `dns`), port 53 ouvert.
- DHCP : IP émettant des OFFER/ACK/NAK (analyseur `servers`, option 54 sinon l'émetteur). Options lues dans le
  champ d'options puis, avec la surcharge (option 52, RFC 2131), dans `file` puis `sname` ; une option découpée
  en plusieurs instances (RFC 3396) est lue sur leur concaténation (1 024 octets au plus ; une option de taille
  fixe dont la concaténation n'a pas la bonne taille garde sa première instance). P7.8.
- DHCPv6 (P7.8, RFC 8415, UDP 546/547) : IP émettant des ADVERTISE/REPLY (`dhcp_advertise`, `dhcp_reply`,
  l'émetteur : pas d'identifiant de serveur). Messages relayés déballés (`RELAY-FORW`/`RELAY-REPL`, 8 niveaux au
  plus). Stockés dans `dhcp_messages` (migration 3901) : `op` 2 pour un message de serveur, `yiaddr` première
  adresse IA_NA, `lease_s` sa durée de validité, `giaddr` adresse de lien du relais le plus externe, `hostname`
  FQDN client (option 39), `dns_servers` option 23, MAC client d'un DUID-LLT ou DUID-LL Ethernet, et
  `client_duid`, `server_duid` (hexadécimal), `prefix` (premier préfixe délégué IA_PD, `2001:db8::/56`). Comme
  en DHCPv4, l'étape relais d'une réponse relayée (relais vers client) sort de la preuve quand l'étape serveur
  (dans un `RELAY-REPL`) a été capturée, et le relais reste dans les rôles. Le nom d'hôte d'un REPLY est rattaché
  à l'adresse attribuée comme celui d'un ACK. Signalements : DHCPv4 seulement.
- LDAP : port 389/636/3268/3269 ouvert (`open_ports`), cible d'un SRV `_ldap._tcp` / `_gc._tcp`.
- NTP : réponses mode 4 (strate, référence) et diffusions mode 5 vers une adresse de diffusion ou de
  multidiffusion (`ntp_broadcast`, sans compte de clients ; colonne `ntp_responses.broadcast`, P7.8) ; Kerberos : réponses KDC (AS-REP, TGS-REP, KRB-ERROR,
  royaume), port 88 ouvert, SRV `_kerberos` ; SMB : sessions (`smb_sessions`) et annonces du service
  serveur ou de contrôleur de domaine (`smb_announces`) ; HTTP : réponses émises.
- MQTT (P6.9, ADR-053) : connexions où le broker a émis au moins un paquet MQTT (`mqtt_connections`,
  WebSocket compris ; exemple : logiciel annoncé sur `$SYS/broker/version`, sinon port et transport de la
  dernière connexion, `8080/ws`), port TCP 1883 ou 8883 ouvert.
- IBM MQ (P6.9, ADR-053) : connexions auxquelles le gestionnaire a répondu (données initiales, réponse à
  MQCONN ou messages rendus, `mq_connections` ; exemple : nom du gestionnaire), port TCP 1414 ouvert.
Preuve : type, nombre d'occurrences, clients distincts, premier/dernier ts, exemple.
API : `GET /sessions/{id}/servers?role=&category=&limit=&q=` groupé par rôle (tous les rôles, top `limit`
par rôle et total), `analyzed: false` pour une session importée avant la vue ; `analyzed: false` sur un seul
rôle quand son analyseur est arrivé après l'import (MQTT, IBM MQ). `q` (P6.13, 256 octets au plus) : serveurs dont
l'adresse commence par le texte ou dont un nom le contient, sans casse (Unicode compris, chaque nom testé à part,
P7.7), comme la recherche de Hosts ; appliquée
avant la limite (le total d'un rôle compte les serveurs trouvés), lue comme le filtre de catégorie (classement à la
lecture), sans effet sur les signalements. Champ de recherche en tête de la bande de filtres de la carte des rôles.
Sous plage, la première et la dernière activité des preuves repliées sont coupées à la plage
(`docs/specs/time-filter.md`).

### Signalements (P6.9, ADR-053)

Table `server_signals` (étape `servers`, version 4, 5 depuis P7.8 ; rejouée sous plage), une ligne par serveur, type et autre
adresse, sans effet sur le rang des serveurs :

| Type | Définition | Pourquoi |
|---|---|---|
| `dhcp_id_mismatch` | Réponses DHCP (OFFER, ACK, NAK) portant l'identifiant (option 54) du serveur mais émises depuis une autre adresse, hors étape relais (émise depuis `giaddr`) | Un serveur pirate peut reprendre l'identifiant du serveur légitime ; un relais qui n'émet pas depuis `giaddr` ou un serveur à plusieurs adresses fait de même |
| `dhcp_competing` | Transactions (xid, MAC client) auxquelles ce serveur et un autre ont répondu (OFFER ou ACK) | Deux serveurs DHCP répondent aux mêmes clients sur le segment : serveur pirate, ou paire redondante (étendue partagée, basculement) |

Un même segment est approché par la transaction : deux serveurs qui répondent au même DISCOVER diffusé sont
joignables par le même client. Deux serveurs de segments différents (trunk, relais) ne sont pas signalés.
API : `signals` (au plus 100, par nombre décroissant) et `signals_total` dans la réponse de `/servers`, avec
les filtres de rôle et de catégorie (catégorie du serveur).

## Mise en page

Grille de cartes, une par rôle (DNS, DHCP, LDAP, NTP, Kerberos, SMB, HTTP, MQTT, IBM MQ) : titre avec icône
lucide, liste des IP (`Endpoint`, nom résolu, nb de preuves). Rôle sans donnée -> `EmptyState` « Aucun serveur
<rôle> détecté » (pas de carte « No Data » vide et muette comme la référence) ; rôle non analysé -> « Non analysé
dans cette session ». Clic sur une IP -> fiche hôte.

Carte « Signalements » sous la carte des rôles, seulement s'il y en a : par signalement, type (ton
d'avertissement), rôle, nombre, dernière occurrence, serveur et autre adresse (`Endpoint`), explication courte.
`dhcp_competing` est stocké une fois par serveur de la paire (A avec B, B avec A) : la carte n'affiche qu'une
ligne par paire (« Serveurs : A et B ») et son compteur compte des incidents, pas des lignes (au-delà de 100
signalements, une paire dont aucune des deux lignes n'est listée compte encore deux fois).
Un serveur signalé porte un badge « À vérifier » dans la carte de son rôle (les deux serveurs d'une paire).

## Limites

- Un serveur DHCP pirate qui reprend l'identifiant (option 54) du serveur légitime est rangé sous ce dernier :
  le serveur d'une réponse est `coalesce(server_id, src_ip)`. Ses réponses comptent dans la preuve DHCP du
  serveur légitime ; son adresse n'apparaît que dans « Envoyé par » du signalement `dhcp_id_mismatch` (et comme
  serveur DHCP s'il émet aussi des réponses sous son propre identifiant).
- Deux serveurs DHCP de segments différents (trunk, relais) qui ne répondent jamais à une même transaction ne
  sont pas signalés.
- Les protocoles reconnus par contenu hors de leurs ports (ADR-056) n'ajoutent pas de rôle : pas de rôle FTP, SIP
  ou messagerie, et le rôle LDAP reste dérivé des ports connus (suivi).

## Critères d'acceptation

- Fixture : un répondeur DNS, un serveur DHCP (OFFER/ACK) -> cartes DNS et DHCP peuplées, LDAP en état vide.
- Fixture `servers::rogue_dhcp` : le routeur et un serveur pirate répondent au même DISCOVER, le pirate acquitte
  un autre client avec l'identifiant du routeur -> trois signalements (P6.9).
- Fixture : broker MQTT (logiciel annoncé), broker sur port non standard, gestionnaire IBM MQ -> cartes MQTT et
  IBM MQ peuplées (P6.9).
- Fixture `servers::dhcpv6_and_ntp_broadcast` : échange DHCPv6 direct et relayé, diffusions NTP -> preuves
  `dhcp_advertise`, `dhcp_reply` (serveur relayé, sans l'étape du relais) et `ntp_broadcast`, identiques sous
  plage (P7.8).
- `./x.sh shots servers` vert.
