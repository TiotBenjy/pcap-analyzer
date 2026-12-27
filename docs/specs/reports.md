# Rapports (synthèse et rapport technique)

Tâches ROADMAP P5.18 (rapports, HTML) et P5.19 (PDF natif). Décisions d'architecture : ADR-045 (modèle de
rapport) et ADR-046 (rendu PDF).

## But

Remettre à un tiers ce que la capture montre, sans lui donner l'application : une **synthèse non
technique** (une à deux pages) pour un responsable, et un **rapport technique** pour l'analyste qui
reprendra l'enquête, chacun en anglais ou en français, sur la session entière ou sur une plage horaire.
Les risques sont des **constats de règles explicites**, chacun relié à ses preuves (trame, flux), jamais
une appréciation libre.

## Données

Crate `netsift-report` (lecture seule du store, aucune autre dépendance interne) :

1. `build` lit le **modèle** (`model::Report`) dans la base de la session : volume, trafic dans le temps
   et par protocole, constats des règles, et selon les sections sources, hôtes, flux, serveurs, ports,
   sections par protocole, indicateurs, identifiants. Tout est borné : top 10, 10 preuves par constat,
   25 fichiers sources, 20 anomalies, 50 identifiants, 120 points de série (5 protocoles et « autres »), textes coupés à 160
   caractères. La taille du modèle ne dépend pas de celle de la session.
2. `compose` en fait un **document neutre** (`doc::Document` : titres, paragraphes, tableaux, paires,
   chiffres, graphiques en données, constats) dans la langue demandée (`i18n`), chiffres et dates formatés.
3. un **rendu** dessine ce document : `html::render` écrit le fichier HTML autonome, `pdf::render` le fichier
   PDF (P5.19). Les deux dessinent les graphiques depuis la même géométrie (`chart.rs`).

### Période (ADR-030)

`[from, to)` en nanosecondes ; enregistrement ponctuel retenu par son horodatage (`ts`), élément replié
(flux, session, correspondance ARP, identifiant, port ouvert) retenu s'il chevauche la plage, compté en
entier. Volume : séries temporelles de la plage (`traffic_totals_in`), flux et hôtes actifs. Sur la
session entière, les tables repliées en fin d'import servent (`host_traffic`, `conversations`) ; sous
plage, les flux qui chevauchent sont sommés par SQLite. Fichiers sources et anomalies : toujours ceux de
la session (le rapport le dit). Une plage qui couvre la session est abandonnée (même règle que les vues, par l'API comme par la CLI).

### Sections

| Section | Contenu | Rapport |
|---|---|---|
| (toujours) | en-tête (nom de la session, identifiant, période, date de génération UTC, générateur, noms des sources), « En bref » (durée, paquets, volume, hôtes, flux, risques), trafic dans le temps par protocole | les deux |
| (synthèse) | « Ce qui a été observé » (phrases : volume, machines dont publiques, protocoles dominants, noms recherchés et joints, documents, identifiants, protocoles analysés, anomalies), risques (répartition par gravité, puis gravité, titre, nombre, explication), recommandations dédoublonnées dans l'ordre des risques | synthèse, environ deux pages |
| (technique) | sommaire, trafic par protocole | technique |
| `findings` | éléments par constat, preuves dans le temps, puis constats, du plus grave au moins grave, avec explication, recommandation et preuves (trame, flux, heure à la µs, source, cible, détails) | technique |
| `sources` | fichiers (n°, nom seul, format, état, paquets, taille, début, fin, empreinte des 64 premiers Kio), états, types de liaison, ordre de lecture, anomalies par type et premières anomalies | technique |
| `traffic` | hôtes principaux (graphique envoyé / reçu, puis tableau : nom, pays, catégorie, envoyé, reçu), catégories, pays, conversations (graphique puis tableau), flux les plus volumineux, protocoles applicatifs, ports serveur (flux par port de destination, top 10), serveurs d'infrastructure par rôle, ports ouverts | technique |
| `web` | DNS, HTTP, TLS | technique |
| `files` | SMB, fichiers SMB (lus, écrits, extraits, incomplets, partages, chemins, sessions chiffrées), FTP, documents (dont leur origine HTTP, FTP ou SMB) | technique |
| `messaging` | MQTT (dont WebSocket et sessions TLS : port 8883 ou ALPN `mqtt`, brokers joints en TLS), MQTT-SN (sessions, passerelles, clients, messages, refus, sans connexion, topics), IBM MQ (connexions en clair, refus, messages, sessions TLS : port 1414 ou canal annoncé par SNI, canaux, gestionnaires, files), SIP, Telnet | technique |
| `local` | ARP, Ethernet, SSDP | technique |
| `indicators` | adresses publiques, noms DNS, noms TLS, hôtes HTTP, JA3, JA4, certificats (SHA-256, sujet, émetteur, expiration), fichiers extraits (SHA-256, nom, format, taille) | technique |
| `credentials` | totaux (secrets en clair, récupérables), par protocole (nombres seulement, jamais un secret), 50 identifiants (protocole, type, état, client, serveur, utilisateur, domaine, secret, flux) ; état « Mot de passe en clair » pour un mot de passe, « Secret en clair » pour un jeton d'accès, une communauté SNMP ou un type inconnu du rapport ; avec l'option, seuls les mots de passe et la communauté SNMP sont imprimés, jamais un jeton ni un type que le rapport ne connaît pas (liste fermée `SECRET_KINDS`, ADR-070) | technique |
| `appendix` | règles appliquées (identifiant, nom, gravité, condition exacte), méthode, limites, numérotation des trames | technique |

Une section par protocole est déclarée comme des données (`collect/modules.rs` : table principale,
chiffres, listes) : « non analysé » si la table manque ou a été ajoutée après l'import (ADR-013), « rien
observé » si tous ses chiffres sont nuls (MQTT vu seulement en TLS, ou des sessions SMB chiffrées sans fichier, ne
sont pas « rien »). Les fichiers SMB forment leur propre section (table `smb_files`, migration 2300) : une session
importée avant P5.25 les dit « non analysés » au lieu de « rien observé ». Les listes ne fusionnent pas des éléments de contextes différents : chemins SMB préfixés par leur partage (`\\serveur\partage\chemin`), files IBM MQ suivies de leur gestionnaire, identifiants de topic MQTT-SN sans nom précédés de leur passerelle (`passerelle id n`). Les sessions TLS de MQTT et d'IBM MQ sont
lues par les index partiels de leurs vues (`tls_sessions_mqtt`, `tls_sessions_ibm_mq`, même expression, vérifié par
un test de plan). La synthèse lit en plus quelques chiffres transverses
(`Observed` : noms DNS distincts, noms de serveurs joints, documents, identifiants, modules vus).

### Graphiques (P7.10, ADR-066)

Un graphique est une donnée du document (`doc::Chart`), dessiné depuis une seule géométrie (`chart.rs`) en SVG
pour le HTML et en tracés krilla pour le PDF. Cinq formes, aucune en camembert ni en double axe :

| Forme | Usage |
|---|---|
| `TimeSeries` | trafic dans le temps par protocole : barres empilées, 5 protocoles et « autres », axe des octets arrondi |
| `Bars` | une barre par ligne avec sa valeur écrite (protocoles, pays, conversations, ports serveur, codes DNS, versions TLS, statuts HTTP, dialectes SMB, méthodes SIP, formats et origines des documents, noms DNS, identifiants par protocole, éléments par constat) |
| `StackedBars` | hôtes principaux : envoyé et reçu, total écrit |
| `Share` | barre à 100 % avec légende et parts (risques par gravité, catégories d'adresses) |
| `Events` | preuves dans le temps : un repère par preuve (au plus 10 par constat), une ligne par constat ; des preuves plus proches qu'un repère n'en font qu'un, leur nombre écrit à côté |

Répartition : la synthèse en a deux (trafic dans le temps, risques par gravité) et tient en deux pages sur la
démo ; le rapport technique a le trafic dans le temps et par protocole dans « En bref », puis ses graphiques
dans les sections. Un graphique de comptes n'est dessiné qu'à partir de deux valeurs non nulles ; il remplace
le tableau quand il dit tout (codes DNS, noms DNS, statuts HTTP, versions TLS, dialectes SMB, méthodes SIP,
formats et origines des documents, catégories d'adresses), il le précède quand le tableau ajoute des colonnes
(hôtes, conversations). Une version TLS inconnue (0) se lit « Inconnu » ; les protocoles prennent leur nom
affiché, celui des titres et de l'application (« IBM MQ », « Telnet », « MQTT-SN »), quel que soit le libellé
de la table (`ibm_mq`, `IBM-MQ`).

Lisibilité :

- axes arrondis avec unités : comptes par pas de 1, 2, 5 × 10ⁿ ; octets par pas de 1, 2, 5 × 10ⁿ × 1024ᵏ
  (jamais 1 000 Kio, et 512 Mio quand l'axe passe 1 Gio : 1 Gio, 1,5 Gio, 2 Gio) ; heures par pas ronds
  alignés sur UTC (`HH:MM:SS`, `HH:MM`, `AAAA-MM-JJ` selon l'étendue ; sur plusieurs jours, `HH:MM` et la date
  `MM-JJ` sur la graduation de minuit), date et « UTC » en
  légende ; grille claire, valeurs écrites au bout des barres ;
- couleurs, les mêmes en HTML et PDF : les familles de la palette de l'application (`ui/src/charts/palette.ts`)
  dans le même ordre, HTTP bleu `#0541c3`, sessions chiffrées sarcelle `#119390`, DNS ambre `#e98a34`,
  SMB violet `#7673ee`, transport rose `#863763`, gestion du réseau vert `#647102`, NetBIOS cyan
  `#6ebbe8`, les autres protocoles répartis sur ces teintes par le même hachage que l'application ; « autres »
  gris clair `#d7d7d9` ; classements à une couleur qui ne sont pas des catégories (noms, ports, pays,
  conversations, codes) en gris neutre `#71717a` ; catégories d'adresses aux couleurs de l'application (les
  catégories sans teinte réunies en « Autres » quand il y en a plusieurs) ; gravités élevée `#a71b1b`, moyenne
  `#f2a600`, faible `#8a8a93`, chacune avec un repère de forme propre (rond, losange, carré) ;
- un protocole a la même couleur dans tous les graphiques d'un rapport : par ordre de volume, les protocoles des
  graphiques de trafic d'abord, ceux qui ont une famille propre avant les autres, chacun prend la teinte de sa
  famille si elle est libre, sinon la première libre (DNS reste ambre et HTTP bleu, FTP prend une teinte libre) ;
  au-delà de sept, la teinte de sa famille ; deux séries d'un empilement n'ont jamais la même couleur ;
- palette vérifiée avec l'outil de validation de palette (toutes les paires : séparation pour les daltoniens et
  vision normale, clarté, chroma) ; en noir et blanc, les cinq familles fréquentes, le gris des autres et les trois
  gravités restent distinctes (luma Rec. 601, celle des conversions en niveaux de gris, à 20/255 au moins
  l'une de l'autre) ; le texte reste dans les encres du texte ;
- libellés coupés à leur place (`…`) et jamais superposés : largeurs estimées de façon prudente (une police
  de repli à chasse fixe tient), recoupées en PDF avec les métriques réelles des polices ; libellés à côté
  des barres quand ils sont courts (ou quand un graphique large a plus de dix lignes, coupés à 40 % de la
  largeur), au-dessus sinon ; les graphiques des éléments et des preuves par constat ont les mêmes lignes et
  coupent un libellé de la même façon ;
- légendes en colonnes de même largeur (la plus large de leurs entrées), sur autant de lignes qu'il faut : une
  légende nomme chaque couleur dessinée, sans en omettre ;
- texte plus grand dans la variante étroite du HTML (12 et 11 unités au lieu de 11 et 10), qu'un téléphone montre
  à peu près à sa taille ; axes du temps à sept graduations au plus, espacées d'au moins une graduation ;
- bornes : 24 lignes, 8 séries, 240 points, 50 repères par ligne, 200 caractères par libellé, hauteur bornée.

### Règles de risque

Chaque règle a un identifiant stable, une gravité fixe, une requête de comptage (tous les éléments) et
une requête de preuves (les 10 premiers) ; sa condition exacte est écrite dans l'annexe. Une règle est sautée
quand aucune de ses tables n'a été analysée (`cleartext-remote-access` lit Telnet, FTP et IBM MQ : l'une suffit).

| Identifiant | Gravité | Condition | Preuve |
|---|---|---|---|
| `cleartext-credentials` | élevée | identifiant `plaintext` : mot de passe, communauté ou jeton d'accès (Bearer SIP, réponse de jeton OAuth, jeton envoyé comme nom d'utilisateur MQTT) ; les jetons sont comptés à part (« 73 identifiants, dont 8 jetons d'accès ») et changent l'explication et la recommandation (révoquer les jetons exposés, protocoles chiffrés dont SIPS et WSS ; s'il n'y a que des jetons, raccourcir aussi leur durée de vie), sans règle à part (ADR-070) | flux, client, serveur, protocole, type, utilisateur |
| `crackable-hashes` | moyenne | identifiant `recoverable` (NTLM...) | flux, utilisateur, type |
| `cleartext-remote-access` | moyenne | session Telnet, FTP jamais passée en TLS, ou connexion IBM MQ lue en clair (hors TLS, quelle que soit son issue) | flux, protocole, utilisateur, résultat, canal (IBM MQ) |
| `obsolete-tls` | moyenne | version négociée < TLS 1.2, ou DTLS 1.0 | flux, nom du serveur, version |
| `weak-cipher` | moyenne | suite négociée marquée faible | flux, suite |
| `certificate-issues` | faible | certificat expiré, pas encore valide, auto-signé ou clé courte | flux, problèmes |
| `port-scan` | élevée | source d'au moins 25 tentatives TCP échouées vers des couples hôte-port distincts ; tentative échouée : flux TCP resté `syn_sent` ou `reset`, au plus 3 paquets de la source et 1 de la cible (SYN sans réponse, refusé, ou sonde semi-ouverte), sans données | premier flux, tentatives, hôtes, ports |
| `sip-scanner` | moyenne | message SIP d'un outil de balayage (`scanner`), par source et outil | premier flux, outil, messages |
| `unusual-port` | faible | service reconnu par son contenu (SSH, HTTP, FTP, SMTP, POP3, IMAP, VNC, SMB, RTSP) hors de ses ports standard ou courants (HTTP aussi sur 81, 631, 3000, 5000, 5985, 8000 à 8888, 9000, 9001, 9090, 9200...) ; TLS non jugé | premier flux vers le port, service |
| `mqtt-no-auth` | moyenne | connexion MQTT acceptée sans aucune authentification | flux, identifiant client |
| `mqtt-sn-public` | moyenne | session MQTT-SN dont la passerelle ou le client a une adresse publique (catégorie de `hosts`) : ni authentification ni chiffrement dans MQTT-SN 1.2 | trame qui a ouvert la session, client, passerelle, identifiant client |
| `ibm-mq-system-channel` | moyenne | connexion IBM MQ sur un canal `SYSTEM.*` non rejetée | flux, canal, gestionnaire, utilisateur |
| `misleading-document` | moyenne | document dont extension et contenu divergent (ADR-039) | flux, fichier, format réel, type déclaré |
| `smb1` | moyenne | session SMB1 | flux, dialecte |
| `smb-executable-write` | moyenne | fichier écrit en SMB2/3, écriture non refusée, dont le nom finit par une extension de programme ou de script (`EXECUTABLE_EXTENSIONS` : exe, dll, ps1, bat, vbs, msi..., lue dans les 16 derniers caractères du chemin ; pas `lnk`, que les profils itinérants et la redirection de dossiers écrivent sans cesse ; un flux de données alternatif `a.exe:flux` n'est pas vu), ou dont le contenu est un programme (PE, ELF, Mach-O), ou écrit sur un partage d'administration (`ADMIN$`, lettre de lecteur suivie de `$`) ; fichier ponctuel (`ts`, première donnée) | flux, partage, fichier, format réel |
| `arp-conflict` | moyenne | adresse IPv4 liée à plusieurs MAC sur la période | trame du premier message ARP de l'adresse dans la période, MAC |

Les numéros de trame sont ceux de l'application (à partir de 0 dans l'ordre de lecture ; Wireshark
commence à 1) ; un flux porte le numéro de la trame de son premier paquet (ADR-022). Le rapport le dit.

### Format HTML

- Un seul fichier, `<!DOCTYPE html>`, `lang` de la langue du rapport, polices système.
- CSP en `meta`, premier élément de `head` après `charset` : `default-src 'none'; style-src
  'sha256-…'` (empreinte de la feuille de style intégrée, rien d'autre ne s'applique), toutes les autres
  directives à `'none'`, `base-uri` et `form-action` fermés ; `referrer` à `no-referrer`.
- Aucun script, aucune image externe, aucun `url()`, aucun `@import`, aucun attribut `style` (interdit
  par la CSP), seuls liens : ancres internes (`#sources`).
- Tout texte échappé (`& < > " '`) ; caractères invisibles (contrôles, marques et remplacements
  bidirectionnels, largeur nulle, trait d'union conditionnel, caractères de balise, sélecteurs de variante,
  remplissages hangul) écrits `[U+XXXX]` : un nom `facture‮fdp.exe` ne s'affiche pas `facture exe.pdf`.
- Graphiques en SVG intégré, générés en Rust (attributs de présentation, libellés échappés et coupés), chacun
  en deux largeurs dans sa `figure` (640 et 360 unités, `viewBox`, la CSS montre l'étroite sous 600 px) : le texte
  reste lisible de 375 px au plein écran (au plus 800 px de large), aucun débordement ; à l'impression, la large,
  à la largeur de la page, jamais coupée.
- Tableaux : adresses sur une ligne (coupure permise seulement avant `:port`), numéros de trame et de flux
  sur une ligne, seule la colonne des détails passe à la ligne ; à l'écran, le texte ne se coupe qu'entre les
  mots (colonnes à chasse fixe, empreintes et secrets, n'importe où) et un tableau trop large défile dans son
  cadre, signalé par une ombre sur le bord où des colonnes sont cachées ; sous 600 px, un tableau de 4 colonnes
  ou plus devient une liste de cartes (une par ligne, chaque valeur après le nom de sa colonne, cellules vides
  omises), jamais à l'impression (ADR-070) ; en-têtes explicites (« Type / Anomalies »,
  « Nom / Requêtes »...) ; codes traduits (anomalies, états des fichiers, types d'identifiants, problèmes de
  certificats). Secrets imprimés avec l'option : jusqu'à 4 096 caractères (une ligne NetNTLMv2 entière).
- Impression : `@page` A4, tailles en points, en-têtes de tableaux répétés, pas de coupure dans une ligne
  ni dans un constat de la synthèse, heure sur deux lignes ; la synthèse tient en deux pages sur la démo.

### Format PDF (P5.19, ADR-046)

- Généré en Rust par krilla depuis le même `doc::Document` que le HTML : mêmes blocs, même ordre, mêmes textes.
- A4 portrait, marges de 15 mm ; à partir de la page 2, en-tête courant (titre du rapport, nom de la session) ;
  sur chaque page, pied (générateur et mention de confidentialité, deux lignes au plus) et « Page *n* sur *N* ».
- Polices embarquées en sous-ensemble : IBM Plex Sans (texte, demi-gras pour les titres) et IBM Plex Mono
  (adresses, empreintes, identifiants, heures), licence OFL 1.1 (`crates/netsift-report/fonts/`). Texte dessiné
  glyphe par glyphe, sans ligature ni crénage, avec une table `ToUnicode` : le texte se sélectionne, se cherche et
  se copie tel qu'il est écrit. Un caractère absent des polices (CJK, arabe, emoji...) est écrit `[U+XXXX]`,
  comme les caractères invisibles (déjà neutralisés à la composition).
- Tableaux : largeurs calculées sur le contenu (numéros, chiffres, adresses et heures entiers, colonnes de texte
  au moins aussi larges que leur plus long mot, aux dépens des colonnes à chasse fixe qui se coupent n'importe
  où (empreintes, secrets, fichiers), petites colonnes de texte servies d'abord) ; un tableau trop large réduit
  son texte (jusqu'à 76 %) avant de couper un mot, et ne coupe un mot qu'en dernier recours : les colonnes aux
  plus longs mots d'abord, le moins de colonnes possible, ramenées à 44 points (ADR-070) ; même règle de
  coupure que le HTML au-dessus de 600 px (adresse seulement avant `:port`, heure entre la date et l'heure,
  texte entre les mots) ; en-tête répété en haut de chaque
  page ; une ligne passe entière à la page suivante, ou se coupe entre deux pages si elle est plus haute
  qu'une page (secret de 4 096 caractères).
- Constats : badge de gravité, barre de couleur sur toute la hauteur (un segment par page) ; dans la synthèse,
  un constat n'est jamais coupé. Un titre n'est jamais seul en bas de page.
- Graphiques en tracés vectoriels, à la largeur du texte (géométrie de 640 unités mise à l'échelle), texte
  à 7 pt au moins, jamais coupés par un saut de page ; un titre reste sur la page du graphique qui le suit.
- Sommaire du rapport technique : liens internes et numéros de page ; signets (une entrée par section).
- Métadonnées : dictionnaire d'information réduit à `/Title` (titre du rapport) et `/Creator` (`NetSift`), sans
  `/Producer`, auteur, sujet, mots-clés ni dates ; `/Lang` dans le catalogue ; flux XMP avec les mêmes titre,
  langue et outil créateur, plus le nombre de pages, le format, la version PDF et l'identifiant du document
  (empreinte du contenu, donc stable pour un même rapport). Aucune donnée de capture, pas même le nom de la session.
- Rien d'actif : ni JavaScript, ni action (sauf les liens internes du sommaire), ni pièce jointe, ni formulaire,
  ni lien externe ; contenu de capture toujours écrit comme du texte.

### API

| Méthode | Chemin | Réponse |
|---|---|---|
| POST | `/sessions/{id}/reports` `{ kind, lang, format?, sections?, from_us?, to_us?, show_credentials? }` (`from_us` et `to_us` ensemble ou pas du tout) | 202 `ReportJob` |
| GET | `/sessions/{id}/reports` | `ReportJob[]`, plus récent d'abord |
| GET | `/reports/{job}` | `ReportJob` (`running`, `done`, `failed`, `cancelled` ; étapes faites sur total, constats, taille) |
| POST | `/reports/{job}/cancel` | `ReportJob` |
| GET | `/reports/{job}/file` | fichier en pièce jointe, `application/octet-stream`, `CSP: sandbox` |

- Erreurs synchrones : 404 session inconnue, 400 plage inversée ou hors bornes, 409
  `too-many-reports` (2 rapports simultanés), 403 `read-only` (serveur `--read-only`, comme Save PCAP).
- `format` : `html` (défaut) ou `pdf` ; repris dans `ReportJob.format`.
- Fichier : `<données>/exports/netsift-<session>-<summary|technical>-<en|fr>-<job>.<html|pdf>`, nom choisi par
  le serveur, écrit en `.part` puis renommé, jamais écrasé ; `.html.part` et `.pdf.part` orphelins supprimés au
  démarrage.
- `show_credentials` n'est vrai que s'il est envoyé `true` ; faux, la colonne des secrets n'est même pas
  lue en base.
- Annulation : drapeau vérifié entre les étapes, après le rendu, et interruption SQLite (`sqlite3_interrupt`)
  d'une requête longue ; rien n'est écrit. Un rapport annulé juste après l'écriture de son fichier, ou en échec, ne
  laisse aucun fichier ; une panique du thread passe le job `failed` (ADR-047).
- Les fichiers sont listés, téléchargés (web) et supprimés depuis « Paramètres > Fichiers exportés »
  (`/export-files`, ADR-047) ; la fermeture du desktop pendant un rapport demande confirmation.

### CLI

`netsift report --data-dir D --session ID [--kind summary|technical] [--lang en|fr] [--format html|pdf]
[--sections a,b] [--from-ns A --to-ns B] [--show-credentials] [--timings] -o FICHIER` (même code ;
fichier jamais écrasé ; session `importing` ou `failed` refusée ; Ctrl-C annule, code 130 ; `--timings`
donne la durée de chaque étape, pour les mesures).

## Mise en page

Vue « Rapports » (`/sessions/<id>/reports`), groupe `session` de la barre latérale (ordre 260), sans
carte parmi les modules de l'Overview :

- carte « Nouveau rapport » : rapport (Synthèse / Technique, avec une phrase qui décrit chacun), langue
  (celle de l'interface par défaut), format (HTML / PDF, HTML par défaut, avec une phrase qui décrit chacun), étendue (« Toute la session | Plage horaire », mêmes libellés et même
  ordre que Save PCAP, plage active par défaut ; l'aide donne seulement la période couverte, avec le fuseau,
  « Période : … », sans répéter le choix), sections (technique seulement, cases, Toutes / Aucune, au moins une),
  interrupteur « Afficher les identifiants » (désactivé par défaut, avertissement quand il est activé),
  bouton « Générer » (désactivé en lecture seule, avec la raison) ;
- libellés à gauche à partir de 640 px, au-dessus en dessous ;
- carte « Rapports de cette session » : un élément par rapport (titre, date de lancement avec le fuseau,
  étiquettes
  du format (« HTML » ou « PDF »), « Plage horaire » et « Identifiants affichés »), état : étape *n* sur *N* et Annuler, réussite
  (constats, taille, nom du fichier tronqué au milieu avec infobulle et bouton de copie, « Ouvrir le rapport » et « Ouvrir le dossier » en desktop par le
  plugin opener limité à `exports/`, « Télécharger » en web), échec en une phrase traduite (le détail de
  l'API, non traduit, reste dans le journal du serveur), annulé ; erreur de chargement de la liste dédiée ;
- 1 colonne sous 1024 px, 2 au-delà.

Le rapport n'est **jamais** rendu dans la webview : le desktop l'ouvre avec l'application par défaut du
système (un navigateur), le web le télécharge en pièce jointe.

## Questions ouvertes et recommandations

1. **Où placer l'entrée ?** Recommandation appliquée : une vue du groupe `session` (comme Sources), pas du
   groupe `more` : un rapport est une action sur la session, pas un onglet d'analyse ; le groupe `more`
   aurait demandé une carte de module (compteur) qui n'a pas de sens.
2. **Serveur `--read-only` : dossier temporaire ou refus ?** Recommandation appliquée : refus (403), comme
   Save PCAP ; un fichier écrit dans un dossier temporaire ne serait accessible que par téléchargement et
   disparaîtrait au redémarrage.
3. **Heures locales ou UTC ?** Recommandation appliquée : UTC, indiqué dans le rapport. Un rapport circule
   hors de la machine : l'heure locale de l'analyste n'a pas de sens pour le lecteur.
4. **Masquer aussi les noms d'utilisateur ?** Recommandation appliquée : non, comme la vue Identifiants ;
   seuls les secrets (mot de passe, ligne hashcat) sont masqués par défaut, et la synthèse n'en imprime
   jamais, même avec l'option.
5. **Chemins complets des sources ?** Recommandation appliquée : nom de fichier seul (un chemin révèle
   l'organisation du poste), plus l'empreinte des 64 premiers Kio pour l'intégrité.
6. **Seuil du balayage de ports** : 25 cibles distinctes en échec. Recommandation appliquée : seuil fixe et
   documenté (annexe) plutôt que réglable, tant qu'aucun cas réel ne le contredit ; les balayages UDP ne
   sont pas couverts (limite écrite).
7. **Rapports conservés ?** Les jobs vivent en mémoire comme les exports ; les fichiers restent dans
   `exports/`. Recommandation appliquée : pas d'historique persistant en P5.18 ; depuis P6.3, les fichiers du
   dossier sont listés et supprimables dans « Paramètres > Fichiers exportés » (ADR-047).

## Critères d'acceptation

- Règles : cas positifs et négatifs de chacune, période (ponctuel et replié), preuves (trame ou flux,
  extrémités, détails), preuves bornées, tri (`crates/netsift-report/src/rules/tests.rs`).
- Échappement : capture synthétique (nom DNS, hôte HTTP, chemin, user-agent avec remplacement
  bidirectionnel, utilisateur FTP) et lignes écrites à la main (noms de fichiers, certificats, SNI, JA3,
  identifiants, chemins de chunk avec `<script>` et `</style>`) : aucune balise hors de la liste du
  rendu, aucun attribut `style`, `src`, `on*`, lien externe ou URL absolue dans une balise, une seule
  feuille de style, CSP avant le titre et le style (`crates/netsift-report/src/tests.rs`).
- Identifiants masqués par défaut (absents du modèle et du fichier), imprimés avec l'option, jamais dans
  la synthèse ; jetons d'accès jamais imprimés, même avec l'option : aucun `eyJ` ni jeton des fixtures SIP OAuth
  et MQTT dans le HTML, le texte du PDF et le modèle (`access_tokens_are_never_printed`).
- Instantané `insta` du modèle technique sur la session de démonstration
  (`crates/netsift-cli/src/snapshots/`).
- PDF (`crates/netsift-report/src/pdf/`, `src/tests.rs`) : fichier relu par `lopdf` (dev-dependency) et
  vérifié à la main (en-tête, table des références croisées dont chaque entrée pointe sur son objet, `trailer`,
  `startxref`), texte extrait par les tables `ToUnicode` avec les sections attendues, aucun nom actif
  (`/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/AA`, `/EmbeddedFile`, `/URI`, `/SubmitForm`, `/AcroForm`...),
  liens du sommaire vers des destinations internes sans action, métadonnées relues (`/Info` limité à `/Title` et
  `/Creator`, sans `/Producer` ; flux XMP décodé avec titre, langue, outil créateur, nombre de pages, sans le nom
  de la session), rendu déterministe ; textes bornés après l'affichage des caractères invisibles (un secret de
  4 000 caractères invisibles garde sa borne de 4 096 caractères) ; aucune panique sur un document arbitraire
  (proptest) ; textes hostiles (balises, remplacement bidirectionnel, nom très long)
  écrits comme du texte et coupés dans la page ; identifiants masqués par défaut, imprimés avec l'option, jamais
  dans la synthèse ; mise en page (en-tête de tableau répété, ligne plus haute qu'une page coupée, constat de la
  synthèse jamais coupé, graphiques et cellules dans la page) ; couverture des polices (français, grec,
  cyrillique, IPv6).
- Job : fichier écrit, nom non contrôlable par le client, pièce jointe, options transmises, plage vide
  valide, annulation sans fichier restant, refus en lecture seule, erreurs
  (`crates/netsift-api/src/reports/tests.rs`).
- Vue : tests Vitest (requêtes envoyées, format, plage, sections, identifiants, états, ouverture desktop,
  téléchargement web, lecture seule) ; `./x.sh shots` verts en `en` et `fr` pour `reports`,
  `reports-technical`, `reports-pdf`, `reports-range` et `reports-jobs`.
- Graphiques (`crates/netsift-report/src/chart/tests.rs`, `svg.rs`, `pdf/blocks.rs`) : graduations arrondies
  (comptes, octets, heures) et traduites, empilements à leur total, libellés coupés à leur place, sans
  chevauchement ni sortie du cadre, taille minimale, entrées hostiles (valeurs extrêmes, largeur nulle ou
  maximale, libellés très longs) bornées ; instantanés SVG ; en PDF, texte ≥ 7 pt, graphiques dans la page,
  jamais coupés, titre gardé avec son graphique ; document de stress (noms longs, cyrillique, grec, CJK, hangul,
  IPv6) rendu dans les deux formats (`src/tests.rs`) ; la synthèse PDF de la démo tient en deux pages en `en` et en `fr`
  (`crates/netsift-cli/src/report.rs`).
- Relecture visuelle : `./x.sh report-shots` (`scripts/ct/report-shots.sh`) crée la session de démonstration,
  rend synthèse et rapport technique en `en` et `fr`, HTML et PDF, plus le document de stress, dans
  `.artifacts/reports/` ; Playwright (projet `reports`, `ui/tests/reports/`) photographie chaque HTML à 375, 768,
  1280 et 1920 px et vérifie qu'il n'y a ni débordement, ni graphique plus large que sa figure, ni libellé hors
  de son SVG ou superposé, ni mot d'une cellule de texte coupé sur deux lignes, ni valeur de carte plus large que
  son tableau, puis l'imprime en A4 ; `pdftoppm` (poppler-utils, image de dev) met les pages des PDF
  en PNG dans `.artifacts/reports/png/`, en couleur et en niveaux de gris (`*-pdf-gray-*.png`, pour l'impression
  en noir et blanc). L'image n'a que les polices Liberation et la police par défaut de fontconfig y est à chasse
  fixe : le script donne au Chromium de Playwright une configuration qui lui substitue Liberation Sans, pour que
  le HTML se lise comme chez un lecteur (synthèse imprimée en deux pages A4, comme le PDF). À relire à chaque
  changement des rapports.
- Mesures sur une grosse session : `docs/perf/reports.md`.
