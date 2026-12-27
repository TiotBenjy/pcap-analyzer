# Règles d'interface

Cible : un outil professionnel d'analyse, sobre, dense mais lisible, qui reste propre
quelle que soit la quantité de données. Les captures de `docs/reference/` servent pour
**les fonctionnalités et l'organisation** ; leurs défauts visuels sont à éviter (voir fin du document).

## Principes

1. **Sobriété** : fond neutre, une seule couleur d'accent, pas de dégradés, pas de lueurs,
   pas d'ombres portées marquées, pas d'effets 3D, pas d'animations décoratives.
2. **Aucun emoji ni caractère décoratif**, nulle part (UI, libellés, graphiques, toasts, docs générées).
   Icônes : `lucide-react` uniquement, taille 16 px (20 px dans la sidebar), trait 1,75.
   Drapeaux : `flag-icons` (SVG), jamais d'emoji drapeau (non rendus sous Windows).
   Pas de logos de marques (OS, éditeurs) : texte simple.
3. **Rien ne se chevauche, rien ne déborde** : c'est vérifié automatiquement (voir « Tests visuels »).
4. **Données d'abord** : chiffres alignés (`tabular-nums`), unités cohérentes (octets en IEC :
   Kio/Mio/Gio en fr, KiB/MiB/GiB en en), dates ISO locales avec fuseau affiché dans l'en-tête de session
   (détail dans « Langues et formats »).
5. **Ton** : libellés courts, factuels, sans point d'exclamation ni formule marketing.

## Jetons de design (Tailwind 4, `@theme`)

- Police : Inter (paquet `@fontsource-variable/inter`, embarquée) ; mono : JetBrains Mono (embarquée).
- Tailles : 12 (méta), 13 (tableaux), 14 (corps), 16 (titres de carte), 20 (titre de page). Pas plus grand.
- Neutres : échelle `zinc` ; fond app `zinc-50` / sombre `zinc-950` ; surfaces `white` / `zinc-900`.
- Accent : `blue-600` (sombre `blue-500`), réservé aux éléments actifs, liens et focus. Jamais sur un badge de
  valeur (méthode SIP, type de message SSDP, sens d'un transfert) : un `Badge` est neutre ou porte un état
  (succès, avertissement, erreur) ; seul un état en cours (import, surveillance) prend l'accent.
- Sémantique : succès `emerald-600`, avertissement `amber-600`, erreur `red-600` — en texte ou petites
  pastilles, jamais en grands aplats.
- Rayons : 6 px (contrôles), 8 px (cartes). Bordures 1 px `zinc-200` / `zinc-800`. Ombre : aucune ou `shadow-xs`.
- Fond d'une rangée survolée, dépliée ou sélectionnée (`ExpandableList`, `DataTable`, listes faites main, barre
  latérale) : `bg-subtle/50`, jamais `bg-subtle`, qui est le fond des `Badge` neutres (la pastille disparaîtrait).
- Voile des dialogues et du tiroir de navigation : `bg-overlay` (zinc-950 à 40 % en clair, noir à 65 % en sombre,
  plus foncé que le fond `zinc-950` de l'application).
- Espacements : grille de 4 px ; padding de carte 16 px (12 px en mobile).
- Thèmes clair et sombre (suit le système, bascule dans les réglages). Contraste AA minimum.

## Palette des graphiques

- Catégorielle (8 teintes, ordre fixe, lisible en daltonisme) :
  `#2563eb #0d9488 #d97706 #7c3aed #db2777 #65a30d #0891b2 #737373` (la dernière = « Autres »).
- Une même catégorie garde la **même couleur dans toute l'application** (ex. HTTP toujours la même teinte) :
  mapping centralisé dans `ui/src/charts/palette.ts` (`colorFor`), jamais une couleur choisie dans une vue.
- Protocoles : une teinte par famille, les protocoles le plus souvent vus ensemble ont la leur. Bleu HTTP ;
  sarcelle sessions chiffrées (TLS, QUIC, SSH) ; ambre DNS ; violet SMB ; cyan NetBIOS (et NBNS) ; vert
  configuration et administration (DHCP, SNMP, trames de gestion Wi-Fi) ; rose transport sans application
  identifiée (autre TCP, autre UDP, ICMP) ; gris « Autres ». La légende et l'infobulle nomment les membres d'une
  famille. Une nuance claire ou foncée d'une même teinte ne distingue pas deux séries : vérifié au validateur de
  palette, aucune ne garde l'écart minimal en clair et en sombre.
- Catégories d'adresses : LAN, Public, Broadcast, Multicast, Link-local, Loopback, CGNAT, puis « Autres » en gris
  (réservées, non spécifiées, hôtes regroupés) — couleur définie une seule fois
  (`ADDRESS_CATEGORIES`), une seule légende (`components/AddressLegend.tsx`) dans Connections et Network.
- Parties sans couleur attitrée (systèmes d'exploitation, valeurs de la capture) : `rankColor(i)`, la palette dans
  son ordre, jamais recyclée ; au-delà de sept parties, les suivantes sont regroupées en **une seule** partie
  « Autres » grise (donut des systèmes de SMB).
- Dans un même graphique, deux séries ou parts n'ont **jamais la même couleur** (deux pastilles identiques sous
  deux noms) :
  - les membres d'une famille de teinte sont tracés en **une seule série** nommée d'après eux (« TLS, QUIC »,
    « DHCP, SNMP », « Autres TCP, Autres UDP ») : graphique de trafic de l'Overview (`familySeries`) ; un filtre
    (liste de protocoles) peut lister les membres séparément, avec la pastille de leur famille ;
  - les parts d'un donut passent par `distinctColors` : une part dont la couleur est déjà prise reçoit la
    première couleur de la palette que le graphique n'utilise pas (méthodes DELETE et CONNECT, « Sans
    ServerHello » et versions regroupées de TLS) ; le gris reste à une seule part.
- Couleurs par catégorie d'une vue (méthodes et classes de statut HTTP, versions TLS) : dans `palette.ts` aussi
  (`HTTP_METHOD_COLORS`, `HTTP_STATUS_COLORS`, `tlsVersionColor`), jamais dans la vue ; les classes de statut
  restent à au moins 15 d'écart (OKLab x 100) deux à deux, succès en vert.
- Couleur des barres (`BarList`) : une barre n'a de teinte que si sa ligne est une catégorie de la palette
  (protocole, catégorie d'adresse, sens d'une paire, classe de statut HTTP, méthode HTTP). Un classement d'une
  seule série (noms, ports, constructeurs, EtherTypes, pays, suites, agents) garde le gris neutre par défaut de
  `BarList` (`NEUTRAL`) ; « Autres » et « inconnu » prennent `OTHER_COLOR` estompé (`muted`). Un état signalé
  (scanner SIP) prend la couleur sémantique d'avertissement, avec son libellé.
- Séquentielle (cartes choroplèthes, heatmaps) : une seule teinte de bleu en 5 paliers.

## Choisir le bon graphique

| Besoin | Graphique | Règles |
|---|---|---|
| Part de ≤ 5 catégories | donut | libellés dans la légende, pas sur le graphique ; total au centre, nombre et unité accordée (`DonutTotal`, tous les donuts : DNS, HTTP, TLS, SMB) ; le total compte des entités distinctes (hôtes), pas la somme des parts si une entité peut être dans deux parts |
| Part de > 5 catégories | barres horizontales (`BarList`, HTML) | top 10 + « Autres », libellé tronqué + infobulle, valeur toujours entière |
| Évolution temporelle | aires empilées / lignes | ≤ 2 000 points, zoom par brush, échelle lin/log |
| Deux dimensions croisées | heatmap | (remplace les nuages de bulles) |
| Répartition géographique | carte choroplèthe + liste top pays | pas de points superposés illisibles |
| Relations entre hôtes | graphe sigma.js | voir « Graphes » |
| Flux entre top N extrémités | chord d3 (≤ 15 nœuds) | sous 768 px : remplacé par une liste classée |
| Termes fréquents | liste classée avec barres | **pas de nuage de mots** |

Interdits : camemberts 3D ou avec ombre, nuages de mots, légendes tronquées sans infobulle,
graphique vide sans état vide explicite.

## Implémentation des graphiques

- ECharts avec `renderer: 'svg'` (permet les tests de chevauchement sur le DOM), encapsulé dans
  un composant unique `<Chart option=... />` qui gère `ResizeObserver`, thème clair/sombre,
  états chargement / vide / erreur, et la palette.
- Hauteurs fixes par type (donut 240 px, barres `min(40 px x n, 400 px)`, série temporelle 320 px)
  pour éviter les sauts de mise en page.
- `grid.containLabel: true`, `axisLabel.hideOverlap: true`, `labelLayout.hideOverlap: true`,
  libellés d'axe tronqués à 24 caractères avec infobulle.
- Légendes : en dessous du graphique quand **son conteneur** fait moins de 1024 px de large, à droite au-delà
  (la largeur de la carte compte, pas celle de la fenêtre : sidebar et grilles la réduisent) ; `type: 'scroll'` si
  trop d'entrées.
- Infobulles : valeur formatée + pourcentage + unité.

## Graphes (onglets Network, DNS, Credentials)

- sigma.js + graphology, mise en page ForceAtlas2 dans un Web Worker, figée après convergence.
- Libellés affichés seulement pour les nœuds principaux (`labelRenderedSizeThreshold`, `labelDensity`)
  et au survol ; jamais tous les libellés en même temps.
- Agrégation par défaut au-delà de 150 nœuds : hôtes publics regroupés par pays (nœud cluster dépliable).
- Panneau latéral de détail au clic ; recherche qui centre et met en surbrillance ; export PNG/SVG.
- Les tailles de nœuds sont bornées (min 4, max 18 px) ; les arêtes sont fines et semi-transparentes.

## Mise en page et responsive

Points de rupture : `sm` 640, `md` 768, `lg` 1024, `xl` 1280, `2xl` 1536.

- **≥ 1024 px** : sidebar fixe 240 px (repliable en 56 px icônes seules), contenu fluide max 1600 px.
- **< 1024 px** : sidebar en tiroir (bouton menu dans l'en-tête).
- Grilles de cartes : 1 colonne (< 640), 2 (≥ 640), 3 (≥ 1024), 4 (≥ 1280). Exception : la bande de chiffres
  clés (`StatCard`) garde 2 colonnes sous 640 px (`grid-cols-2`) : une valeur courte par carte, et une colonne
  doublerait la hauteur de la bande avant la première donnée.
- Rangée de graphiques : `grid` avec `minmax(320px, 1fr)` ; jamais de largeur fixe en px supérieure à 320.
- Barres de filtres (bascules + recherche) : retour à la ligne propre (`flex-wrap`, `gap-2`) ;
  sous 768 px, les bascules passent dans un menu « Filtres », et un choix exclusif de plus de trois options
  (`SegmentedControl`) devient une liste native sur sa propre ligne (versions TLS). Le placeholder d'une recherche
  tient dans son champ à toutes les largeurs, en et fr (vérifié par les captures) : il nomme ce qu'on cherche, sans
  phrase.
- Filtres d'une carte (recherche `SearchInput`, bascules, listes, puces de filtre actives) : dans la bande
  `filters` de l'en-tête de `Card`, sous le titre ; les options d'affichage (tri, Top N, mode, résolution des
  noms) restent dans `actions`, à droite du titre. Seuls les filtres qui s'appliquent à plusieurs cartes (Open
  Ports) restent sous l'en-tête de page. Une bande de filtres commence par sa recherche quand la liste se
  cherche (adresse ou nom : Hosts, Network, Servers) ; les bascules d'un ensemble passent par `FilterBar`, et
  les bascules propres à la vue hors de l'ensemble (Network : orphelins, IPv6) par son `extra`, qui les range
  avec les autres dans le menu « Filtres » sous 768 px. Un choix exclusif parmi plus de trois valeurs de la
  capture (types, hôtes, suites) reste une liste native, comme dans Pictures, TLS et Hosts.
- Tableaux : en-tête collant, virtualisés (TanStack Virtual) au-delà de 200 lignes (`useVirtualList`, commun aux
  listes virtualisées : rangées mesurées entre deux espaceurs, l'en-tête collant comme `scrollMargin`), colonnes
  redimensionnables à la souris et au clavier (poignée focusable `role="separator"` par colonne : flèches, Maj pour
  un grand pas, Début et Fin ; largeur annoncée dans une région live ; 48 à 960 px sauf bornes de la colonne ;
  la poignée porte le nom visible de sa colonne, `meta.label` pour un en-tête dessiné par une fonction, jamais
  l'identifiant ; colonne d'icônes ou d'actions : `enableResizing: false` ; vérifié par les captures) ;
  sous 768 px, cartes empilées (`DataTable cards` : colonnes `meta.card` `title` et
  `action` sur la première ligne, `block` sur une ligne à elle sans libellé visible (badges, bannières), les
  autres en paires courtes « libellé valeur » qui se partagent les lignes (`meta.wrap` : texte long sur une ligne à
  lui, renvoyé à la ligne au lieu d'être tronqué), `hidden` omises ; une paire ou un bloc
  sans valeur est omis de sa carte, valeur vide ou `meta.empty`), sinon défilement
  horizontal **à l'intérieur** du conteneur du tableau (la page elle-même ne défile jamais horizontalement),
  signalé sous le tableau tant que des colonnes sont hors de vue (« Faire défiler sur le côté… » ; pas pour un
  dépassement de 12 px au plus, qui ne cache que la marge de la dernière cellule).
  Le point de rupture est `MD_QUERY` (`lib/useMediaQuery.ts`), jamais redéfini dans une vue. Un tableau dont les
  lignes se déplient (DNS, Servers) reste fait main : les paires DNS suivent la largeur de leur carte
  (`useElementWidth`, seuil où leurs colonnes tiennent), comme les chemins de Credentials ; Servers passe en cartes
  sous `MD_QUERY`, comme `DataTable`.
- **Pas de tri sous `md` en mode cartes** : une carte n'a pas d'en-tête de colonne ; les cartes gardent l'ordre de
  l'API (ou du contrôle de tri de la vue, dans `actions`, valable pour les deux modes). Une liste paginée par le
  serveur (« Charger la suite ») ne trie pas non plus ses colonnes côté client (`enableSorting: false`).
- **Pas de défilement imbriqué sous 768 px** : une liste de cartes (`DataTable cards` non virtualisée,
  `ExpandableList`) s'écoule dans la page, pages suivantes sur demande (« Charger la suite ») ; à partir de 768 px,
  seule une liste longue défile dans son panneau (une `ExpandableList` complète d'au plus 25 lignes s'écoule aussi ;
  un `DataTable flow`, liste paginée par le serveur avec « Charger la suite » dessous, s'écoule tant qu'il n'est
  pas virtualisé, Open Ports).
  À toute largeur, le détail déplié d'une ligne n'est jamais une zone à hauteur fixe avec sa propre barre : un texte
  brut borné (message SSDP, SIP) passe à la ligne en entier (`whitespace-pre-wrap`), une sous-liste montre une
  première page puis « Charger la suite » ou « Tout afficher » (transactions d'une paire DNS, détails MQTT).
- Le document ne défile jamais : seule la colonne `#main` défile (et la liste de la sidebar), puis les
  panneaux internes (tableaux, listes). `html` et `body` masquent leur débordement par sécurité, mais un
  débordement reste un bogue. Un conteneur qui défile est positionné (`relative`) dès qu'il peut
  contenir autre chose que du texte : sinon un élément `absolute` sans ancêtre positionné (un libellé
  `sr-only`, par exemple) s'en échappe à sa position statique et allonge la page ou le conteneur parent.
- Texte long (URL, noms DNS, hash) : `truncate` + infobulle + bouton copier ; police mono pour IP, ports, hash.
- La sidebar affiche le nombre d'éléments par onglet (badge neutre, compteurs des modules de la session entière,
  ceux de l'Overview, même sous plage), estompe les onglets à 0. « Captures » (la
  liste de toutes les sessions) est en tête, sans intitulé de groupe : il n'appartient pas à la session ouverte
  (groupe « Session »). L'entrée active est défilée en vue dans la liste (sans faire défiler la page) à chaque
  changement de vue, de session ou de repli.

## Composants communs (`ui/src/components/`)

`AppShell`, `Sidebar`, `PageHeader` (titre, sous-titre, actions), `Card`, `StatCard`, `Chart`,
`DataTable`, `FilterBar` (bascules avec compteurs, recherche, Tout activer / Tout désactiver),
`Toggle`, `Badge`, `Tabs`, `Endpoint` (IP:port + drapeau + nom résolu), `SecretValue`
(masqué, révéler, copier), `CopyButton`, `EmptyState`, `ErrorState`, `Skeleton`, `Pagination`,
`BarList`, `Timestamp`, `SearchInput`.
Une vue n'invente pas de composant visuel ad hoc s'il en existe un. En particulier :

- toute adresse IP passe par `Endpoint` (DTO ou adresse seule ; `show` : `name` par défaut, `address`,
  `both`, `stacked` ; `copy` dans les panneaux de détail). Elle ouvre la fiche de l'hôte (P5.12) grâce au
  `HostLinkContext` posé par le layout de session (`components/hostLink.ts`), sans toucher aux vues ; dans
  un élément déjà interactif (ligne cliquable de `DataTable`, ligne sélectionnable de `BarList`, ligne de
  `ExpandableList`, tout bouton ou lien parent), elle reste du texte : mode sans lien automatique, ou
  `link={false}` / `NoHostLink` ;
- toute copie passe par `CopyButton` (icône 16 px, cible 32 px, « Copier <nom> » puis « Copié ») ;
- toutes les barres horizontales avec valeurs passent par `BarList` (libellé tronqué + infobulle,
  valeur jamais tronquée, segments pour les deux sens d'une paire, lignes cliquables pour filtrer) ;
- toute heure de paquet affichée passe par `Timestamp` (`<time>`, heure locale ISO, infobulle à la
  microseconde avec le fuseau) ; dans un texte (infobulle, phrase), `formatTimestamp`. Elle prend la couleur du
  texte qui l'entoure, sans la forcer : dans une colonne (de `DataTable` ou d'une `ExpandableList` en colonnes),
  la couleur des valeurs ; dans une ligne de détails secondaire (`text-muted`), celle de la ligne ;
- `StatCard` : libellé, valeur et indication tronqués avec leur texte entier en infobulle.
- Infobulle d'un `Badge` : une ligne, ses retours à la ligne marqués comme tout caractère de contrôle (ADR-048) ;
  `multilineTitle` seulement pour une infobulle composée par la vue (Open Ports), jamais pour un texte de la capture.
- Liste vide sous une recherche ou un filtre : la mention dit qu'aucun élément ne correspond (« Aucun serveur DNS ne
  correspond à la recherche ou aux catégories »), jamais qu'aucun n'a été détecté.
- sous une plage horaire, la mention d'une valeur repliée à l'import (compteurs, première et dernière vue) a
  **une seule forme** : « Session entière » (majuscule initiale), en texte estompé, à part de la valeur, jamais
  entre parenthèses ni fondue dans un libellé (`components/WholeSession.tsx`). Colonne : `WholeSessionHeader`
  (en-tête court, mention sur une seconde ligne ; dans une `DataTable`, `wholeSessionHeader(label, ranged)`),
  aussi pour un titre de carte (EtherTypes). Carte, détail ou ligne de compteurs : `WholeSessionValue` (la
  valeur, puis la mention qui passe à la ligne si la place manque) ou `WholeSessionLine` (sous un compteur,
  `inline` dans une ligne de détails). Infobulle : la mention sur sa propre ligne (Open Ports). La colonne est
  assez large pour la mention sur une ligne (non rognée à 768 px, pas sur deux lignes à 1280 px) ;
- toute adresse MAC passe par `MacAddress` (DTO : classe, constructeur, copie) ou `MacText` (texte
  seul) ; tout filtre actif retirable par `FilterChip` ; toute liste de lignes dépliables paginée par
  `ExpandableList` ; tout filtre texte est temporisé par `useDebounced` (`lib/useDebounced.ts`).

## États

Chaque bloc a trois états soignés : chargement (squelette de la taille finale), vide
(icône lucide neutre + phrase courte, ex. « Aucun serveur LDAP détecté »), erreur (message + Réessayer).

Une erreur non rattrapée dans une vue affiche `RouteError` (`defaultErrorComponent` du routeur), jamais
l'écran par défaut de TanStack Router : message court, l'erreur elle-même, « Recharger » et « Copier les
détails » (erreur, stack, motif de route sans identifiant de session, user agent ; aucune donnée de
capture). La navigation reste utilisable autour. Une build release n'a pas de devtools : c'est le seul
moyen de diagnostiquer un bug du desktop.

## Langues et formats

L'interface existe en anglais et en français ; la langue se change à chaud dans Paramètres (sans
rechargement : vues montées, graphiques et données déjà en cache suivent). Toute chaîne visible passe
par les dictionnaires `ui/src/i18n/` (clés identiques en `en` et `fr`, mêmes paramètres `{{…}}`) ; les
chaînes d'une vue sont à côté d'elle, dans `ui/src/views/<dossier>/<id>.i18n.ts`, et rassemblées dans les
dictionnaires par le registre des vues (ADR-035).

Tout formatage passe par `ui/src/lib/format.ts`, jamais par `Intl`, `toFixed` ou `toLocale*` dans
une vue :

| Donnée | Anglais | Français | Fonction |
|---|---|---|---|
| Nombre, compteur | `12,345` | `12 345` (espace fine insécable) | `formatCount`, `formatNumber` |
| Compteur court (axes) | `12.4K` | `12,4 k` | `formatCompact` |
| Taille | `1.5 KiB` | `1,5 Kio` (unités IEC, `o` pour l'octet) | `formatBytes`, `formatByteCount`, `formatRate` |
| Pourcentage | `12.5%` | `12,5 %` | `formatPercent`, `formatShare` |
| Date et heure de capture | `2026-11-08 14:03:12` | identique | `formatTimestamp`, `formatDate`, `formatPeriod` |
| Date hors capture (base GeoIP) | `Nov 8, 2026` | `8 nov. 2026` | `formatLongDate` |
| Durée | `2 d 03 h`, `12 min 05 s` | `2 j 03 h`, `12 min 05 s` | `formatDuration`, `formatLatency` |
| Libellé : valeur | `Total: 3` | `Total : 3` | `labelled`, `colon` |

- Heures : format ISO 24 h dans les deux langues, dans le fuseau local affiché à côté (« Heures en
  Europe/Paris ») ; jamais de AM/PM ni de nom de mois pour un horodatage de paquet : une heure reste
  non ambiguë et se compare d'une vue à l'autre.
- Les nombres passés à `t()` sous un nom de quantité (`count`, `total`, `shown`, `n`, `max`…, liste
  `QUANTITY_KEYS` de `ui/src/i18n/index.ts`) sont formatés selon la langue ; un identifiant (port,
  numéro de séquence, mode hashcat, code de statut) garde ses chiffres bruts. Le formateur des
  quantités remplace celui d'i18next : pas de spécificateur `{{x, number}}` dans les dictionnaires.
- Pluriels : les dictionnaires écrivent les suffixes i18next `_one` / `_other`. Le français a aussi
  une catégorie CLDR `many` (à partir d'un million) : `withManyForms` (`ui/src/i18n/index.ts`) ajoute
  au chargement `_many` = `_other` pour chaque clé française, sans quoi i18next retomberait sur
  l'anglais. Un texte qui contient un nombre variable passe toujours par un pluriel.
- Typographie française : espace insécable avant `:` `;` `?` `!`, guillemets `« »` avec espaces
  insécables, apostrophe droite `'` partout, points de suspension `…`. Vérifié par `i18n.test.ts`.
- Terminologie : *host* = hôte, *flow* = flux, *capture* = capture, *chunk* = chunk, *credentials* =
  identifiants, *handshake* = négociation (TLS) ou handshake (export hashcat), *first/last
  seen* = première/dernière activité (hôtes, serveurs, conversations), *settings* = Paramètres.
- Les tests `ui/src/i18n/` échouent sur un texte écrit en dur dans un composant (texte JSX, `title`,
  `aria-label`, `placeholder`, noms des options de graphique, phrase dans une chaîne), sur une valeur
  française identique à l'anglaise hors sigles, noms de protocoles et mots identiques listés, et sur
  un deux-points collé à un libellé (`labelled()`).

## Accessibilité

Navigation clavier complète, focus visible (`ring-2` accent), rôles ARIA sur bascules et onglets,
cibles tactiles ≥ 32 px, pas d'information portée uniquement par la couleur.

## Tests visuels (obligatoires pour toute vue)

`./x.sh shots [vue]` lance l'UI sur une session de fixtures et, pour chaque vue, en largeurs
375, 768, 1280 et 1920, en clair et en sombre :

1. enregistre `.artifacts/screens/<vue>-<largeur>-<theme>.png` ;
2. échoue si `document.documentElement.scrollWidth > window.innerWidth` (débordement horizontal), si le
   document défile (`document.scrollingElement` ou `body` plus haut ou plus large que la fenêtre, y compris
   `#main` défilé jusqu'en bas) ou si un élément `absolute` sort de son conteneur de défilement ;
3. échoue si deux éléments `text`/`tspan` d'un même graphique SVG ont des boîtes qui se recouvrent
   (tolérance 1 px), ou si un libellé sort de son conteneur ;
4. échoue si un élément marqué `data-testid="truncatable"` n'a pas d'attribut `title`.
5. échoue si le placeholder d'un champ visible et vide est plus large que le champ (mesuré avec sa police).

Chaque vue est aussi capturée en français (`.artifacts/screens/fr/<vue>-<largeur>-light.png`, thème clair
seulement : la longueur des textes ne dépend pas du thème) avec les mêmes vérifications : la vue est
ouverte en anglais, la langue changée dans Paramètres sans rechargement, puis la vue rouverte par
l'historique. `./x.sh shots <vue> en|fr` limite à une langue (défaut : les deux).

Les captures d'une vue sont déclarées dans `ui/tests/visual/views/<vue>.spec.ts` (`defineShots` : chemin,
réponses simulées, vérifications propres à la vue, secrets jamais affichés) ; le déroulé commun et ces
assertions sont dans `ui/tests/visual/support/shots.ts`. Une nouvelle vue ajoute son fichier, rien d'autre.

L'agent `ui-reviewer` relit ensuite les captures produites.

`./x.sh shots` (quelle que soit la vue, ou seul avec `./x.sh shots desktop`) lance ensuite le test de
fumée desktop `ui/tests/desktop` sous WebKit et Chromium : `Object.prototype` gelé comme le fait Tauri,
faux `window.__TAURI_INTERNALS__`, CSP de la fenêtre (`tauri.conf.json`) servie en en-tête, puis dialogue
d'import natif, Overview, Sources et Network (worker de disposition, sigma en WebGL). Il échoue sur toute
erreur de page ou de console et sur tout écran d'erreur de route. Le WebKit de Playwright et ses
bibliothèques sont téléchargés une fois dans le volume de cache (`scripts/ct/webkit.sh`).

## Défauts observés dans les références, à ne pas reproduire

- Libellés de graphe empilés et illisibles (Network, DNS) -> agrégation + libellés à la demande.
- Camemberts avec ombre et légendes coupées (« Broadcas », « Multicas ») -> donut plat ou barres.
- Nuage de mots « 3D » illisible (HTTP) -> listes classées.
- Grands blancs et graphiques vides (Open Ports) -> états vides explicites, mises en page en grille.
- Emoji dans les titres de cartes et les nœuds (Servers, Network) -> icônes lucide.
- Images de tailles très variables posées sans grille (Pictures) -> grille régulière de vignettes.
