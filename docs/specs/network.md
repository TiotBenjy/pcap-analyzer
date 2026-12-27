# Network (carte des communications)

Référence : `docs/reference/private/network.png`.

## But

Visualiser les hôtes et leurs communications, filtrables par protocole, pour comprendre la topologie observée.

## Données

Noeuds = hôtes (`hosts`), arêtes = conversations (`flows` agrégés) avec protocoles applicatifs et volumes.
Classification et pays via `netsift-geo`.
API : `/network/graph?mode=hosts|countries&protocols=&category=&ipv6=&include_orphans=&limit=&expand=`
-> `{ nodes, edges, ... }` déjà **bornés et agrégés** côté serveur (voir ci-dessous et ADR-018 : tables
repliées en fin d'import par l'étape `network`, migration `0900_network.sql`) ;
`/network/node/{ip}` pour le panneau de détail. La résolution des noms est un réglage d'affichage de l'UI
(les noms accompagnent chaque nœud).

## Rendu (sigma.js + graphology)

- ForceAtlas2 dans un Web Worker, figé après convergence ; `nodeReducer`/`edgeReducer` pour le thème et le survol.
- Catégories de nœud (couleur, légende fixe) : LAN, Public, Broadcast, Multicast, Link-local, Loopback, CGNAT,
  Autres. Pas de forme par catégorie ni pour les serveurs (P7.7) : sigma ne dessine que des disques sans programme
  de nœud dédié, et la légende, l'infobulle et le panneau du nœud (rôles serveur) suffisent. Taille de nœud bornée (4–18 px) selon le volume (échelle log).
- **Libellés** : jamais tous affichés. Seuls les nœuds importants (degré ou volume) au repos
  (`labelRenderedSizeThreshold`, `labelDensity` réglés), tous les libellés au survol/voisinage, recherche qui
  centre et surligne. C'est la correction directe du principal défaut de la référence (libellés empilés illisibles).
- **Agrégation** : au-delà de 150 nœuds publics, regroupement par pays en un nœud cluster dépliable
  (double-clic). Les nœuds orphelins (aucune arête après filtrage) masqués par défaut (bascule « Masquer les
  orphelins » comme la référence).
- Arêtes fines, semi-transparentes, épaisseur bornée selon le volume.

## Contrôles (barre supérieure, `flex-wrap`)

Bascules de protocole avec compteurs : DNS, HTTP, HTTPS, SSH, FTP, Telnet, RDP, SMB, TCP, UDP, Autres ;
Tout activer / Tout désactiver ; Masquer les orphelins ; Résoudre les noms DNS ; Afficher IPv6 ;
recherche IP ou nom. Sous 768 px, les bascules passent dans un menu « Filtres ».

## Export de l'image (P7.12, ADR-068)

Sous le graphe (à partir de 768 px, avec WebGL) : « Exporter l'image » PNG ou SVG, le graphe **tel qu'affiché**
(cadrage et zoom courants, couleurs du thème, nœud sélectionné et son voisinage, libellés exactement placés par
le dessinateur ; le survol n'est pas repris). L'UI produit l'image à partir de la scène de sigma (SVG écrit par
l'application, PNG dessiné sur un canevas 2D à l'échelle 2), l'API l'écrit dans le dossier d'exports sous un nom
à elle (`POST /sessions/{id}/exports/graph?format=png|svg`, 16 Mio au plus, SVG limité aux éléments et attributs
que l'UI écrit). Ensuite : « Ouvrir le dossier » (bureau) ou « Télécharger » (web) ; le fichier est listé dans
« Paramètres > Fichiers exportés ». Désactivé avec la raison sur un serveur en lecture seule.

## Panneau de détail (clic sur un nœud)

IP, MAC(s), noms (DNS/NBNS/DHCP), catégorie, pays, rôles serveur (vue Servers, ADR-017), ports ouverts, protocoles, octets entrants/sortants,
nb de pairs, premier/dernier vu ; liens vers les autres onglets filtrés sur cet hôte. `GET /network/node/{ip}` renvoie
`roles_analyzed` (P7.7) : faux pour une session importée avant la vue Servers (ADR-013), le panneau affiche alors
« Rôles serveur non analysés » au lieu de laisser croire que l'hôte n'en a aucun.

## Critères d'acceptation

- Fixture de 200 hôtes publics -> agrégation par pays active, ≤ ~60 nœuds rendus par défaut (test API : le graphe
  renvoyé est borné).
- Aucun chevauchement de libellés au repos (seuls quelques libellés affichés) — vérifié visuellement par `ui-reviewer`.
- Filtrer sur HTTPS ne laisse que les hôtes concernés ; « Masquer les orphelins » retire les nœuds isolés.
- `./x.sh shots network` vert (pas de débordement ; le canvas sigma occupe la zone sans pousser la page).
- Image du graphe : SVG sans autre balisage que celui accepté par l'API, libellés échappés (test Vitest) ; route
  refusée en lecture seule, nom choisi par le serveur, bornes de taille (tests API) ; `./x.sh shots network-export`
  vert (PNG envoyé, fichier proposé au téléchargement).
