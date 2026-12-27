# Connections

Références : `docs/reference/private/connections-1.png`, `docs/reference/private/connections-2.png`.

## But

Qui échange le plus de données avec qui, et où se situent géographiquement les sources et destinations.

## Données

Table `flows` (moteur) agrégée par paire d'extrémités (`conversations` : IP A, IP B, octets A->B, B->A, paquets,
flux, protocoles applicatifs, premier/dernier ts). Classification et pays via `netsift-geo`.
API : `/connections/stats` (top pays source/destination en octets), `/connections/top?n=10|20|50&exclude_dns=`
(matrice pour le chord), `/connections` (paginé, `sort` = bytes, packets, flows, first_ts, last_ts et `order`, filtres from/to/protocol/category).

## Mise en page

1. Deux cartes géographiques côte à côte (empilées sous 1024 px) : « Sources de téléchargement » et
   « Destinations » — choroplèthe (P7.12) : octets par pays sur quatre paliers bleus (`CHOROPLETH`,
   `CHOROPLETH_DARK` en thème sombre), en échelle logarithmique du plus petit au plus grand pays de la carte (un
   seul pays : palier le plus fort) ; pays sans trafic dans un gris neutre bordé (`NO_DATA`, `NO_DATA_DARK`), à au
   moins 2:1 du premier palier dans les deux thèmes ; légende sous la carte (borne basse de chaque palier, « Aucun
   trafic ») ; survol = pays, octets et part, nb d'hôtes ; hauteur proportionnelle à la largeur (375 à 1920 px).
   Sous la carte, top 5 pays en liste, pays inconnu / adresses privées comptés à part (texte), puis, comme
   équivalent texte de la carte, le tableau repliable de tous les pays (pays, octets, part, hôtes ; en-tête
   collant, boîte défilante à partir de 768 px seulement, noms tronqués avec leur titre, part non nulle sous
   0,1 % écrite « < 0,1 % »). Sans hôte géolocalisé : état vide (icône, « Aucun hôte géolocalisé » et la raison),
   pas de carte. Les deux cartes sont alignées en haut. Mêmes données que la liste : filtre temporel respecté
   (ADR-030).
2. Carte « Répartition du trafic entre extrémités » : sélecteur Top 10 / 20 / 50, bascule « Inclure DNS »,
   légende des catégories (Privé, Public, Broadcast, Multicast, Link-local, Loopback).
   - ≥ 768 px : diagramme chord (d3-chord, SVG), max 15 nœuds affichés (au-delà de 15 : top 15 + « Autres »),
     libellés **à l'extérieur**, orientés radialement, tronqués à 18 caractères, sans chevauchement
     (espacement angulaire minimal ; libellés des arcs trop petits masqués et visibles au survol),
     survol d'un arc = mise en évidence de ses rubans + infobulle.
   - < 768 px : liste classée des paires avec barres.
3. Tableau des conversations : De (IP ou nom), Vers, Octets (total et par sens), Paquets, Flux, Protocoles, Durée,
   Première / dernière activité. Une conversation est orientée par l'initiateur : « De » est l'extrémité qui a
   ouvert les flux (client), « Vers » celle qui les a reçus. Dans l'en-tête de la carte (P7.7) : filtres texte
   De / Vers (adresse ou nom, sans casse, Unicode compris), protocole (une étiquette portée par au moins un flux),
   catégories d'adresse (une extrémité au moins), et ordre côté serveur : plus d'octets (défaut), de paquets, de
   flux, activité la plus récente ou la plus ancienne. Pas de tri par clic sur les colonnes : la liste est
   paginée côté serveur.

## Améliorations par rapport à la référence

- Libellés du chord qui débordent et légende tronquée -> libellés gérés, légende complète.
- Cartes à points violets superposés -> choroplèthe + top pays.
- Ajout du sens du trafic et des protocoles dans le tableau.

## Critères d'acceptation

- Fixture avec 30 extrémités -> Top 10 cohérent avec le tri SQL (test API).
- Test visuel : aucun `text` du chord ne se chevauche à 768, 1280, 1920 px.
- `./x.sh shots connections` vert ; `./x.sh shots connections-countries` (pays simulés) montre les deux cartes, leur
  légende et le tableau ouvert sans débordement.
- Paliers : la borne basse de chaque palier de la légende tombe dans ce palier sur la carte (test Vitest).
