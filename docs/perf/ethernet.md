# Performance : Ethernet

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Pire cas forgé et plage temporelle (P6.6a, 2026-12-19, `perf/files-local`)

Jeu forgé (`ethernet::tests::timings`, ignoré, mode release, store seul) : inondation de trames aux adresses
source et destination aléatoires (`macof`) sur 7 jours, une ligne d'adresse par extrémité et une paire par
trame comme les écrit l'analyseur quand chaque adresse est nouvelle, plus un réseau de 200 machines : 1 800 200
adresses, 901 400 paires, 1 000 000 de trames ; environ une adresse universelle aléatoire sur 64 tombe dans un
préfixe enregistré. Plages : session entière, 1 h au milieu, moitié centrale, 6 jours sur 7.

**Bruit** : machine chargée par trois autres agents (charge de 20 à 60), médiane de 3 appels par passe, deux
passes après (dont une avant la lecture des lignes de la page par adresse, qui n'a changé que les pages
d'adresses). Seuls les écarts d'un ordre de grandeur sont significatifs.

| Requête : page + total (ms) | entière avant / après | 1 h avant / après | 6 jours avant / après |
|---|---|---|---|
| unicast par octets | **2 650** / 62-118 | 281 / 154-335 | **5 210** / 92-196 |
| locales par dernière activité | **2 330** / 34-70 | **15 900** / 285 | 729 / 192 |
| VLAN 10 | **7 200** / 0,2-0,3 | **20 700** / 0,2-0,3 | **3 450** / 0,6-0,7 |
| recherche d'un préfixe (`q` OUI) | 297 / 275-581 | 1 320 / 294-303 | 744 / 489-559 |
| recherche d'un fabricant (`q`) | 512 / 614-1 288 | 6 040 / 1 178-2 132 | 1 020 / 925-1 619 |
| paires | 15 / 4-9 | 72 / 29-51 | 206 / 141-238 |
| paires par dernière activité + `q` | **11 950** / 220-450 | 427 / 45-79 | **9 830** / 187-744 |
| paires d'un EtherType rare | **18 400** / 201-409 | 1 810 / 68-159 | **10 700** / 177-749 |
| statistiques (`/ethernet/stats`) | 928 / 323-956 | 855 / 445-764 | 1 090 / 1 064-1 239 |

Restent rapides dans toutes les plages : liste par défaut (6 à 226 ms), filtre par fabricant (moins de 1 ms),
paires d'une adresse (moins de 2 ms).

Ce qui a compté (migration 2700) :

- **`eth_macs` n'a pas de rowid** : SQLite lit la ligne d'une adresse par une recherche dans la clé primaire,
  et, quand une requête lit une colonne absente de l'index qu'elle parcourt, il la lit pour **chaque** entrée
  parcourue, pas seulement pour celles de la page (pas de lecture différée comme pour une table à rowid).
  Les index des clés de tri portent l'adresse juste après la clé (ordre exact du keyset) et toutes les colonnes
  testées par les filtres de classe, de fabricant, de recherche et de plage ; une page trouve ses adresses dans
  l'index puis lit leurs 100 lignes par adresse (locales par dernière activité à 1 h : 2,8 s -> 0,28 s).
- **Filtre VLAN ou EtherType rare** (moins d'un vingtième des trames d'après `eth_vlans` et `eth_types`) : la
  page trouve ses lignes par l'index partiel des lignes étiquetées, ou par un parcours, et les trie, au lieu de
  parcourir l'index de sa clé de tri en lisant l'ensemble JSON de chaque ligne ; le test d'appartenance commence
  par `instr` sur le texte JSON avant `json_each`.
- **Recherche dans les paires** : les adresses des fabricants trouvés forment un ensemble calculé une fois
  (index partiel des adresses nommées), plus de jointure de chaque paire avec ses deux adresses ; `instr` sur le
  texte en minuscules au lieu de `LIKE '%q%'` (même repli de casse ASCII).
- **Compteurs** : regroupés par classe dans un index couvrant (sans plage : trois comptes d'index) ; fabricants
  comptés par les préfixes nommés, la répartition « inconnu » et « locale » déduite des compteurs déjà lus.

Mêmes réponses : test d'équivalence contre les anciennes requêtes
(`lists_and_counters_answer_like_the_former_queries` : 120 adresses de 4 classes, fabricants à casse mêlée,
VLAN, 600 paires, 5 plages, 13 filtres d'adresses x 5 tris et 10 filtres de paires x 4 tris parcourus jusqu'au
bout, répartition des fabricants aux limites 1, 3, 12 et 100) et réponses de l'API identiques avant et après la
migration 2700.

Limites restantes (au-dessus de 300 ms sur ce jeu) : la recherche d'un fabricant ou d'un préfixe parcourt toutes
les adresses (une sous-chaîne ne s'indexe pas : environ 0,3 s par parcours couvrant de 1,8 M adresses au repos,
page et total) ; les statistiques sous plage regroupent toutes les adresses et paires de la plage (environ 0,3 s
au repos pour les adresses à 6 jours, plus les EtherTypes et VLAN des paires). Une inondation `macof` de cette
taille produit 2 M d'adresses en quelques secondes de capture : piste, si le cas se présente, de compteurs par
seau temporel comme SIP (ADR-050).
