# Performance : ARP

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Pire cas forgé et plage temporelle (P6.6a, 2026-12-19, `perf/files-local`)

Jeu forgé (`arp::tests::timings`, ignoré, mode release, store seul) : 1 000 000 messages de liaison sur
7 jours, dont la moitié de couples (IP, MAC) tous distincts (balayage d'émetteurs usurpés) et la moitié
revendiquant 192.168.1.1 depuis 250 001 adresses MAC, plus un réseau de 200 machines ; 750 016 liaisons.
Plages : session entière, 1 h au milieu, moitié centrale, 6 jours sur 7.

**Bruit** : machine chargée par trois autres agents qui compilaient (charge de 20 à 60). Chaque chiffre est
la médiane de 3 appels d'une passe ; deux passes après. Les requêtes non modifiées (`kinds + period`,
`messages`) varient d'un facteur 2 à 7 d'une passe à l'autre : seuls les écarts d'un ordre de grandeur sont
significatifs.

| Requête (ms) | entière avant / après | 1 h avant / après | moitié avant / après | 6 jours après |
|---|---|---|---|---|
| liaisons, page + total | 3 / 12-13 | **3 870** / 182-307 | **1 940** / 235-351 | 205-238 |
| filtre « conflits », page | 1 / 2-5 | **23 300** / 272-652 | **18 700** / 220-562 | 218-562 |
| filtre « conflits », total | 334 / 292-506 | **95 800** / 264-274 | non mesuré / 180-383 | 336-770 |
| recherche (`q`), page + total | 510 / 482-539 | 196 / 408-693 | 300 / 843-995 | 303-422 |
| conflits (`/arp/conflicts`) | 911 / 671-788 | 538 / 128-301 | 931 / 377-441 | 411-435 |
| chiffres (`/arp/stats`) | 537 / 482-539 | 267 / 99-189 | 521 / 523-621 | 281-411 |
| émetteurs les plus actifs | 100 / 0,2 | 5 / 14-25 | 210 / 1 015-1 178 | 571-1 288 |

La mesure « avant » de la plage de 6 jours a été abandonnée (filtre « conflits » de plus de 90 s par appel).
Les lignes « recherche » et « émetteurs » ne mesurent que la charge : comparaison entrelacée (même moment,
script Python sur des copies des bases, médiane de 3), recherche à la moitié 393 ms avant (anciens index,
`LIKE`) contre 285 ms après ; le code des émetteurs sous plage n'a pas changé (`kinds + period`, non modifié
non plus, passe de 101 à 437-618 ms à la moitié entre les passes).

Ce qui a compté (migration 2700, index couvrants de `arp_bindings`) :

- **Filtre « conflits » sous plage** : l'ancien `EXISTS` corrélé testait, pour chaque liaison de la plage,
  les autres liaisons de son adresse, soit 250 000 x 250 000 lectures pour l'adresse revendiquée. Les adresses
  en conflit de la plage sont désormais regroupées une fois (`ip IN (SELECT ip ... GROUP BY ip HAVING
  count(*) > 1)`, index `(ip, first_ts, last_ts)`), et la colonne « conflit » de la page n'est calculée que
  pour les adresses de la page (deux liaisons au plus lues par adresse).
- **Page dans l'ordre de première activité** : index `(first_ts, last_ts, ip, mac)`, la plage et la recherche
  filtrées dans l'index.
- **Conflits** : un seul regroupement par adresse, replié en Rust avec un tas borné par la limite, au lieu
  d'un regroupement trié puis d'un second pour le total.
- **Recherche** : `instr` sur le texte en minuscules au lieu de `LIKE '%q%'` (même repli de casse ASCII,
  les adresses MAC sont stockées en minuscules et les IP sont des IPv4), environ 35 % de moins à plan égal.
- **Émetteurs les plus actifs de la session** : premières entrées de l'index `(messages DESC, ip, mac)`.

Mêmes réponses : test d'équivalence contre les anciennes requêtes (`bindings_answer_like_the_former_queries`,
3 000 liaisons aléatoires, 5 plages, 5 filtres dont des jokers `LIKE`, pages parcourues jusqu'au bout,
conflits aux limites 0, 1, 3 et 100) et réponses de l'API identiques avant et après la migration 2700.

Limites restantes (au-dessus de 300 ms sur ce jeu) : les chiffres, les conflits et la recherche parcourent
toutes les liaisons de la plage (linéaire, environ 0,5 s pour 750 000 liaisons sur une machine chargée) ;
les émetteurs d'une plage large regroupent tous ses messages de liaison (`(binds, sender_ip, sender_mac, ts)`,
environ 1 s pour 500 000 messages). Piste : compteurs par seau temporel comme SIP (ADR-050), si une capture
réelle s'en approche ; une attaque de cette taille est rare sur un réseau local.

## Signes des conflits (P7.8, 2026-12-20, `feat/protocol-followups`)

Jeu forgé (`arp::tests::sign_timings`, ignoré, profil de test : dépendances optimisées, SQLite compris) :
100 adresses revendiquées tour à tour par deux adresses MAC, un message toutes les 40 s (jamais assez proches),
10 000 messages chacune, plus une adresse revendiquée de même par 400 000 messages. Machine chargée par deux
autres agents ; médiane de 3 appels.

| Requête | avant | après |
|---|---|---|
| signes d'une adresse, 10 000 messages | 5 ms | 4 ms |
| signes d'une adresse, 400 000 messages (200 000 lus) | 250 ms | 250 ms |
| `/arp/conflicts`, 100 conflits avec leurs signes (1 000 000 messages lus) | **480 ms** | 120 ms |

Les signes lisent les messages de la période où deux liaisons se chevauchent, au plus `MAX_SIGN_MESSAGES`
(200 000) par adresse : une liste de conflits les lisait pour chacune, soit jusqu'à 100 fois plus. Ce plafond
vaut désormais pour toute la liste (`conflict_signs(..., budget)`) : une fois épuisé, les conflits suivants
sont jugés par le chevauchement de leurs périodes, comme une adresse qui dépasse le plafond. Les signes
dépendent de la plage temporelle : ils ne peuvent pas être calculés en fin d'import.
