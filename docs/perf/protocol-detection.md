# Reconnaissance par contenu et STARTTLS (P6.11, ADR-056)

Coût mémoire et CPU des flux en attente de verdict (`netsift_analyze_core::detect`) et du suivi en clair
jusqu'au passage en TLS. Chiffres des tests `detect::tests::hostile_segments_apply_the_rules_a_bounded_number_of_times`
et `detect::tests::one_byte_segments_are_bounded_in_memory` (Rust 1.99.1, x86-64, build de test).

## Mémoire : un flux en segments d'un octet

Serveur `220-` + 500 octets + `\r\n` répété 15 fois (accueil incomplet), un octet par segment, puis un client
qui envoie 8 191 `x`, un par segment.

| | Segments gardés | Tas du flux |
|---|---|---|
| Avant (première revue de P6.11) | 15 781 | 2 301 Kio |
| Après | 64 | 10,1 Kio |

- Les octets ne sont gardés qu'une fois, dans le tampon de leur sens (8 Kio au plus chacun, capacité plafonnée à
  8 Kio) ; un segment à rejouer n'est plus qu'une position (32 octets : instant, trame, chunk, sens, longueur).
- Au plus 64 segments par flux (`MAX_SEGMENTS`) : au-delà, les données d'un même sens prolongent le dernier segment
  (avec le contexte de son dernier morceau, comme un segment réassemblé), un changement de sens rejette le flux.
  Le compte vaut aussi pour une table qui ne rejoue pas (`core`), pour que toutes rendent le même verdict.

## CPU : nombre d'applications des règles par flux

Chaque application relit les tampons (8 Kio au plus par sens) ; le coût d'un flux est donc borné par le nombre
d'applications, compté par `TcpSniffer::evaluations` (tests seulement).

| Scénario | Avant (deuxième revue) | Après |
|---|---|---|
| Accueil de 15 lignes en un segment, puis 8 191 segments client `\n` | environ 8 200, une par segment (3,34 s debug, 246 ms release par table) | 18 |
| Même accueil octet par octet, puis les mêmes segments client | environ 8 200 | 34 |
| 8 192 segments `\n` d'un octet (keep-alive SIP) | environ 8 200 (575 ms debug) | 3 (rejeté à 1 024 octets) |
| Tête SIP de 1 000 lignes courtes, une par segment | une par ligne | au plus 12 |

Les règles indiquent ce qu'elles attendent (`Wake`) : une fin de ligne du côté qui doit parler (l'accueil et la
réponse du serveur, la commande du client), la ligne vide qui termine une tête SIP, la longueur annoncée d'un
message, les premiers octets d'une enveloppe BER, un octet autre qu'une fin de ligne après des keep-alive. Les
données de l'autre côté ne les réappliquent pas, sauf la première donnée d'un sens, une ligne qui franchit un
nouveau multiple de 512 octets (une ligne trop longue rejette) et un tampon plein. Plus de 512 octets de
keep-alive en tête rejettent le flux. Aucune allocation par ligne.

## Bornes par analyseur et par shard

Six analyseurs tiennent une table de reconnaissance (`core`, `ports`, `credentials`, `ftp`, `sip`, `tls`), les cinq
derniers avec les positions des segments à rejouer :

| Élément | Taille | Borne |
|---|---|---|
| Flux en attente | 112 o + tampons (≤ 2 × 8 Kio) + positions (≤ 2 Kio) | 1 024 flux (`MAX_PENDING`) et 1 Mio de données (`MAX_TABLE_BYTES`) par table |
| Verdict gardé jusqu'à la fin du flux | 24 o par entrée (plus la table de hachage) | un par flux TCP sans port connu |
| Essais UDP (`UdpTries`) | 16 o par entrée | un par flux UDP sans port connu examiné (`core`, `ports`, `credentials`, `sip`) |
| Suivi STARTTLS en clair (`tls`) | 144 o + deux lignes partielles (≤ 512 o chacune) | 4 096 connexions (`MAX_CLEAR_FLOWS`) |

Le budget `MAX_TABLE_BYTES` ne compte que les données, identiques dans toutes les tables, pour qu'elles rejettent
les mêmes flux ; une première livraison plus grande que le budget compte pour 8 Kio (ce qui est lu). Pire cas
d'une table : 1 Mio de données (au plus 2 Mio de capacité), 2 Mio de positions et environ 150 Kio d'en-têtes, soit
environ 23 Mio par shard pour les six tables, plus environ 5 Mio de suivi STARTTLS. Ces bornes sont par shard :
au-delà, un flux n'est pas reconnu, et le résultat peut dépendre du nombre de shards. Les tables ne reçoivent pas
toutes les mêmes flux (FTP n'examine pas les canaux de données qu'il a appariés, TLS pas un flux qui commence par du
TLS) : une fois une borne atteinte, deux analyseurs peuvent donc rendre des verdicts différents sur un même flux ; en
deçà, le verdict est le même partout. En pratique, un flux binaire
(TLS, RTP...) est rejeté sur son premier segment, et un flux reconnu libère ses tampons dès le verdict.

UDP : un flux sans port connu n'est examiné que sur ses 4 premiers datagrammes (`UDP_TRIES`), puis sur tous s'il a
été reconnu ; SIP n'est tenté que sur un datagramme qui commence par une majuscule, SNMP que sur `0x30`.
