# Reconnaissance par contenu et STARTTLS (P6.11, ADR-056)

Coût mémoire et CPU des flux en attente de verdict (`netsift_analyze_core::detect`) et du suivi en clair
jusqu'au passage en TLS. Tailles relevées par `detect::tests::one_byte_segments_are_bounded_in_memory_and_time`
(Rust 1.99.1, x86-64, build de test).

## Pire cas forgé : un flux en segments d'un octet

Serveur `220-` + 500 octets + `\r\n` répété 15 fois (accueil incomplet), un octet par segment, puis un client
qui envoie 8 191 `x`, un par segment.

| | Segments gardés | Tas du flux | Temps (debug) |
|---|---|---|---|
| Avant (revue de P6.11) | 15 781 | 2 301 Kio | 5,4 s |
| Après | 64 | 10,1 Kio | 9 ms |

Ce qui a changé :

- les octets ne sont gardés qu'une fois, dans le tampon de leur sens (8 Kio au plus chacun, capacité plafonnée à
  8 Kio) ; un segment à rejouer n'est plus qu'une position (32 octets : instant, trame, chunk, sens, longueur) ;
- au plus 64 positions par flux (`MAX_SEGMENTS`) : au-delà, les données d'un même sens prolongent le dernier
  segment (comme le réassembleur), un changement de sens rejette le flux ;
- les règles ne sont réappliquées que si les nouvelles données peuvent changer le résultat : première donnée d'un
  sens, fin de ligne, ligne qui franchit un nouveau multiple de 512 octets (une ligne trop longue rejette),
  longueur annoncée d'un message SIP atteinte, enveloppe BER (contrôle des seuls en-têtes) ; plus aucune
  allocation par ligne. Le coût d'un flux est linéaire en ses octets.

## Bornes par analyseur et par shard

Six analyseurs tiennent une table de reconnaissance (`core`, `ports`, `credentials`, `ftp`, `sip`, `tls`) :

| Élément | Taille | Borne |
|---|---|---|
| Flux en attente | 88 o + tampons (≤ 2 × 8 Kio) + positions (≤ 2 Kio) | 1 024 flux (`MAX_PENDING`) et 1 Mio de données et positions (`MAX_TABLE_BYTES`) par table |
| Verdict gardé jusqu'à la fin du flux | 24 o par entrée (plus la table de hachage) | un par flux TCP sans port connu |
| Essais UDP (`UdpTries`) | 16 o par entrée | un par flux UDP sans port connu examiné (`core`, `ports`, `credentials`, `sip`) |
| Suivi STARTTLS en clair (`tls`) | 144 o + deux lignes partielles (≤ 512 o chacune) | 4 096 connexions (`MAX_CLEAR_FLOWS`) |

Pire cas d'une table : 1 Mio compté, au plus environ 2 Mio avec la marge de capacité des tampons et l'en-tête des
1 024 flux, soit environ 13 Mio par shard pour les six tables, plus environ 5 Mio de suivi STARTTLS. Ces bornes
sont par shard (comme `MAX_PENDING`) : au-delà, un flux n'est pas reconnu, et le résultat peut dépendre du nombre
de shards. En pratique, un flux binaire (TLS, RTP...) est rejeté sur son premier segment, et un flux reconnu
libère ses tampons dès le verdict.

UDP : un flux sans port connu n'est examiné que sur ses 4 premiers datagrammes (`UDP_TRIES`), puis sur tous s'il a
été reconnu ; SIP n'est tenté que sur un datagramme qui commence par une majuscule, SNMP que sur `0x30`.
