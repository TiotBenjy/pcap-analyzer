# Captures découpées en chunks

Objectif : l'utilisateur importe **un dossier** ; NetSift détecte le ou les jeux de chunks,
les ordonne, vérifie la continuité et les analyse comme **une seule capture continue**
(un flux TCP ou une transaction DNS à cheval sur deux fichiers est vu une seule fois).

## Sources à supporter

| Outil | Option | Nommage produit |
|---|---|---|
| dumpcap / Wireshark / tshark | `-b filesize:N`, `-b duration:N`, `-b files:N` (ring buffer) | `prefix_NNNNN_YYYYmmddHHMMSS.pcapng` (défaut) |
| dumpcap ≥ 4.x | `-b nametimenum:2` | `prefix_YYYYmmddHHMMSS_NNNNN.pcapng` |
| editcap | `-c N` / `-i N` | `prefix_NNNNN_YYYYmmddHHMMSS.ext` |
| tcpdump | `-C N` (taille) | `name`, `name1`, `name2`, ... (ou zéro-paddé avec `-W`) |
| tcpdump | `-G N` (rotation temporelle) | nom libre avec motif `strftime`, ex. `cap-%Y%m%d-%H%M%S.pcap` |
| tcpdump | `-G N -C M` (temps et taille) | par période, le nom `strftime` puis sa numérotation `-C` : `cap-1200.pcap`, `cap-1200.pcap1`, `cap-1201.pcap`... |
| tout outil | compression (gzip, zstd, LZ4 frame) | même nom suffixé `.gz`, `.zst` ou `.lz4` |

Extensions acceptées : `.pcap`, `.pcapng`, `.cap`, `.dmp`, sans extension (tcpdump `-C`),
chacune éventuellement suffixée `.gz`, `.zst` ou `.lz4` (insensible à la casse). Le format **et la
compression** sont déterminés par le **magic number**, jamais par l'extension : un `.pcap` compressé
en zstd est lu, un `.pcap.zst` non compressé aussi. Le suffixe de compression ne sert qu'au nommage
(motifs ci-dessous, copie compressée d'un fichier). Le codec détecté (`none`, `gzip`, `zstd`, `lz4`) est
enregistré par chunk (`chunks.codec`, migration 3400, ADR-059) et affiché après le format dans la vue
Sources.

Compression (`netsift_capture::reader`, ADR-029) : décompression en flux, mémoire bornée, progression
sur les octets compressés lus. gzip multi-membres ; zstd (trames concaténées, trames ignorables,
somme de contrôle et taille de contenu déclarée vérifiées, la seconde même sans somme de contrôle,
fenêtre de 32 Mio au plus : `zstd --long` et `--ultra -21/-22` refusés avec la raison) ; LZ4 au format
frame de l'outil `lz4` (blocs indépendants ou chaînés, sommes de contrôle vérifiées ; seul le mot
`0x00000000` termine une trame, `0x80000000` est un bloc vide stocké non compressé, comme dans le
décodeur de référence ; ancien format `lz4 -l` et dictionnaires non pris en charge). Une trame
ignorable en tête doit précéder une trame zstd ou LZ4 : un pcap non compressé ou un flux gzip derrière
elle n'est pas reconnu. Fichier compressé
coupé : `truncated_tail` comme un `.gz` tronqué ; flux corrompu : erreur de lecture du chunk. Limite :
le décodeur zstd ne rend la dernière fenêtre d'une trame qu'à sa fin, et LZ4 un bloc entier (4 Mio par
défaut avec l'outil `lz4`), donc un fichier coupé perd au plus cette quantité avant la coupure ; un
petit fichier coupé avant son premier bloc complet est signalé illisible (`unreadable_chunk`).

## Algorithme d'import d'un dossier

1. **Inventaire** (non récursif par défaut, option récursive) : pour chaque fichier, lire l'en-tête
   et le premier paquet (magic, format, linktype(s), snaplen, précision, `first_ts`). Ignorer les
   fichiers non reconnus en les listant dans le rapport. Fichiers vides : signalés, ignorés.
   Liens symboliques (ADR-059) : un lien vers un fichier n'est inventorié que si sa cible, tous liens
   résolus, est dans le dossier inventorié (forme canonique) ; sinon il est écarté avec une erreur de
   parcours (« symbolic link to a file outside the folder »), sans être ouvert. Les liens vers des
   dossiers ne sont jamais suivis. La surveillance d'un dossier applique la même règle à son listage.
   Un fichier donné directement comme entrée (lien compris) est lu : c'est le choix de l'utilisateur.
2. **Regroupement** en jeux de chunks par motif de nom, dans cet ordre de priorité :
   - `^(?P<prefix>.+)_(?P<num>\d{5,})_(?P<ts>\d{14})\.(?P<ext>[^.]+)(\.(gz|zst|lz4))?$`
   - `^(?P<prefix>.+)_(?P<ts>\d{14})_(?P<num>\d{5,})\.(?P<ext>[^.]+)(\.(gz|zst|lz4))?$`
   - tcpdump `-C` : même nom de base + suffixe numérique final (`cap.pcap`, `cap.pcap1`, ...), avant
     un éventuel suffixe de compression (`cap.pcap1.zst`, tcpdump `-z zstd`)
   - tcpdump `-G` avec `-C` (P7.9) : chaque période recommence sa numérotation `-C` à partir du nom
     `strftime`. Dans un dossier, des noms de base de même forme (chiffres masqués : `cap-#.pcap`) dont les
     fichiers se suivent dans le temps sont les périodes d'une même capture : tous les premiers paquets d'une
     base précèdent tous ceux de la suivante et, quand les derniers paquets sont connus (inventaire avec
     `full_scan`), aucun n'est postérieur au premier paquet de la base suivante. Elles ne forment pas un jeu
     `-C` chacune mais rejoignent le préfixe commun (comme `-G` seul), ordonnées par premier paquet. Des bases
     qui s'entrelacent dans le temps (`eth0.pcap*` et `eth1.pcap*`, deux interfaces) restent des jeux `-C`
     séparés. Conséquences, comme pour `-G` seul : les membres du jeu réuni n'ont plus de numéro de séquence,
     donc un fichier supprimé au milieu n'est signalé que par un trou temporel, s'il dépasse le seuil ; un
     dernier fichier vide ou tronqué (pas encore une capture) part dans les fichiers non groupés. Limites :
     deux captures `-C` successives aux noms de même forme (`run1.pcap*` lundi, `run2.pcap*` mardi) sont aussi
     réunies ; sans `full_scan` (import, surveillance d'un dossier), seuls les premiers paquets sont connus,
     et une série qui commence après le premier paquet du dernier fichier d'une autre série de même forme est
     prise pour sa période suivante, même si ce fichier continue après (deux interfaces dont l'une reste
     muette au début). Pendant une surveillance, chaque passage groupe les seuls fichiers fermés depuis le
     précédent : une période seule y reste un jeu `-C`, plusieurs périodes y sont réunies, et l'ajout
     accepte l'un comme l'autre.
   - sinon : un groupe par préfixe commun ; à défaut, tout le dossier = un groupe.
   Plusieurs groupes détectés -> l'UI propose de choisir (un groupe = une session) ou de tout fusionner.
3. **Ordonnancement** dans un groupe : par numéro de séquence s'il existe, sinon par `first_ts`,
   puis par nom. Le tri par numéro doit être **numérique** (pas lexicographique).
4. **Contrôles de continuité** (non bloquants, enregistrés dans `anomalies`, affichés dans l'UI) :
   - numéros de séquence manquants (fichier supprimé par le ring buffer `-b files:`) ;
   - trou temporel entre `last_ts(i)` et `first_ts(i+1)` > seuil (défaut 5 s ou 2 x l'intervalle médian) ;
   - chevauchement temporel entre chunks consécutifs ;
   - doublon (même taille + même empreinte des 64 premiers Kio + même `first_ts`) -> ignoré ;
   - copie compressée à côté de l'original (`cap.pcap` et `cap.pcap.gz`, `.zst` ou `.lz4` : même nom
     sans suffixe, même premier paquet) -> doublon, le fichier non compressé est gardé (à défaut, la
     première copie compressée) ;
   - linktype ou snaplen différents d'un chunk à l'autre (accepté : chaque paquet garde son linktype) ;
   - dernier paquet tronqué (fichier en cours d'écriture au moment de la copie) -> ignoré proprement ;
   - horodatages qui reculent à l'intérieur d'un chunk -> signalés, paquets conservés.
5. **Lecture** :
   - chunks disjoints dans le temps (cas normal) : lecture séquentielle concaténée ;
   - chunks qui se chevauchent (ex. plusieurs interfaces capturées dans des fichiers séparés) :
     **fusion k-voies** par horodatage avec un tas borné (un lecteur ouvert par chunk actif), au plus
     64 lecteurs et un budget mémoire commun de 256 Mio (`ReadOptions::reader_memory`, ADR-059) : chaque
     lecteur réserve le pire cas de son codec (32,5 Mio en zstd, 8,3 Mio en LZ4, 256 à 320 Kio sinon), soit
     7 lecteurs zstd à la fois ; au-delà, comme au-delà de 64, les chunks suivants attendent et des paquets
     sortent hors ordre (`merge_fanout_limit` avec le nombre de lecteurs ouverts, `out_of_order`) ;
   - pcapng : gérer plusieurs IDB (une interface = un linktype + une résolution de timestamp),
     blocs SHB multiples (pcapng concaténés), EPB/SPB/PB, ignorer proprement les blocs inconnus ;
     les données d'un paquet sont découpées sans copie dans le bloc lu, sauf si le bloc les dépasse de
     plus de leur propre taille ou de plus de 4 Kio (options longues, octets après les données d'un SPB) :
     elles sont alors copiées et le bloc libéré, pour que les bornes comptées sur les données des paquets
     (octets en vol de l'import, files de Save PCAP) restent celles de la mémoire réelle ;
   - pcap : microsecondes et nanosecondes (magic `a1b23c4d`), deux endianness.
6. **Continuité d'état** : la table de flux, le réassemblage TCP, les transactions DNS/HTTP, etc.
   ne sont **pas** réinitialisés entre deux chunks. Seul le temps paquet fait expirer les flux :
   un trou temporel plus long que le timeout ferme naturellement les flux concernés.
7. **Progression** : basée sur les octets lus / octets totaux de tous les chunks retenus ;
   l'UI affiche le chunk en cours, le débit et l'ETA ; annulation possible à tout moment
   (la session reste consultable avec ce qui a été analysé, marquée « incomplète »).
   Les anomalies connues dès l'inventaire (numéros manquants, doublons, types de lien) et celles des
   lecteurs (paquet tronqué, horodatage qui recule, erreur de lecture) sont publiées pendant la lecture ;
   les **trous temporels et chevauchements** ne le sont qu'à la fin de la lecture (phase `finishing`), par
   choix (ADR-059) : le seuil d'un trou est 2 x l'intervalle médian entre chunks, connu seulement quand tous
   sont lus, et l'étendue d'un chunk (horodatages min et max, qui peuvent reculer dans le fichier) seulement
   quand il est lu en entier ; publier plus tôt donnerait des lignes provisoires différentes de la table
   `anomalies`. Avec `full_scan`, l'inventaire les prévoit avant l'import.

## Ce que l'UI montre (vue Captures + en-tête de session)

- Liste des chunks : n°, nom, taille, début, fin, durée, paquets, état (ok / tronqué / doublon / ignoré),
  format suivi du codec détecté par le contenu quand le chunk est compressé (`pcapng zstd`) ; l'infobulle
  donne la compression dans tous les cas (« Aucune », gzip, zstd, LZ4, « Inconnue » pour un fichier non
  reconnu ou un chunk compressé d'une session antérieure à la migration 3400 sans suffixe connu).
- Frise temporelle de couverture : un segment par chunk, trous et chevauchements mis en évidence.
- Bandeau d'anomalies résumé (« 2 fichiers manquants dans la séquence, 1 trou de 43 s »), détail dépliable.
- Horodatages qui reculent : chaque anomalie donne le recul (`précédent - courant`, « recule de 1,2 ms »), le résumé
  et le journal d'import le plus grand. Lecture : µs ou ms = pcapng multi-interface ou horodatage par la carte
  réseau, sans gravité ; secondes ou plus = correction de l'horloge (NTP, changement manuel) pendant la capture.

## Tests obligatoires (pcaps synthétiques via `netsift-fixtures`)

Le crate de fixtures sait découper un scénario en chunks par taille **ou** par durée, avec les
conventions de nommage dumpcap (les deux ordres), editcap, tcpdump `-C`, tcpdump `-C -W` (anneau) et `-G` (motif `strftime`) ;
`-G` avec `-C` est écrit par les tests (`netsift-capture/tests/chunkset.rs`). Cas à couvrir :

- flux TCP HTTP coupé au milieu d'une requête entre deux chunks -> une seule transaction ;
- requête DNS dans le chunk N, réponse dans le chunk N+1 -> une transaction appariée ;
- fichiers fournis dans le désordre, numérotation > 99 999, tri numérique ;
- chunk manquant, trou temporel, chunk dupliqué, dernier paquet tronqué, fichier vide ;
- mélange pcap / pcapng / `.gz` / `.zst` / `.lz4` dans un même jeu, et même résultat que le fichier
  non compressé ;
- deux jeux de préfixes différents dans le même dossier -> deux groupes proposés ;
- chevauchement (deux interfaces) -> fusion k-voies, ordre global croissant vérifié ;
- résultat identique (snapshot `insta` des tables) entre « fichier unique » et « même trafic découpé ».

Ce dernier test est le critère d'acceptation principal de la fonctionnalité. Pour l'ajout de chunks
(`netsift-engine/tests/append.rs`) : importer A puis ajouter B donne la session de l'import de A+B, table
par table, quel que soit le nombre de shards ; jonction (fichier manquant, trou) ; flux coupés ; refus ;
annulation ; échec et plantage d'un ajout.

## Ajout de chunks à une session (P5.13, ADR-040)

Une session `ready` ou `incomplete` accepte de nouveaux chunks (`POST /sessions/{id}/append`,
`netsift ingest --append <session>`, action « Ajouter des chunks » de la vue Captures) :

1. **Inventaire et groupe** comme un import. Les membres déjà dans la session sont ignorés : même chemin
   et inchangés (taille, date de modification, empreinte des 64 premiers Kio), ou copie d'un chunk lu
   (même taille et même empreinte). Redonner un dossier qui a grandi n'ajoute que ses nouveaux fichiers.
2. **Refus** avant toute écriture : rien de nouveau ; chunk déjà lu modifié depuis ; chunk qui commence
   avant le début de la session ou avant la fin de ce qu'elle contient (les chunks déjà analysés ne peuvent
   pas être fusionnés par horodatage avec lui) ; types de lien sans rien de commun avec la session.
3. **Numérotation** : les chunks suivent `max(chunks.id)`, les trames `meta.import.next_frame` (index de
   la prochaine trame, écrit à la fin de chaque passe) : les identifiants de flux ne se répètent jamais
   (ADR-022). Après un plantage, la clé manque et l'index repart d'un plancher calculé sur les lignes.
4. **Jonction** : trou temporel, numéros manquants (même jeu nommé), changement de types de lien ou de
   snaplen entre le dernier chunk de la session et le premier nouveau, comme dans un import unique.
5. **Lecture** par le pipeline de l'import, puis étapes de fin d'import rejouées sur toute la session,
   statistiques cumulées, bases de plages supprimées.

**Flux à cheval** : l'état des flux n'est pas conservé entre deux passes. Un flux actif à la fin de la
session s'y est terminé ; ses paquets suivants ouvrent un nouveau flux, repris en cours (TCP sans SYN). Une
transaction coupée reste coupée (requête HTTP ou DNS sans réponse d'un côté, réponse seule de l'autre).
Hors ces flux, le résultat est celui de l'import unique de tous les chunks, table par table ; les
agrégats par paquet (séries temporelles) sont toujours identiques.

## Surveillance d'un dossier en cours d'écriture (P5.14, ADR-041)

Une session `ready` ou `incomplete` peut suivre un dossier que dumpcap ou tcpdump remplit
(`POST /sessions/{id}/watch`, `netsift watch`, case « Surveiller le dossier » de l'assistant) ; un import
peut aussi démarrer la surveillance (`POST /sessions/import { ..., watch }`), il ne lit alors que les chunks
fermés.

1. **Sondage** toutes les 5 s : nom, taille et date de modification des fichiers du dossier, jamais leur
   contenu ; non récursif, fichiers cachés ignorés, 100 000 entrées au plus ; deux listings en échec de
   suite tolérés (partage réseau).
2. **Fichiers ouverts** : parmi les fichiers nommés comme des captures, le plus récent par date **et** le
   dernier par ordre naturel des noms ; ils ne sont ni ouverts ni sondés tant que d'autres n'ont pas pris
   leur place. Un autre fichier n'est lu que si sa taille et sa date n'ont pas changé depuis le listing
   précédent. Option : inchangées depuis N secondes (dossier rempli par copie).
3. **Nouveaux fichiers fermés** (absents de la session tels quels) : ajoutés ensemble par l'ajout de chunks
   (ADR-040), au plus une fois par intervalle (60 s par défaut) ; ceux qui arrivent pendant un ajout attendent
   le suivant. Seuls ces fichiers, plus le dernier chunk de la session, sont inventoriés.
4. **Erreurs** : dossier disparu ou démonté, chunk refusé (chevauchement, types de lien, chunk lu modifié),
   ajout en échec (disque plein) : la surveillance s'arrête, l'erreur reste visible, la session garde ce qui a
   été ajouté.
5. **Noms réutilisés** (P6.10, ADR-054 : tcpdump `-C N -W M`, qui réécrit `file0` à `file(M-1)` ; tcpdump `-G`
   dont le motif se répète, `cap-%M.pcap`) : un fichier au nom d'un chunk lu qui a changé est un **nouveau
   chunk** si son premier paquet suit le dernier paquet lu sous ce nom ; sinon (fichier qui a grandi ou modifié)
   il est refusé (`modified`), sans double lecture. Quand la capture la plus récente est un nom déjà lu qui a
   changé, c'est elle que l'outil écrit : le dernier par nom est fermé (à date égale, sur un système de
   fichiers à horodatage grossier, le nom réutilisé l'emporte). Un lot qui repasse du dernier nom au premier
   est ordonné par premier paquet, sans numéros (ni numéro manquant ni numéro réutilisé signalé).
   Premier tour d'un motif `-G` qui revient à un nom plus petit jamais lu (`cap-%M` lancé à 10:30 : `cap-59`
   puis `cap-00`) : le dernier par nom n'est plus tenu pour ouvert dès que la capture la plus récente, du même
   motif de noms (chiffres mis à part), est apparue après lui à la rotation ou a grandi après lui ; une copie
   d'un autre nom ne le libère jamais. Jusque-là, les fichiers fermés plus récents que lui attendent (ils le
   suivent dans la capture), puis sont ajoutés avec lui, ordonnés par premier paquet. Ni chevauchement refusé
   ni tour perdu. Les captures datées dans la même seconde que la plus récente sont ouvertes aussi, et la
   capture non compressée la plus récente l'est toujours (un `.gz` en cours d'écriture peut être le plus récent
   et le dernier par nom).
6. **Compression après rotation** (tcpdump `-z`, `gzip` ou `zstd` d'un chunk fermé) : un fichier compressé
   n'est jamais lu tant que son original est dans le dossier (le compresseur l'écrit) ; l'original est lu.
   Une fois l'original supprimé, la copie compressée d'un chunk lu est ignorée sans être ouverte si elle a sa
   date (`gzip` et `zstd` la gardent), sinon l'ajout compare son premier paquet à celui du chunk lu (copie
   ignorée). Si l'outil compresse avant que la surveillance ait lu le chunk, c'est la copie compressée qui est
   lue, une fois.
7. **Terminer** (`POST /sessions/{id}/watch/finish`, bouton « Terminer ») : ajoute les nouveaux fichiers, y
   compris celui que l'outil écrivait, une fois inchangés depuis 10 s, sans attendre l'intervalle, puis arrête
   la surveillance (état « Terminée » jusqu'à « Effacer »). Un fichier qui change encore au bout de 60 s
   (capture pas arrêtée) est laissé de côté. « Arrêter » arrête sans rien ajouter.

Limites : sans « Terminer », le dernier chunk d'une capture terminée reste « ouvert » (l'ajouter à la main
une fois la capture arrêtée), comme un fichier daté dans le futur ou un chunk daté après le suivant (recul
d'horloge) tant qu'aucun fichier plus récent n'apparaît ; au premier tour d'un motif `-G` qui revient à un
nom plus petit, si la surveillance démarre quand ce nom existe déjà et qu'il ne grandit pas (tcpdump sans
`-U` garde environ 4 Kio en tampon), rien n'est ajouté jusqu'au fichier suivant ou « Terminer », et le premier
contenu du dernier nom est perdu si l'outil le réécrit avant d'avoir créé un autre fichier (`tcpdump -U`
l'évite) ; un fichier copié daté dans le futur et nommé après la capture masque le fichier en cours ; une copie
à la main qui suit le motif des noms, ou un second tcpdump au motif voisin (`eth0-%M`, `eth1-%M`), passe pour
une rotation (un seul outil par dossier) ; les anciens tours d'un nom
réutilisé apparaissent « modifiés » dans la vue Sources et le rapport, et Save PCAP ne peut plus les relire ;
un seul outil de capture par dossier. L'étape 2 de l'assistant inventorie le
dossier : elle lit l'en-tête et le premier paquet du fichier en cours d'écriture, sans rien enregistrer. La surveillance ne survit pas à l'arrêt de l'application. Tests :
`netsift-engine/tests/watch.rs` (horloge simulée) : dossier qui grandit égal à l'import unique, fichier
ouvert jamais lu, regroupement, arrêt, annulation, dossier disparu, refus ; anneau `-W` et motif `-G` qui se
répète égaux à l'import unique, compression après rotation, « Terminer » (fixtures `Naming::TcpdumpRing` et
`Naming::TcpdumpG`).
