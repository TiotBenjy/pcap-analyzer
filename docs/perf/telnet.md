# Performance : Telnet

Mesures de performance de cette vue ou fonction ; outillage, machine et cibles : `docs/PERFORMANCE.md`.

## Telnet (P5.9, 2026-11-23, `feat/telnet`)

- Requêtes de la vue sur 100 000 sessions de 2 Kio de transcription chacune, 5 000 clients (`telnet::tests::timings`,
  ignoré, mode release, store seul, machine de développement chargée par d'autres compilations) : `/telnet/stats`
  142 ms sur la session, 9 ms sur 1 h, 92 ms sur la moitié ; première page et total 2 à 23 ms, page suivante 2 ms ;
  recherche dans les transcriptions avec filtre de résultat 252 ms sur la session, 30 ms sur 1 h, 191 ms sur la
  moitié ; détail d'une session 0,5 ms. Les transcriptions sont dans une table à part (`telnet_transcripts`) :
  compteurs et listes ne les lisent jamais ; la recherche `q` les parcourt (sous-requête corrélée, après les
  autres filtres et la plage), d'où un coût linéaire en volume de texte (environ 200 Mo ici).
- Stockage : au plus 64 Kio de texte par session (bornes de l'analyseur) ; une capture réelle compte rarement plus
  de quelques centaines de sessions Telnet.
