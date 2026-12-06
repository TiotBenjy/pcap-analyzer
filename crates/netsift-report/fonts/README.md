# Polices des rapports PDF

Polices embarquées dans le binaire (`include_bytes!`, `src/pdf/font.rs`) pour les rapports PDF (P5.19,
ADR-046). Fichiers **non modifiés** ; krilla n'écrit dans chaque PDF que le sous-ensemble des glyphes
utilisés.

| Fichier | Famille | Version amont | SHA-256 |
|---|---|---|---|
| `IBMPlexSans-Regular.ttf` | IBM Plex Sans | `@ibm/plex-sans@1.3.6` | `b47ebd72b5ce53b60f909033ff84d6fc12358cc147e2981f8c321ad3f36246b6` |
| `IBMPlexSans-SemiBold.ttf` | IBM Plex Sans | `@ibm/plex-sans@1.3.6` | `c51119b25f4a296da2b66edf3201b9aa1735091ed7efc1fca0313346f3851a4d` |
| `IBMPlexMono-Regular.ttf` | IBM Plex Mono | `@ibm/plex-mono@2.5.0` | `7c6fbddca4b700be918f5f6183d9bd4464fa427fe435f0b480d77fe2bb8c5a43` |

- Source : releases GitHub de <https://github.com/IBM/plex> (archives `ibm-plex-sans.zip` et
  `ibm-plex-mono.zip`, dossier `fonts/complete/ttf/`).
- Licence : SIL Open Font License 1.1, nom de police réservé « Plex » (`OFL.txt`, identique dans les
  deux archives). Reprise dans `THIRD_PARTY_LICENSES` et « Paramètres > À propos » par `./x.sh licenses`
  (`EMBEDDED_FONTS` de `ui/scripts/third-party-licenses.ts`).
- Couverture : latin étendu, grec, cyrillique, ponctuation et espaces typographiques du français. Un
  caractère absent (CJK, arabe, emoji...) est écrit `[U+XXXX]` dans le PDF.

Mise à jour : remplacer les fichiers par ceux d'une nouvelle release, mettre à jour ce tableau et les
versions d'`EMBEDDED_FONTS`, relancer `./x.sh licenses` et les tests de `netsift-report` (couverture des
caractères, `src/pdf/font.rs`).
