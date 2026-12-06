// Strings of the Captures view: sidebar label and view strings
// (`nav.items.captures`, `views.captures`). Same keys in both languages (i18n.test.ts).
// docs/specs/captures.md.

import { defineTexts } from '../../i18n/types';

export const capturesEn = {
  subtitle: 'Imported capture sessions',
  emptyTitle: 'No capture imported',
  emptyText: 'Import a pcap or pcapng file, or a folder of chunks, to start an analysis.',
  importFolder: 'Import folder',
  importFile: 'Import file',
  readOnly: 'Read-only server: import, adding chunks, rename and delete are disabled',
  tableLabel: 'Sessions',
  timeZone: 'Times in {{tz}}',
  loadError: 'Sessions could not be loaded',
  unknownPeriod: 'Period unknown',
  col: {
    name: 'Name',
    period: 'Captured period',
    duration: 'Duration',
    size: 'Size',
    packets: 'Packets',
    chunks: 'Chunks',
    state: 'State',
    anomalies: 'Anomalies',
    actions: 'Actions',
  },
  state: {
    importing: 'Importing',
    ready: 'Ready',
    incomplete: 'Incomplete',
    failed: 'Failed',
  },
  open: 'Open {{name}}',
  rename: 'Rename {{name}}',
  delete: 'Delete {{name}}',
  progress: 'Show the import progress of {{name}}',
  addChunks: 'Add chunks to {{name}}',
  renameTitle: 'Rename session',
  nameLabel: 'Name',
  renameError: 'Rename failed: {{message}}',
  deleteTitle: 'Delete session',
  deleteText: 'Delete "{{name}}"? Its analysis database and extracted objects are removed.',
  deleteSafe: 'The source capture files are not modified.',
  deleteError: 'Delete failed: {{message}}',
};

export const capturesFr: typeof capturesEn = {
  subtitle: 'Sessions de capture importées',
  emptyTitle: 'Aucune capture importée',
  emptyText: 'Importez un fichier pcap ou pcapng, ou un dossier de chunks, pour lancer une analyse.',
  importFolder: 'Importer un dossier',
  importFile: 'Importer un fichier',
  readOnly: "Serveur en lecture seule\u00a0: l'import, l'ajout de chunks, le renommage et la suppression sont désactivés",
  tableLabel: 'Sessions',
  timeZone: 'Heures en {{tz}}',
  loadError: "Les sessions n'ont pas pu être chargées",
  unknownPeriod: 'Période inconnue',
  col: {
    name: 'Nom',
    period: 'Période capturée',
    duration: 'Durée',
    size: 'Taille',
    packets: 'Paquets',
    chunks: 'Chunks',
    state: 'État',
    anomalies: 'Anomalies',
    actions: 'Actions',
  },
  state: {
    importing: 'En cours',
    ready: 'Prête',
    incomplete: 'Incomplète',
    failed: 'Échec',
  },
  open: 'Ouvrir {{name}}',
  rename: 'Renommer {{name}}',
  delete: 'Supprimer {{name}}',
  progress: "Afficher la progression de l'import de {{name}}",
  addChunks: 'Ajouter des chunks à {{name}}',
  renameTitle: 'Renommer la session',
  nameLabel: 'Nom',
  renameError: 'Échec du renommage\u00a0: {{message}}',
  deleteTitle: 'Supprimer la session',
  deleteText: "Supprimer «\u00a0{{name}}\u00a0»\u00a0? Sa base d'analyse et les objets extraits sont effacés.",
  deleteSafe: 'Les fichiers de capture sources ne sont pas modifiés.',
  deleteError: 'Échec de la suppression\u00a0: {{message}}',
};

export const texts = defineTexts(
  {
    nav: 'Captures',
    view: capturesEn,
  },
  {
    nav: 'Captures',
    view: capturesFr,
  },
);
