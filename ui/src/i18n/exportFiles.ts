// Strings of Settings > Exported files (`views.exportFiles`): the files of the exports folder
// (ADR-047, graph images ADR-068). Same keys in both languages (i18n.test.ts).

export const exportFilesEn = {
  title: 'Exported files',
  description: 'PCAP exports, reports and graph images saved by NetSift in its exports folder.',
  listLabel: 'Exported files',
  empty: 'No exported file',
  loadError: 'The exported files could not be listed',
  truncated: 'The {{shown}} most recent of {{total}} files are listed.',
  openFolder: 'Open folder',
  openError: 'The folder could not be opened',
  col: {
    name: 'Name',
    kind: 'Type',
    size: 'Size',
    modified: 'Modified ({{zone}})',
    actions: 'Actions',
  },
  kind: {
    pcap: 'PCAP',
    report_html: 'HTML report',
    report_pdf: 'PDF report',
    graph_png: 'Graph image (PNG)',
    graph_svg: 'Graph image (SVG)',
  },
  download: 'Download {{name}}',
  delete: 'Delete {{name}}',
  readOnly: 'Not available: the server is read-only',
  confirm: {
    title: 'Delete the file',
    text: '{{name}} will be deleted from the exports folder.',
    safe: 'This cannot be undone. The capture files and the sessions are not affected.',
    action: 'Delete',
  },
  error: {
    failed: 'The file could not be deleted: {{message}}',
    busy: 'The file is still being written. Try again once the export or the report is finished.',
    locked: 'The file could not be deleted: it may be open in another application.',
    gone: 'The file no longer exists.',
  },
};

export const exportFilesFr: typeof exportFilesEn = {
  title: 'Fichiers exportés',
  description: "Exports PCAP, rapports et images du graphe enregistrés par NetSift dans son dossier d'exports.",
  listLabel: 'Fichiers exportés',
  empty: 'Aucun fichier exporté',
  loadError: "Les fichiers exportés n'ont pas pu être listés",
  truncated: 'Les {{shown}} fichiers les plus récents sur {{total}} sont listés.',
  openFolder: 'Ouvrir le dossier',
  openError: "Le dossier n'a pas pu être ouvert",
  col: {
    name: 'Nom',
    kind: 'Type',
    size: 'Taille',
    modified: 'Modifié ({{zone}})',
    actions: 'Actions',
  },
  kind: {
    pcap: 'PCAP',
    report_html: 'Rapport HTML',
    report_pdf: 'Rapport PDF',
    graph_png: 'Image du graphe (PNG)',
    graph_svg: 'Image du graphe (SVG)',
  },
  download: 'Télécharger {{name}}',
  delete: 'Supprimer {{name}}',
  readOnly: 'Indisponible : le serveur est en lecture seule',
  confirm: {
    title: 'Supprimer le fichier',
    text: "{{name}} sera supprimé du dossier d'exports.",
    safe: 'Cette action est définitive. Les fichiers de capture et les sessions ne sont pas touchés.',
    action: 'Supprimer',
  },
  error: {
    failed: "Le fichier n'a pas pu être supprimé : {{message}}",
    busy: "Le fichier est encore en cours d'écriture. Réessayez une fois l'export ou le rapport terminé.",
    locked: "Le fichier n'a pas pu être supprimé : il est peut-être ouvert dans une autre application.",
    gone: "Le fichier n'existe plus.",
  },
};
