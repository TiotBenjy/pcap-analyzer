// Strings of the Open Ports view: sidebar label, Overview module card and view strings
// (`nav.items.openPorts`, `nav.modules.openPorts`, `views.openPorts`). Same keys in both languages (i18n.test.ts).
// docs/specs/open-ports.md.

import { defineTexts } from '../../i18n/types';

export const openPortsEn = {
  subtitle: 'Services seen answering in the capture',
  notAnalyzedTitle: 'Not analyzed',
  notAnalyzedText: 'This session was imported before open ports were analyzed. Import the capture again to list them.',
  filters: {
    private: 'Private',
    public: 'Public',
    names: 'Show names',
    search: 'Host, service or port',
  },
  chart: {
    title: 'Most exposed ports',
    label: 'Ports open on the most hosts, as horizontal bars',
    hosts_one: '{{count}} host',
    hosts_other: '{{count}} hosts',
    others_one: '{{count}} other port not shown',
    others_other: '{{count}} other ports not shown',
    empty: 'No open port',
    loadError: 'The port statistics could not be loaded',
  },
  table: {
    title: 'Hosts',
    label: 'Hosts with open ports',
    host: 'Host',
    ports: 'Ports',
    clients: 'Clients',
    banner: 'Banner',
    noBanner: 'None',
    moreBanners_one: '{{count}} more',
    moreBanners_other: '{{count}} more',
    iana: 'IANA service: {{name}}',
    noIana: 'No IANA service',
    detected: 'Detected: {{name}}',
    mismatch: 'The detected service differs from the IANA one',
    clients_one: '{{count}} client',
    clients_other: '{{count}} clients',
    evidence: {
      syn_ack: 'Answered a connection request',
      server_data: 'Sent data as a server',
      udp_reply: 'Answered over UDP',
    },
    seen: 'Seen {{first}} to {{last}}',
    empty: 'No open port detected in this session',
    noMatch: 'No host matches the filters',
    loadError: 'The open ports could not be loaded',
  },
};

export const openPortsFr: typeof openPortsEn = {
  subtitle: 'Services vus en écoute dans la capture',
  notAnalyzedTitle: 'Non analysé',
  notAnalyzedText: "Cette session a été importée avant l'analyse des ports ouverts. Importez de nouveau la capture pour les lister.",
  filters: {
    private: 'Privé',
    public: 'Public',
    names: 'Afficher les noms',
    search: 'Hôte, service ou port',
  },
  chart: {
    title: 'Ports les plus exposés',
    label: "Ports ouverts sur le plus d'hôtes, en barres horizontales",
    hosts_one: '{{count}} hôte',
    hosts_other: '{{count}} hôtes',
    others_one: '{{count}} autre port non affiché',
    others_other: '{{count}} autres ports non affichés',
    empty: 'Aucun port ouvert',
    loadError: "Les statistiques de ports n'ont pas pu être chargées",
  },
  table: {
    title: 'Hôtes',
    label: 'Hôtes avec des ports ouverts',
    host: 'Hôte',
    ports: 'Ports',
    clients: 'Clients',
    banner: 'Bannière',
    noBanner: 'Aucune',
    moreBanners_one: '{{count}} de plus',
    moreBanners_other: '{{count}} de plus',
    iana: 'Service IANA\u00a0: {{name}}',
    noIana: 'Aucun service IANA',
    detected: 'Détecté\u00a0: {{name}}',
    mismatch: 'Le service détecté diffère du service IANA',
    clients_one: '{{count}} client',
    clients_other: '{{count}} clients',
    evidence: {
      syn_ack: 'A répondu à une demande de connexion',
      server_data: 'A envoyé des données en tant que serveur',
      udp_reply: 'A répondu en UDP',
    },
    seen: 'Vu du {{first}} au {{last}}',
    empty: 'Aucun port ouvert détecté dans cette session',
    noMatch: 'Aucun hôte ne correspond aux filtres',
    loadError: "Les ports ouverts n'ont pas pu être chargés",
  },
};

export const texts = defineTexts(
  {
    nav: 'Open Ports',
    module: 'Ports seen answering, with their services',
    view: openPortsEn,
  },
  {
    nav: 'Ports ouverts',
    module: 'Ports ouverts observés et leurs services',
    view: openPortsFr,
  },
);
