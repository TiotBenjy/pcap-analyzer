// Strings of the Wi-Fi view: sidebar label, Overview module card and view strings
// (`nav.items.wifi`, `nav.modules.wifi`, `views.wifi`). Same keys in both languages (i18n.test.ts).

import { defineTexts } from '../../i18n/types';

/** Words spelled the same in French and English (i18n.test.ts): a station is a station. */
export const sameInFrench = ['station'];

export const wifiEn = {
  subtitle: 'IEEE 802.11 management inventory',
  loadError: 'Could not load the Wi-Fi data',
  empty: 'No 802.11 management traffic',
  tabs: {
    label: 'Sub-tab',
    accessPoints: 'Access points',
    broadcast: 'Broadcast',
    clientLinks: 'Client to client',
    probeRequests: 'Probe requests',
  },
  sort: {
    label: 'Sort',
    frames: 'Frames',
    firstSeen: 'First seen',
    lastSeen: 'Last seen',
  },
  encryption: {
    label: 'Encryption',
    all: 'All',
    open: 'Open',
    wep: 'WEP',
    wpa: 'WPA',
    wpa2: 'WPA2',
    wpa3: 'WPA3',
  },
  accessPoints: {
    title: 'Access points',
    label: 'Access points',
    search: 'Search BSSID, SSID, vendor',
    empty: 'No access point announced',
    noMatch: 'No access point matches the filters',
    truncated: 'First {{count}} access points shown',
    noSsid: 'Hidden (no SSID)',
    beaconsHint: '{{beacons}} beacons, {{responses}} probe responses',
    col: {
      bssid: 'BSSID',
      ssid: 'SSID',
      channel: 'Channel',
      encryption: 'Encryption',
      frames: 'Frames',
      first: 'First seen',
      last: 'Last seen',
    },
  },
  broadcast: {
    title: 'Broadcast senders',
    label: 'Broadcast and multicast senders',
    search: 'Search MAC or vendor',
    empty: 'No broadcast or multicast sender',
    noMatch: 'No sender matches the search',
    truncated: 'First {{count}} senders shown',
    col: {
      sender: 'Sender',
      frames: 'Frames',
      first: 'First seen',
      last: 'Last seen',
    },
  },
  clientLinks: {
    title: 'Client-to-client links',
    label: 'Direct station-to-station links',
    search: 'Search MAC or vendor',
    empty: 'No direct client-to-client traffic',
    noMatch: 'No link matches the search',
    truncated: 'First {{count}} links shown',
    col: {
      source: 'Source',
      destination: 'Destination',
      frames: 'Frames',
      first: 'First seen',
      last: 'Last seen',
    },
  },
  probeRequests: {
    title: 'Probe requests',
    label: 'Probe requests',
    search: 'Search MAC, SSID or vendor',
    empty: 'No probe request',
    noMatch: 'No probe request matches the search',
    truncated: 'First {{count}} probe requests shown',
    wildcard: 'Any network',
    col: {
      station: 'Station',
      ssid: 'Looking for',
      count: 'Requests',
      first: 'First seen',
      last: 'Last seen',
    },
  },
};

export const wifiFr: typeof wifiEn = {
  subtitle: 'Inventaire de gestion IEEE 802.11',
  loadError: 'Impossible de charger les données Wi-Fi',
  empty: 'Aucun trafic de gestion 802.11',
  tabs: {
    label: 'Sous-onglet',
    accessPoints: "Points d'accès",
    broadcast: 'Diffusion',
    clientLinks: 'Client à client',
    probeRequests: 'Requêtes de sonde',
  },
  sort: {
    label: 'Tri',
    frames: 'Trames',
    firstSeen: 'Première vue',
    lastSeen: 'Dernière vue',
  },
  encryption: {
    label: 'Chiffrement',
    all: 'Tous',
    open: 'Ouvert',
    wep: 'WEP',
    wpa: 'WPA',
    wpa2: 'WPA2',
    wpa3: 'WPA3',
  },
  accessPoints: {
    title: "Points d'accès",
    label: "Points d'accès",
    search: 'Rechercher BSSID, SSID, constructeur',
    empty: "Aucun point d'accès annoncé",
    noMatch: "Aucun point d'accès ne correspond aux filtres",
    truncated: "{{count}} premiers points d'accès affichés",
    noSsid: 'Masqué (sans SSID)',
    beaconsHint: '{{beacons}} beacons, {{responses}} réponses de sonde',
    col: {
      bssid: 'BSSID',
      ssid: 'SSID',
      channel: 'Canal',
      encryption: 'Chiffrement',
      frames: 'Trames',
      first: 'Première vue',
      last: 'Dernière vue',
    },
  },
  broadcast: {
    title: 'Émetteurs de diffusion',
    label: 'Émetteurs broadcast et multicast',
    search: 'Rechercher MAC ou constructeur',
    empty: 'Aucun émetteur broadcast ou multicast',
    noMatch: 'Aucun émetteur ne correspond à la recherche',
    truncated: '{{count}} premiers émetteurs affichés',
    col: {
      sender: 'Émetteur',
      frames: 'Trames',
      first: 'Première vue',
      last: 'Dernière vue',
    },
  },
  clientLinks: {
    title: 'Liens client à client',
    label: 'Liens directs entre stations',
    search: 'Rechercher MAC ou constructeur',
    empty: 'Aucun trafic direct client à client',
    noMatch: 'Aucun lien ne correspond à la recherche',
    truncated: '{{count}} premiers liens affichés',
    col: {
      source: 'Source',
      destination: 'Destination',
      frames: 'Trames',
      first: 'Première vue',
      last: 'Dernière vue',
    },
  },
  probeRequests: {
    title: 'Requêtes de sonde',
    label: 'Requêtes de sonde',
    search: 'Rechercher MAC, SSID ou constructeur',
    empty: 'Aucune requête de sonde',
    noMatch: 'Aucune requête de sonde ne correspond à la recherche',
    truncated: '{{count}} premières requêtes de sonde affichées',
    wildcard: 'Tout réseau',
    col: {
      station: 'Station',
      ssid: 'Recherche',
      count: 'Requêtes',
      first: 'Première vue',
      last: 'Dernière vue',
    },
  },
};

export const texts = defineTexts(
  {
    nav: 'Wi-Fi',
    module: 'IEEE 802.11 access points, broadcast and probe requests',
    view: wifiEn,
  },
  {
    nav: 'Wi-Fi',
    module: "Points d'accès, diffusion et requêtes de sonde IEEE 802.11",
    view: wifiFr,
  },
);
