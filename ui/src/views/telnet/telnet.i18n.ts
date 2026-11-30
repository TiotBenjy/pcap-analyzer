// Strings of the Telnet view: sidebar label, Overview module card and view strings
// (`nav.items.telnet`, `nav.modules.telnet`, `views.telnet`). Same keys in both languages (i18n.test.ts).

import { defineTexts } from '../../i18n/types';

export const telnetEn = {
  subtitle: 'Telnet sessions, transcripts and logins',
  loadError: 'Could not load the Telnet data',
  empty: 'No Telnet session',
  stat: {
    label: 'Telnet figures',
    sessions: 'Sessions',
    clients: 'Clients',
    servers: 'Servers',
    logins: 'Logins',
    accepted_one: '{{count}} accepted',
    accepted_other: '{{count}} accepted',
    rejected_one: '{{count}} rejected',
    rejected_other: '{{count}} rejected',
    truncated: 'Truncated',
    truncatedHint: 'Transcript cut at its bound',
  },
  sessions: {
    title: 'Sessions',
    label: 'Telnet sessions',
    search: 'Search address, user, command',
    loginLabel: 'Login result',
    logins: {
      all: 'All results',
      accepted: 'Accepted',
      rejected: 'Rejected',
      unknown: 'Unknown result',
      none: 'No password',
    },
    noMatch: 'No session matches the filters',
    col: {
      endpoints: 'Client and server',
      user: 'User',
      start: 'Start',
      duration: 'Duration',
      bytes: 'Bytes',
    },
    rowLabel: 'Transcript of {{client}} to {{server}} at {{time}}',
    unknownUser: 'Unknown user',
    bytesTitle: '{{client}} sent by the client, {{server}} by the server',
    badge: {
      accepted: 'Accepted',
      rejected: 'Rejected',
      truncated: 'Truncated',
    },
    attempts_one: '{{count}} attempt',
    attempts_other: '{{count}} attempts',
  },
  detail: {
    loadError: 'Could not load the transcript',
    terminal: 'Terminal',
    window: 'Window',
    windowSize: '{{cols}} x {{rows}}',
    options: 'Options',
    envUser: 'Environment user',
    traffic: 'Traffic',
    trafficValue: '{{client}} client, {{server}} server',
    transcript: 'Transcript',
    transcriptLabel: 'Transcript of the session',
    transcriptNote: 'Client input highlighted, server echoes merged, control sequences removed',
    truncated: 'Transcript cut at 64 KiB or 2,000 lines',
    password: 'Password',
    empty: 'No text exchanged',
  },
};

export const telnetFr: typeof telnetEn = {
  subtitle: 'Sessions Telnet, transcriptions et connexions',
  loadError: 'Impossible de charger les données Telnet',
  empty: 'Aucune session Telnet',
  stat: {
    label: 'Chiffres Telnet',
    sessions: 'Sessions',
    clients: 'Clients',
    servers: 'Serveurs',
    logins: 'Authentifications',
    accepted_one: '{{count}} acceptée',
    accepted_other: '{{count}} acceptées',
    rejected_one: '{{count}} refusée',
    rejected_other: '{{count}} refusées',
    truncated: 'Tronquées',
    truncatedHint: 'Transcription coupée à sa limite',
  },
  sessions: {
    title: 'Sessions',
    label: 'Sessions Telnet',
    search: 'Adresse, utilisateur, commande',
    loginLabel: 'Résultat de connexion',
    logins: {
      all: 'Tous les résultats',
      accepted: 'Acceptée',
      rejected: 'Refusée',
      unknown: 'Résultat inconnu',
      none: 'Sans mot de passe',
    },
    noMatch: 'Aucune session ne correspond aux filtres',
    col: {
      endpoints: 'Client et serveur',
      user: 'Utilisateur',
      start: 'Début',
      duration: 'Durée',
      bytes: 'Octets',
    },
    rowLabel: 'Transcription de {{client}} vers {{server}} à {{time}}',
    unknownUser: 'Utilisateur inconnu',
    bytesTitle: '{{client}} envoyés par le client, {{server}} par le serveur',
    badge: {
      accepted: 'Acceptée',
      rejected: 'Refusée',
      truncated: 'Tronquée',
    },
    attempts_one: '{{count}} essai',
    attempts_other: '{{count}} essais',
  },
  detail: {
    loadError: 'Impossible de charger la transcription',
    terminal: 'Type de terminal',
    window: 'Fenêtre',
    windowSize: '{{cols}} x {{rows}}',
    options: 'Options négociées',
    envUser: "Utilisateur d'environnement",
    traffic: 'Trafic',
    trafficValue: '{{client}} client, {{server}} serveur',
    transcript: 'Transcription',
    transcriptLabel: 'Transcription de la session',
    transcriptNote: 'Saisie du client en évidence, échos du serveur fusionnés, séquences de contrôle retirées',
    truncated: 'Transcription coupée à 64 Kio ou 2 000 lignes',
    password: 'Mot de passe',
    empty: 'Aucun texte échangé',
  },
};

export const texts = defineTexts(
  {
    nav: 'Telnet',
    module: 'Telnet sessions',
    view: telnetEn,
    credentials: { kind: { telnet: 'Login prompt' } },
  },
  {
    nav: 'Telnet',
    module: 'Sessions Telnet',
    view: telnetFr,
    credentials: { kind: { telnet: 'Invite de connexion' } },
  },
);

/** Protocol name, written as it is in every language (i18n.test.ts). */
export const names = ['Telnet'];
