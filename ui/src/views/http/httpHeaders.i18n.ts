// Strings of the HTTP Headers view: sidebar label, Overview module card and view strings
// (`nav.items.httpHeaders`, `nav.modules.httpHeaders`, `views.httpHeaders`). Same keys in both languages (i18n.test.ts).
// docs/specs/http-headers.md.

import { defineTexts } from '../../i18n/types';

export const httpHeadersEn = {
  subtitle: 'Headers of the HTTP requests and responses',
  transactions: 'Transactions',
  searchPlaceholder: 'Name or value',
  nameLabel: 'Header name',
  namePlaceholder: 'Any header',
  listLabel: 'HTTP transactions and their headers',
  topNames: 'Most used headers',
};

export const httpHeadersFr: typeof httpHeadersEn = {
  subtitle: 'En-têtes des requêtes et réponses HTTP',
  transactions: 'Transactions',
  searchPlaceholder: 'Nom ou valeur',
  nameLabel: "Nom d'en-tête",
  namePlaceholder: 'Tous les en-têtes',
  listLabel: 'Transactions HTTP et leurs en-têtes',
  topNames: 'En-têtes les plus utilisés',
};

export const texts = defineTexts(
  {
    nav: 'HTTP Headers',
    module: 'HTTP header names and values across requests',
    view: httpHeadersEn,
  },
  {
    nav: 'En-têtes HTTP',
    module: "Noms et valeurs d'en-têtes HTTP des requêtes",
    view: httpHeadersFr,
  },
);
