// Strings of the Hosts view: sidebar label and Overview module card
// (`nav.items.hosts`, `nav.modules.hosts`). Same keys in both languages (i18n.test.ts).

import { defineTexts } from '../../i18n/types';

export const texts = defineTexts(
  {
    nav: 'Hosts',
    module: 'One sheet per host with everything seen about it',
  },
  {
    nav: 'Hôtes',
    module: 'Une fiche par hôte avec tout ce qui a été observé',
  },
);
