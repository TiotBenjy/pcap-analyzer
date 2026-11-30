// Strings of the WiFi view: sidebar label and Overview module card
// (`nav.items.wifi`, `nav.modules.wifi`). Same keys in both languages (i18n.test.ts).

import { defineTexts } from '../../i18n/types';

export const texts = defineTexts(
  {
    nav: 'WiFi',
    module: 'Wi-Fi networks, clients and handshakes',
  },
  {
    nav: 'Wi-Fi',
    module: 'Réseaux Wi-Fi, clients et handshakes',
  },
);
