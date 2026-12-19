// Wi-Fi: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Wifi } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './wifi.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/wifi',
  icon: Wifi,
  group: 'more',
  order: 240,
  enabled: true,
  timeRange: true,
  load: () => import('./WifiView'),
};
