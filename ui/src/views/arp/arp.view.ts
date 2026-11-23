// ARP: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Network } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './arp.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/arp',
  icon: Network,
  group: 'more',
  order: 220,
  enabled: true,
  timeRange: true,
  load: () => import('./ArpView'),
};
