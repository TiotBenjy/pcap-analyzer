// Ethernet: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Router } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './ethernet.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/ethernet',
  icon: Router,
  group: 'more',
  order: 230,
  enabled: true,
  timeRange: true,
  load: () => import('./EthernetView'),
};
