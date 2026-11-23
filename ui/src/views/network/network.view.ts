// Network: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Share2 } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './network.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/network',
  icon: Share2,
  group: 'analysis',
  order: 140,
  enabled: true,
  timeRange: true,
  load: () => import('./NetworkView'),
};
