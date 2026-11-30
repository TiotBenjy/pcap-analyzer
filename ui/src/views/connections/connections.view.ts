// Connections: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Cable } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './connections.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/connections',
  icon: Cable,
  group: 'analysis',
  order: 80,
  enabled: true,
  timeRange: true,
  load: () => import('./ConnectionsView'),
};
