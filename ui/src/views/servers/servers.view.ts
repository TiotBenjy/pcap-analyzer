// Servers: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Server } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './servers.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/servers',
  icon: Server,
  group: 'analysis',
  order: 130,
  enabled: true,
  timeRange: true,
  load: () => import('./ServersView'),
};
