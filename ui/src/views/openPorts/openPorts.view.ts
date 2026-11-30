// Open Ports: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { DoorOpen } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './openPorts.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/open-ports',
  icon: DoorOpen,
  group: 'analysis',
  order: 90,
  enabled: true,
  timeRange: true,
  load: () => import('./OpenPortsView'),
};
