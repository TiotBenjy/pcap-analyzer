// Telnet: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { SquareTerminal } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './telnet.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/telnet',
  icon: SquareTerminal,
  group: 'more',
  order: 180,
  enabled: true,
  timeRange: true,
  load: () => import('./TelnetView'),
};
