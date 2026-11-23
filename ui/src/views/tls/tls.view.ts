// SSL/TLS: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Lock } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './tls.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/tls',
  icon: Lock,
  group: 'analysis',
  order: 70,
  enabled: true,
  timeRange: true,
  load: () => import('./TlsView'),
};
