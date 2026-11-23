// DNS: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Globe } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './dns.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/dns',
  icon: Globe,
  group: 'analysis',
  order: 40,
  enabled: true,
  timeRange: true,
  load: () => import('./DnsView'),
};
