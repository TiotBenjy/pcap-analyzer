// Hosts: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
// docs/specs/hosts.md: the list (`/hosts`) and the page of one host (`/hosts/$ip`).
import { Monitor } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './hosts.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/hosts',
  icon: Monitor,
  group: 'more',
  order: 150,
  enabled: true,
  timeRange: true,
  load: () => import('./HostsView'),
  subPaths: ['/$ip'],
};
