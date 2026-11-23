// Hosts: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Monitor } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './hosts.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/hosts',
  icon: Monitor,
  group: 'more',
  order: 150,
  enabled: false,
};
