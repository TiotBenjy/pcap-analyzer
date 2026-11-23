// SSDP: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Radar } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './ssdp.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/ssdp',
  icon: Radar,
  group: 'more',
  order: 200,
  enabled: true,
  timeRange: true,
  load: () => import('./SsdpView'),
};
