// HTTP: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { ArrowLeftRight } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './http.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/http',
  icon: ArrowLeftRight,
  group: 'analysis',
  order: 50,
  enabled: true,
  timeRange: true,
  load: () => import('./HttpView'),
};
