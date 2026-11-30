// HTTP Headers: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { ListTree } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './httpHeaders.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/http-headers',
  icon: ListTree,
  group: 'analysis',
  order: 60,
  enabled: true,
  timeRange: true,
  load: () => import('./HttpHeadersView'),
};
