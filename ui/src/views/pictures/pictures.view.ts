// Pictures: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Image } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './pictures.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/pictures',
  icon: Image,
  group: 'analysis',
  order: 110,
  enabled: true,
  timeRange: true,
  load: () => import('./PicturesView'),
};
