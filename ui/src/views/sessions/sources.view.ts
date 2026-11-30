// Sources: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { FileStack } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './sources.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/sources',
  icon: FileStack,
  group: 'session',
  order: 30,
  enabled: true,
  load: () => import('./SourcesView'),
};
