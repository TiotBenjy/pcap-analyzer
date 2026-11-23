// Captures: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { FolderOpen } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './captures.i18n';

export const view: ViewManifest = {
  scope: 'global',
  path: '/captures',
  icon: FolderOpen,
  group: 'session',
  order: 10,
  enabled: true,
};
