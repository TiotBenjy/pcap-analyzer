// Documents: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { FileText } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './documents.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/documents',
  icon: FileText,
  group: 'more',
  order: 160,
  enabled: true,
  timeRange: true,
  load: () => import('./DocumentsView'),
};
