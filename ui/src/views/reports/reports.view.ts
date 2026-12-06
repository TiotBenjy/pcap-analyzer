// Reports: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
// An action of the session rather than an analysis tab: in the `session` group, without a card
// among the Overview modules (docs/specs/reports.md).
import { FileChartColumn } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './reports.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/reports',
  icon: FileChartColumn,
  group: 'session',
  order: 260,
  enabled: true,
  timeRange: true,
  load: () => import('./ReportsView'),
};
