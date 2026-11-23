// Overview: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { LayoutDashboard } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './overview.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/overview',
  icon: LayoutDashboard,
  group: 'session',
  order: 20,
  enabled: true,
  timeRange: true,
  load: () => import('./OverviewView'),
};
