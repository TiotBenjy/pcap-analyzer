// Credentials: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { KeyRound } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './credentials.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/credentials',
  icon: KeyRound,
  group: 'analysis',
  order: 120,
  enabled: true,
  timeRange: true,
  load: () => import('./CredentialsView'),
};
