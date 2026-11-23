// SMB: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { FolderTree } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './smb.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/smb',
  icon: FolderTree,
  group: 'analysis',
  order: 100,
  enabled: true,
  timeRange: true,
  load: () => import('./SmbView'),
};
