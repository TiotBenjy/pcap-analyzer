// FTP: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Upload } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './ftp.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/ftp',
  icon: Upload,
  group: 'more',
  order: 170,
  enabled: true,
  timeRange: true,
  load: () => import('./FtpView'),
};
