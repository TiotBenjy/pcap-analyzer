// IBM MQ: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Inbox } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './ibmMq.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/ibm-mq',
  icon: Inbox,
  group: 'more',
  order: 250,
  enabled: true,
  timeRange: true,
  load: () => import('./IbmMqView'),
};
