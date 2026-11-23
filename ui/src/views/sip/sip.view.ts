// SIP: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { Phone } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './sip.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/sip',
  icon: Phone,
  group: 'more',
  order: 210,
  enabled: true,
  timeRange: true,
  load: () => import('./SipView'),
};
