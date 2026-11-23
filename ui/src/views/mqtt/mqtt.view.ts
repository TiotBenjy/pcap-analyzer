// MQTT: entry of the view (sidebar, route, time range), collected by src/views/registry.ts.
import { RadioTower } from 'lucide-react';
import type { ViewManifest } from '../../app/views';

export { texts } from './mqtt.i18n';

export const view: ViewManifest = {
  scope: 'session',
  path: '/mqtt',
  icon: RadioTower,
  group: 'more',
  order: 190,
  enabled: true,
  timeRange: true,
  load: () => import('./MqttView'),
};
