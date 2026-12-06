// Filters of the MQTT-SN lists set from the other blocks of the view (signals, clients,
// gateways, topics, messages).

import type { MqttSnSignalKind } from '../../../api/types/MqttSnSignalKind';
import type { MqttSnStats } from '../../../api/types/MqttSnStats';
import type { MqttSnTopicType } from '../../../api/types/MqttSnTopicType';

export const SN_SECTIONS = ['sessions', 'clients', 'gateways', 'topics', 'messages'] as const;
export type SnSection = (typeof SN_SECTIONS)[number];

/** Filters of the session list. */
export interface SnSessionFilters {
  client: { key: string; label: string } | null;
  gateway: { ip: string; port: number } | null;
  signal: MqttSnSignalKind | null;
  session: { id: number; label: string } | null;
}

/** A topic of the message filters: a name, or the id of a predefined or unresolved topic. */
export interface SnTopicFilter {
  label: string;
  topic?: string;
  topicType?: MqttSnTopicType;
  topicId?: number;
}

/** Filters of the message list. */
export interface SnMessageFilters {
  topic: SnTopicFilter | null;
  session: { id: number; label: string } | null;
  client: { key: string; label: string } | null;
  gateway: { ip: string; port: number } | null;
}

export const NO_SN_SESSION_FILTERS: SnSessionFilters = { client: null, gateway: null, signal: null, session: null };

export const NO_SN_MESSAGE_FILTERS: SnMessageFilters = { topic: null, session: null, client: null, gateway: null };

/** Reads the `sn` query parameter (section of the sub-tab) from the hash location. */
export function initialSnSection(): SnSection {
  const hash = window.location.hash;
  const query = hash.includes('?') ? hash.slice(hash.indexOf('?') + 1) : '';
  const section = new URLSearchParams(query).get('sn');
  return SN_SECTIONS.find((s) => s === section) ?? 'sessions';
}

/** Figures of a session without MQTT-SN (or whose MQTT-SN figures could not be read: the MQTT
 * sub-tabs stay usable). */
export const NO_SN_STATS: MqttSnStats = {
  sessions: 0,
  connected: 0,
  partial: 0,
  connectionless: 0,
  clients: 0,
  forwarded_clients: 0,
  gateways: 0,
  gateways_announced: 0,
  public_gateways: 0,
  asleep: 0,
  sleeps: 0,
  wakeups: 0,
  publish_c2g: 0,
  publish_g2c: 0,
  qos_m1: 0,
  payload_bytes: 0,
  registered: 0,
  topics: 0,
  unresolved: 0,
  rejections: 0,
  advertise: 0,
  searchgw: 0,
  gwinfo: 0,
  unfollowed: 0,
  signals: [],
};
