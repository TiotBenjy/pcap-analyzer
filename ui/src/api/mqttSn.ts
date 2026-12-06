// Typed client of the MQTT-SN routes (crates/netsift-api-messaging/src/mqtt_sn.rs).

import { withRange, type TimeRange } from '../lib/timeRange';
import { apiGet } from './client';
import type { MqttSnClientInfo } from './types/MqttSnClientInfo';
import type { MqttSnDir } from './types/MqttSnDir';
import type { MqttSnDiscoveryInfo } from './types/MqttSnDiscoveryInfo';
import type { MqttSnEnd } from './types/MqttSnEnd';
import type { MqttSnGatewayInfo } from './types/MqttSnGatewayInfo';
import type { MqttSnKind } from './types/MqttSnKind';
import type { MqttSnMessageInfo } from './types/MqttSnMessageInfo';
import type { MqttSnSessionDetail } from './types/MqttSnSessionDetail';
import type { MqttSnSessionInfo } from './types/MqttSnSessionInfo';
import type { MqttSnSignal } from './types/MqttSnSignal';
import type { MqttSnSignalKind } from './types/MqttSnSignalKind';
import type { MqttSnStats } from './types/MqttSnStats';
import type { MqttSnTopicInfo } from './types/MqttSnTopicInfo';
import type { MqttSnTopicType } from './types/MqttSnTopicType';
import type { Page } from './types/Page';

/** Values of the kind filter of the sessions, in display order. */
export const MQTT_SN_KINDS = ['connected', 'partial', 'connectionless'] as const satisfies readonly MqttSnKind[];
/** Values of the result filter of the sessions, in display order. */
export const MQTT_SN_RESULTS = ['accepted', 'rejected', 'none'] as const;
export type MqttSnResultFilter = (typeof MQTT_SN_RESULTS)[number];
/** Values of the end filter of the sessions, in display order. */
export const MQTT_SN_ENDS = ['disconnect', 'asleep', 'timeout', 'capture', 'reconnect', 'gateway'] as const satisfies readonly MqttSnEnd[];
/** Values of the kind filter of the topics, in display order. */
export const MQTT_SN_TOPIC_KINDS = ['registered', 'short', 'predefined', 'unresolved'] as const;
export type MqttSnTopicKind = (typeof MQTT_SN_TOPIC_KINDS)[number];

/** A gateway endpoint as a filter. */
export interface MqttSnGatewayFilter {
  ip: string;
  port: number;
}

export interface MqttSnSessionParams {
  limit?: number;
  cursor?: string | null;
  /** Text in the addresses, client identifier or wireless node. */
  q?: string;
  kind?: MqttSnKind;
  result?: MqttSnResultFilter;
  end?: MqttSnEnd;
  gateway?: MqttSnGatewayFilter;
  /** Client key (`id:<client id>`, `ip:<address>` or `ip:<address>/<node>`). */
  client?: string;
  signal?: MqttSnSignalKind;
  /** One session. */
  session?: number;
}

export interface MqttSnMessageParams {
  limit?: number;
  cursor?: string | null;
  /** Text in the topic or the client identifier. */
  q?: string;
  topic?: string;
  topicType?: MqttSnTopicType;
  topicId?: number;
  dir?: MqttSnDir;
  qos?: number;
  session?: number;
  client?: string;
  gateway?: MqttSnGatewayFilter;
}

export interface MqttSnGroupParams {
  limit?: number;
  cursor?: string | null;
  q?: string;
}

export interface MqttSnTopicParams extends MqttSnGroupParams {
  type?: MqttSnTopicKind;
}

const sessionPath = (id: string): `/${string}` => `/sessions/${encodeURIComponent(id)}/mqtt/sn`;

function query(entries: Record<string, string | number | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(entries)) {
    if (value === undefined || value === null) continue;
    if (typeof value === 'string' && value === '') continue;
    q.set(key, String(value));
  }
  const text = q.toString();
  return text === '' ? '' : `?${text}`;
}

export function getMqttSnStats(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<MqttSnStats> {
  return apiGet(withRange(`${sessionPath(id)}/stats`, range), signal);
}

export function getMqttSnSignals(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<MqttSnSignal[]> {
  return apiGet(withRange(`${sessionPath(id)}/signals`, range), signal);
}

export function listMqttSnSessions(
  id: string,
  params: MqttSnSessionParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqttSnSessionInfo>> {
  const q = query({
    limit: params.limit,
    cursor: params.cursor,
    q: params.q,
    kind: params.kind,
    result: params.result,
    end: params.end,
    gateway: params.gateway?.ip,
    gateway_port: params.gateway?.port,
    client: params.client,
    signal: params.signal,
    session: params.session,
  });
  return apiGet(withRange(`${sessionPath(id)}/sessions${q}`, range), signal);
}

/** A session with its topic table, subscriptions and sleep cycles, not filtered by the range. */
export function getMqttSnSession(id: string, session: number, signal?: AbortSignal): Promise<MqttSnSessionDetail> {
  return apiGet(`${sessionPath(id)}/sessions/${session}`, signal);
}

export function listMqttSnTranscript(
  id: string,
  session: number,
  params: { limit?: number; cursor?: string | null } = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqttSnMessageInfo>> {
  const q = query({ limit: params.limit, cursor: params.cursor });
  return apiGet(withRange(`${sessionPath(id)}/sessions/${session}/messages${q}`, range), signal);
}

export function listMqttSnClients(
  id: string,
  params: MqttSnGroupParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqttSnClientInfo>> {
  const q = query({ limit: params.limit, cursor: params.cursor, q: params.q });
  return apiGet(withRange(`${sessionPath(id)}/clients${q}`, range), signal);
}

export function listMqttSnGateways(
  id: string,
  params: MqttSnGroupParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqttSnGatewayInfo>> {
  const q = query({ limit: params.limit, cursor: params.cursor, q: params.q });
  return apiGet(withRange(`${sessionPath(id)}/gateways${q}`, range), signal);
}

export function listMqttSnDiscovery(
  id: string,
  params: { limit?: number; cursor?: string | null; gateway?: MqttSnGatewayFilter } = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqttSnDiscoveryInfo>> {
  const q = query({
    limit: params.limit,
    cursor: params.cursor,
    gateway: params.gateway?.ip,
    gateway_port: params.gateway?.port,
  });
  return apiGet(withRange(`${sessionPath(id)}/discovery${q}`, range), signal);
}

export function listMqttSnTopics(
  id: string,
  params: MqttSnTopicParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqttSnTopicInfo>> {
  const q = query({ limit: params.limit, cursor: params.cursor, q: params.q, type: params.type });
  return apiGet(withRange(`${sessionPath(id)}/topics${q}`, range), signal);
}

export function listMqttSnMessages(
  id: string,
  params: MqttSnMessageParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqttSnMessageInfo>> {
  const q = query({
    limit: params.limit,
    cursor: params.cursor,
    q: params.q,
    topic: params.topic,
    topic_type: params.topicType,
    topic_id: params.topicId,
    dir: params.dir,
    qos: params.qos,
    session: params.session,
    client: params.client,
    gateway: params.gateway?.ip,
    gateway_port: params.gateway?.port,
  });
  return apiGet(withRange(`${sessionPath(id)}/messages${q}`, range), signal);
}
