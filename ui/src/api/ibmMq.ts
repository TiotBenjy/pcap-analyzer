// Typed client of the IBM MQ routes (crates/netsift-api-messaging/src/ibm_mq.rs).

import { withRange, type TimeRange } from '../lib/timeRange';
import { apiGet } from './client';
import type { IbmMqKind } from './types/IbmMqKind';
import type { IbmMqMsgDir } from './types/IbmMqMsgDir';
import type { IbmMqSignalKind } from './types/IbmMqSignalKind';
import type { IbmMqStats } from './types/IbmMqStats';
import type { MqConnectionDetail } from './types/MqConnectionDetail';
import type { MqConnectionInfo } from './types/MqConnectionInfo';
import type { MqOperationInfo } from './types/MqOperationInfo';
import type { MqQueueInfo } from './types/MqQueueInfo';
import type { MqQueueManagerInfo } from './types/MqQueueManagerInfo';
import type { MqSignal } from './types/MqSignal';
import type { MqTlsSessionInfo } from './types/MqTlsSessionInfo';
import type { Page } from './types/Page';

/** Values of the result filter of the connections, in display order. */
export const IBM_MQ_LOGINS = ['accepted', 'rejected', 'none'] as const;
export type IbmMqLoginFilter = (typeof IBM_MQ_LOGINS)[number];
/** Values of the type filter of the connections, in display order. */
export const IBM_MQ_KINDS = ['client', 'message'] as const satisfies readonly IbmMqKind[];
/** Values of the direction filter of the messages, in display order. */
export const IBM_MQ_DIRS = ['put', 'get', 'transmit'] as const satisfies readonly IbmMqMsgDir[];

/** A queue manager endpoint as a filter. */
export interface IbmMqServerFilter {
  ip: string;
  port: number;
}

export interface IbmMqConnectionParams {
  limit?: number;
  cursor?: string | null;
  /** Text in the addresses, channel, queue managers, users or application. */
  q?: string;
  kind?: IbmMqKind;
  login?: IbmMqLoginFilter;
  qmgr?: string;
  server?: IbmMqServerFilter;
  channel?: string;
  user?: string;
  signal?: IbmMqSignalKind;
  /** One connection (flow id). */
  flow?: number;
}

export interface IbmMqMessageParams {
  limit?: number;
  cursor?: string | null;
  /** Text in the queue, the user of the descriptor or the application. */
  q?: string;
  queue?: string;
  qmgr?: string;
  dir?: IbmMqMsgDir;
  user?: string;
  flow?: number;
}

export interface IbmMqListParams {
  limit?: number;
  cursor?: string | null;
  q?: string;
  /** Queue list only: queue manager of the objects. */
  qmgr?: string;
}

const sessionPath = (id: string): `/${string}` => `/sessions/${encodeURIComponent(id)}/ibm-mq`;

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

export function getIbmMqStats(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<IbmMqStats> {
  return apiGet(withRange(`${sessionPath(id)}/stats`, range), signal);
}

export function getIbmMqSignals(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<MqSignal[]> {
  return apiGet(withRange(`${sessionPath(id)}/signals`, range), signal);
}

export function listIbmMqConnections(
  id: string,
  params: IbmMqConnectionParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqConnectionInfo>> {
  const q = query({
    limit: params.limit,
    cursor: params.cursor,
    q: params.q,
    kind: params.kind,
    login: params.login,
    qmgr: params.qmgr,
    server: params.server?.ip,
    server_port: params.server?.port,
    channel: params.channel,
    user: params.user,
    signal: params.signal,
    flow: params.flow,
  });
  return apiGet(withRange(`${sessionPath(id)}/connections${q}`, range), signal);
}

/** A connection with its password (sensitive), not filtered by the time range. */
export function getIbmMqConnection(id: string, flow: number, signal?: AbortSignal): Promise<MqConnectionDetail> {
  return apiGet(`${sessionPath(id)}/connections/${flow}`, signal);
}

export function listIbmMqOperations(
  id: string,
  flow: number,
  params: { limit?: number; cursor?: string | null } = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqOperationInfo>> {
  const q = query({ limit: params.limit, cursor: params.cursor });
  return apiGet(withRange(`${sessionPath(id)}/connections/${flow}/operations${q}`, range), signal);
}

export function listIbmMqQueueManagers(
  id: string,
  params: IbmMqListParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqQueueManagerInfo>> {
  const q = query({ limit: params.limit, cursor: params.cursor, q: params.q });
  return apiGet(withRange(`${sessionPath(id)}/queue-managers${q}`, range), signal);
}

export function listIbmMqQueues(
  id: string,
  params: IbmMqListParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqQueueInfo>> {
  const q = query({
    limit: params.limit,
    cursor: params.cursor,
    q: params.q,
    qmgr: params.qmgr,
  });
  return apiGet(withRange(`${sessionPath(id)}/queues${q}`, range), signal);
}

export function listIbmMqMessages(
  id: string,
  params: IbmMqMessageParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqOperationInfo>> {
  const q = query({
    limit: params.limit,
    cursor: params.cursor,
    q: params.q,
    queue: params.queue,
    qmgr: params.qmgr,
    dir: params.dir,
    user: params.user,
    flow: params.flow,
  });
  return apiGet(withRange(`${sessionPath(id)}/messages${q}`, range), signal);
}

export function listIbmMqTls(
  id: string,
  params: IbmMqListParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<MqTlsSessionInfo>> {
  const q = query({ limit: params.limit, cursor: params.cursor, q: params.q });
  return apiGet(withRange(`${sessionPath(id)}/tls${q}`, range), signal);
}
