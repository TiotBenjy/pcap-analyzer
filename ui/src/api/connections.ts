// Typed client of the Connections and Open Ports routes (query hooks: connectionQueries.ts)
// (crates/netsift-api-traffic/src/connections.rs, ports.rs).

import { withRange, type TimeRange } from '../lib/timeRange';
import { apiGet } from './client';
import type { AddressCategory } from './types/AddressCategory';
import type { ConnectionMatrix } from './types/ConnectionMatrix';
import type { ConnectionStats } from './types/ConnectionStats';
import type { ConversationInfo } from './types/ConversationInfo';
import type { HostOpenPorts } from './types/HostOpenPorts';
import type { OpenPortStats } from './types/OpenPortStats';
import type { Page } from './types/Page';

/** Sizes accepted by `/connections/top`. */
export const TOP_SIZES = [10, 20, 50] as const;
export type TopSize = (typeof TOP_SIZES)[number];

/** Rows per page of the tables (the server allows up to 1000). */
export const PAGE_SIZE = 100;

/** Orders of the conversation list (`sort` and `order` of `/connections`). */
export const CONVERSATION_SORTS = ['bytes', 'packets', 'flows', 'last', 'first'] as const;
export type ConversationSort = (typeof CONVERSATION_SORTS)[number];

const SORT_PARAMS: Record<ConversationSort, { sort: string; order: 'asc' | 'desc' }> = {
  bytes: { sort: 'bytes', order: 'desc' },
  packets: { sort: 'packets', order: 'desc' },
  flows: { sort: 'flows', order: 'desc' },
  // Latest activity first, or the earliest conversations first.
  last: { sort: 'last_ts', order: 'desc' },
  first: { sort: 'first_ts', order: 'asc' },
};

/**
 * Protocol labels a conversation can carry (`netsift_analyze_core::classify`, stable): the
 * choices of the protocol filter. `tcp`, `udp`, `icmp` and `ip` mark flows without an identified
 * application protocol (`non_ip` frames make no conversation).
 */
export const CONVERSATION_PROTOCOLS = [
  'dhcp',
  'dns',
  'ftp',
  'http',
  'ibm_mq',
  'imap',
  'kerberos',
  'ldap',
  'mqtt',
  'mqtt_sn',
  'netbios',
  'ntp',
  'pop3',
  'rdp',
  'sip',
  'smb',
  'smtp',
  'snmp',
  'ssdp',
  'ssh',
  'syslog',
  'telnet',
  'tls',
  'tcp',
  'udp',
  'icmp',
  'ip',
] as const;

/** Display name of a protocol label (`ibm_mq` -> `IBM MQ`). */
export function protocolName(label: string): string {
  if (label === 'mqtt_sn') return 'MQTT-SN';
  return label.replaceAll('_', ' ').toUpperCase();
}

export interface ConversationFilters {
  /** Substring of the source IP or name. */
  from?: string;
  /** Substring of the destination IP or name. */
  to?: string;
  /** Protocol label carried by at least one flow. */
  protocol?: string;
  /** Address categories, one end at least in one of them; `undefined` = all. */
  categories?: readonly AddressCategory[];
  /** Order of the list; by bytes when absent. */
  sort?: ConversationSort;
}

export interface PortFilters {
  /** Address categories of the host; `undefined` = all, empty = none. */
  categories?: readonly AddressCategory[];
  /** Host IP or name, service name or port number. */
  q?: string;
}

const sessionPath = (id: string): `/${string}` => `/sessions/${encodeURIComponent(id)}`;

function query(params: Record<string, string | number | boolean | undefined | null>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null) continue;
    q.set(k, String(v));
  }
  const text = q.toString();
  return text === '' ? '' : `?${text}`;
}

const trimmed = (s: string | undefined) => (s === undefined || s.trim() === '' ? undefined : s.trim());

export function listConversations(
  id: string,
  filters: ConversationFilters,
  cursor: string | null,
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<ConversationInfo>> {
  const order = SORT_PARAMS[filters.sort ?? 'bytes'];
  const q = query({
    limit: PAGE_SIZE,
    cursor,
    from: trimmed(filters.from),
    to: trimmed(filters.to),
    protocol: filters.protocol,
    category: filters.categories?.join(','),
    ...(filters.sort === undefined || filters.sort === 'bytes' ? {} : order),
  });
  return apiGet(withRange(`${sessionPath(id)}/connections${q}`, range), signal);
}

export function getConnectionStats(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<ConnectionStats> {
  return apiGet(withRange(`${sessionPath(id)}/connections/stats`, range), signal);
}

export function getConnectionTop(
  id: string,
  n: TopSize,
  excludeDns: boolean,
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<ConnectionMatrix> {
  return apiGet(withRange(`${sessionPath(id)}/connections/top${query({ n, exclude_dns: excludeDns })}`, range), signal);
}

export function listOpenPorts(
  id: string,
  filters: PortFilters,
  cursor: string | null,
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<HostOpenPorts>> {
  const q = query({
    limit: PAGE_SIZE,
    cursor,
    category: filters.categories?.join(','),
    q: trimmed(filters.q),
  });
  return apiGet(withRange(`${sessionPath(id)}/open-ports${q}`, range), signal);
}

export function getOpenPortStats(
  id: string,
  categories: readonly AddressCategory[] | undefined,
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<OpenPortStats> {
  return apiGet(withRange(`${sessionPath(id)}/open-ports/stats${query({ category: categories?.join(','), n: 15 })}`, range), signal);
}
