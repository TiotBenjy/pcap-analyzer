// Typed client of the Wi-Fi routes (crates/netsift-api-local/src/wifi.rs). No handshake, key or
// EAPOL data exists on these routes: only the 802.11 management inventory (scope note of the spec).

import { withRange, type TimeRange } from '../lib/timeRange';
import { apiGet } from './client';
import type { PageParams } from './sessions';
import type { Page } from './types/Page';
import type { WifiAccessPoint } from './types/WifiAccessPoint';
import type { WifiBroadcast } from './types/WifiBroadcast';
import type { WifiClientLink } from './types/WifiClientLink';
import type { WifiCounts } from './types/WifiCounts';
import type { WifiEncryption } from './types/WifiEncryption';
import type { WifiProbeRequest } from './types/WifiProbeRequest';

/** Sort orders shared by every sub-tab list (`sort` query parameter). */
export const WIFI_SORTS = ['frames', 'first_seen', 'last_seen'] as const;
export type WifiSort = (typeof WIFI_SORTS)[number];

/** Encryption classes, strongest last (rank used by the `encryption` filter). */
export const WIFI_ENCRYPTIONS: readonly WifiEncryption[] = ['open', 'wep', 'wpa', 'wpa2', 'wpa3'];

/** Filters of the access points list. */
export interface ApFilters {
  /** Substring of the BSSID, SSID or vendor. */
  q?: string | undefined;
  /** Keep a single encryption class. */
  encryption?: WifiEncryption | undefined;
}

/** Filters of the broadcast and probe-request lists. */
export interface MacFilters {
  q?: string | undefined;
}

/** Filters of the client-to-client list. */
export interface LinkFilters {
  q?: string | undefined;
  /** Links involving this address (source or destination). */
  mac?: string | undefined;
}

const wifiPath = (id: string): `/${string}` => `/sessions/${encodeURIComponent(id)}/wifi`;

function query(entries: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(entries)) {
    if (value === undefined || value === null || value === false || value === '') continue;
    q.set(key, String(value));
  }
  const text = q.toString();
  return text === '' ? '' : `?${text}`;
}

const encRank = (e: WifiEncryption): number => WIFI_ENCRYPTIONS.indexOf(e);

export function getWifiCounts(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<WifiCounts> {
  return apiGet(withRange(`${wifiPath(id)}/counts`, range), signal);
}

export function listWifiAccessPoints(
  id: string,
  filters: ApFilters,
  sort: WifiSort,
  params: PageParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<WifiAccessPoint>> {
  const q = query({
    limit: params.limit,
    cursor: params.cursor,
    sort,
    q: filters.q?.trim(),
    encryption: filters.encryption === undefined ? undefined : encRank(filters.encryption),
  });
  return apiGet(withRange(`${wifiPath(id)}/access-points${q}`, range), signal);
}

export function listWifiBroadcast(
  id: string,
  filters: MacFilters,
  sort: WifiSort,
  params: PageParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<WifiBroadcast>> {
  const q = query({ limit: params.limit, cursor: params.cursor, sort, q: filters.q?.trim() });
  return apiGet(withRange(`${wifiPath(id)}/broadcast${q}`, range), signal);
}

export function listWifiClientLinks(
  id: string,
  filters: LinkFilters,
  sort: WifiSort,
  params: PageParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<WifiClientLink>> {
  const q = query({ limit: params.limit, cursor: params.cursor, sort, q: filters.q?.trim(), mac: filters.mac?.trim() });
  return apiGet(withRange(`${wifiPath(id)}/client-links${q}`, range), signal);
}

export function listWifiProbeRequests(
  id: string,
  filters: MacFilters,
  sort: WifiSort,
  params: PageParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<WifiProbeRequest>> {
  const q = query({ limit: params.limit, cursor: params.cursor, sort, q: filters.q?.trim() });
  return apiGet(withRange(`${wifiPath(id)}/probe-requests${q}`, range), signal);
}
