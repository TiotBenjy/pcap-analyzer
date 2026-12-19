import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useViewRange } from '../app/timeRange';
import { rangeKey, type TimeRange } from '../lib/timeRange';
import { fetchAll } from './sessionQueries';
import {
  type ApFilters,
  getWifiCounts,
  type LinkFilters,
  listWifiAccessPoints,
  listWifiBroadcast,
  listWifiClientLinks,
  listWifiProbeRequests,
  type MacFilters,
  type WifiSort,
} from './wifi';

// Query hooks of the Wi-Fi view, under the session detail key (invalidated with the session).

/** Rows loaded in each sub-tab table (the view tells when the list is cut). */
export const WIFI_LIST_LIMIT = 5000;

export const wifiKeys = {
  counts: (id: string, range: TimeRange | null = null) => ['sessions', 'detail', id, 'wifi', 'counts', rangeKey(range)] as const,
  accessPoints: (id: string, filters: ApFilters, sort: WifiSort, range: TimeRange | null = null) =>
    ['sessions', 'detail', id, 'wifi', 'access-points', filters, sort, rangeKey(range)] as const,
  broadcast: (id: string, filters: MacFilters, sort: WifiSort, range: TimeRange | null = null) =>
    ['sessions', 'detail', id, 'wifi', 'broadcast', filters, sort, rangeKey(range)] as const,
  clientLinks: (id: string, filters: LinkFilters, sort: WifiSort, range: TimeRange | null = null) =>
    ['sessions', 'detail', id, 'wifi', 'client-links', filters, sort, rangeKey(range)] as const,
  probeRequests: (id: string, filters: MacFilters, sort: WifiSort, range: TimeRange | null = null) =>
    ['sessions', 'detail', id, 'wifi', 'probe-requests', filters, sort, rangeKey(range)] as const,
};

/** `enabled`: false while the session is importing or failed (the routes answer 409). */
export function useWifiCounts(id: string, enabled: boolean) {
  const range = useViewRange();
  return useQuery({ queryKey: wifiKeys.counts(id, range), queryFn: ({ signal }) => getWifiCounts(id, signal, range), enabled });
}

export function useWifiAccessPoints(id: string, filters: ApFilters, sort: WifiSort, enabled: boolean) {
  const range = useViewRange();
  return useQuery({
    queryKey: wifiKeys.accessPoints(id, filters, sort, range),
    queryFn: ({ signal }) => fetchAll((p) => listWifiAccessPoints(id, filters, sort, p, signal, range), WIFI_LIST_LIMIT),
    enabled,
    placeholderData: keepPreviousData,
  });
}

export function useWifiBroadcast(id: string, filters: MacFilters, sort: WifiSort, enabled: boolean) {
  const range = useViewRange();
  return useQuery({
    queryKey: wifiKeys.broadcast(id, filters, sort, range),
    queryFn: ({ signal }) => fetchAll((p) => listWifiBroadcast(id, filters, sort, p, signal, range), WIFI_LIST_LIMIT),
    enabled,
    placeholderData: keepPreviousData,
  });
}

export function useWifiClientLinks(id: string, filters: LinkFilters, sort: WifiSort, enabled: boolean) {
  const range = useViewRange();
  return useQuery({
    queryKey: wifiKeys.clientLinks(id, filters, sort, range),
    queryFn: ({ signal }) => fetchAll((p) => listWifiClientLinks(id, filters, sort, p, signal, range), WIFI_LIST_LIMIT),
    enabled,
    placeholderData: keepPreviousData,
  });
}

export function useWifiProbeRequests(id: string, filters: MacFilters, sort: WifiSort, enabled: boolean) {
  const range = useViewRange();
  return useQuery({
    queryKey: wifiKeys.probeRequests(id, filters, sort, range),
    queryFn: ({ signal }) => fetchAll((p) => listWifiProbeRequests(id, filters, sort, p, signal, range), WIFI_LIST_LIMIT),
    enabled,
    placeholderData: keepPreviousData,
  });
}
