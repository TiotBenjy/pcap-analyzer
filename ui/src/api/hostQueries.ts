import { keepPreviousData, useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useViewRange } from '../app/timeRange';
import { rangeKey, type TimeRange } from '../lib/timeRange';
import {
  getHostCredentials,
  getHostFiles,
  getHostListStats,
  getHostLocal,
  getHostMessaging,
  getHostPeers,
  getHostServices,
  getHostSummary,
  getHostTimeline,
  getHostWeb,
  type HostListParams,
  listHosts,
} from './hosts';

// Query hooks of the Hosts view: one query per section of the host page (ADR-043). Keys live under
// the session detail key, so invalidating a session refreshes these too.
export type HostSection = 'summary' | 'timeline' | 'peers' | 'services' | 'web' | 'local' | 'files' | 'messaging' | 'credentials';

export const hostKeys = {
  list: (id: string, p: HostListParams, range: TimeRange | null = null) => ['sessions', 'detail', id, 'hosts', p, rangeKey(range)] as const,
  stats: (id: string, range: TimeRange | null = null) => ['sessions', 'detail', id, 'hosts-stats', rangeKey(range)] as const,
  section: (id: string, ip: string, section: HostSection, range: TimeRange | null = null) =>
    ['sessions', 'detail', id, 'host', ip, section, rangeKey(range)] as const,
};

/** `enabled`: false while the session is importing or failed (the routes answer 409). */
export function useHosts(id: string, params: HostListParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: hostKeys.list(id, params, range),
    queryFn: ({ pageParam, signal }) => listHosts(id, params, pageParam, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useHostListStats(id: string, enabled: boolean) {
  const range = useViewRange();
  return useQuery({
    queryKey: hostKeys.stats(id, range),
    queryFn: ({ signal }) => getHostListStats(id, signal, range),
    enabled,
  });
}

const FETCHERS = {
  summary: getHostSummary,
  timeline: getHostTimeline,
  peers: getHostPeers,
  services: getHostServices,
  web: getHostWeb,
  local: getHostLocal,
  files: getHostFiles,
  messaging: getHostMessaging,
  credentials: getHostCredentials,
} as const;

type Fetched<S extends HostSection> = Awaited<ReturnType<(typeof FETCHERS)[S]>>;

/** One section of the host page; `enabled` false while the session is not viewable or the section is folded. */
export function useHostSection<S extends HostSection>(id: string, ip: string, section: S, enabled: boolean) {
  const range = useViewRange();
  const fetcher = FETCHERS[section] as (id: string, ip: string, signal?: AbortSignal, range?: TimeRange | null) => Promise<Fetched<S>>;
  return useQuery({
    queryKey: hostKeys.section(id, ip, section, range),
    queryFn: ({ signal }) => fetcher(id, ip, signal, range),
    enabled,
    // A host absent from the range answers 404: shown at once, never retried.
    retry: false,
  });
}
