import { keepPreviousData, useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useViewRange } from '../app/timeRange';
import { rangeKey, type TimeRange } from '../lib/timeRange';
import {
  getIbmMqConnection,
  getIbmMqSignals,
  getIbmMqStats,
  type IbmMqConnectionParams,
  type IbmMqListParams,
  type IbmMqMessageParams,
  listIbmMqConnections,
  listIbmMqMessages,
  listIbmMqOperations,
  listIbmMqQueueManagers,
  listIbmMqQueues,
  listIbmMqTls,
} from './ibmMq';

// Query hooks of the IBM MQ view, keyed under the session detail so a session refresh covers
// them. Lists and statistics apply the time range (ADR-030, last element of their keys); the
// detail of a connection does not.

/** Rows fetched per page of the lists. */
export const IBM_MQ_PAGE_SIZE = 200;
/** Operations fetched per page of a transcript. */
export const IBM_MQ_OPERATION_PAGE = 500;

const base = (id: string) => ['sessions', 'detail', id, 'ibmMq'] as const;

export const ibmMqKeys = {
  stats: (id: string, range: TimeRange | null = null) => [...base(id), 'stats', rangeKey(range)] as const,
  signals: (id: string, range: TimeRange | null = null) => [...base(id), 'signals', rangeKey(range)] as const,
  connections: (id: string, params: IbmMqConnectionParams, range: TimeRange | null = null) =>
    [...base(id), 'connections', params, rangeKey(range)] as const,
  connection: (id: string, flow: number) => [...base(id), 'connection', flow] as const,
  operations: (id: string, flow: number, range: TimeRange | null = null) => [...base(id), 'operations', flow, rangeKey(range)] as const,
  queueManagers: (id: string, params: IbmMqListParams, range: TimeRange | null = null) =>
    [...base(id), 'queueManagers', params, rangeKey(range)] as const,
  queues: (id: string, params: IbmMqListParams, range: TimeRange | null = null) =>
    [...base(id), 'queues', params, rangeKey(range)] as const,
  messages: (id: string, params: IbmMqMessageParams, range: TimeRange | null = null) =>
    [...base(id), 'messages', params, rangeKey(range)] as const,
  tls: (id: string, params: IbmMqListParams, range: TimeRange | null = null) => [...base(id), 'tls', params, rangeKey(range)] as const,
};

/** `enabled`: false while the session is importing or failed (the routes answer 409). */
export function useIbmMqStats(id: string, enabled: boolean) {
  const range = useViewRange();
  return useQuery({
    queryKey: ibmMqKeys.stats(id, range),
    queryFn: ({ signal }) => getIbmMqStats(id, signal, range),
    enabled,
  });
}

export function useIbmMqSignals(id: string, enabled: boolean) {
  const range = useViewRange();
  return useQuery({
    queryKey: ibmMqKeys.signals(id, range),
    queryFn: ({ signal }) => getIbmMqSignals(id, signal, range),
    enabled,
  });
}

export function useIbmMqConnections(id: string, params: IbmMqConnectionParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: ibmMqKeys.connections(id, params, range),
    queryFn: ({ pageParam, signal }) => listIbmMqConnections(id, { ...params, limit: IBM_MQ_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** Detail of one connection, fetched when its row is unfolded. */
export function useIbmMqConnection(id: string, flow: number, enabled: boolean) {
  return useQuery({
    queryKey: ibmMqKeys.connection(id, flow),
    queryFn: ({ signal }) => getIbmMqConnection(id, flow, signal),
    enabled,
  });
}

export function useIbmMqOperations(id: string, flow: number, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: ibmMqKeys.operations(id, flow, range),
    queryFn: ({ pageParam, signal }) => listIbmMqOperations(id, flow, { limit: IBM_MQ_OPERATION_PAGE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    enabled,
  });
}

export function useIbmMqQueueManagers(id: string, params: IbmMqListParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: ibmMqKeys.queueManagers(id, params, range),
    queryFn: ({ pageParam, signal }) =>
      listIbmMqQueueManagers(id, { ...params, limit: IBM_MQ_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useIbmMqQueues(id: string, params: IbmMqListParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: ibmMqKeys.queues(id, params, range),
    queryFn: ({ pageParam, signal }) => listIbmMqQueues(id, { ...params, limit: IBM_MQ_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useIbmMqMessages(id: string, params: IbmMqMessageParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: ibmMqKeys.messages(id, params, range),
    queryFn: ({ pageParam, signal }) => listIbmMqMessages(id, { ...params, limit: IBM_MQ_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useIbmMqTls(id: string, params: IbmMqListParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: ibmMqKeys.tls(id, params, range),
    queryFn: ({ pageParam, signal }) => listIbmMqTls(id, { ...params, limit: IBM_MQ_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}
