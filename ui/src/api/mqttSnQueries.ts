import { keepPreviousData, useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useViewRange } from '../app/timeRange';
import { rangeKey, type TimeRange } from '../lib/timeRange';
import {
  getMqttSnSession,
  getMqttSnSignals,
  getMqttSnStats,
  listMqttSnClients,
  listMqttSnDiscovery,
  listMqttSnGateways,
  listMqttSnMessages,
  listMqttSnSessions,
  listMqttSnTopics,
  listMqttSnTranscript,
  type MqttSnGatewayFilter,
  type MqttSnGroupParams,
  type MqttSnMessageParams,
  type MqttSnSessionParams,
  type MqttSnTopicParams,
} from './mqttSn';

// Query hooks of the MQTT-SN sub-tab, keyed under the session detail so a session refresh covers
// them. Lists and statistics apply the time range (ADR-030, last element of their keys); the
// detail of a session does not.

/** Rows fetched per page of the lists. */
export const MQTT_SN_PAGE_SIZE = 200;
/** Messages fetched per page of a transcript. */
export const MQTT_SN_TRANSCRIPT_PAGE = 500;
/** Discovery aggregates fetched per page. */
export const MQTT_SN_DISCOVERY_PAGE = 50;

const base = (id: string) => ['sessions', 'detail', id, 'mqtt', 'sn'] as const;

export const mqttSnKeys = {
  stats: (id: string, range: TimeRange | null = null) => [...base(id), 'stats', rangeKey(range)] as const,
  signals: (id: string, range: TimeRange | null = null) => [...base(id), 'signals', rangeKey(range)] as const,
  sessions: (id: string, params: MqttSnSessionParams, range: TimeRange | null = null) =>
    [...base(id), 'sessions', params, rangeKey(range)] as const,
  session: (id: string, session: number) => [...base(id), 'session', session] as const,
  transcript: (id: string, session: number, range: TimeRange | null = null) =>
    [...base(id), 'transcript', session, rangeKey(range)] as const,
  clients: (id: string, params: MqttSnGroupParams, range: TimeRange | null = null) =>
    [...base(id), 'clients', params, rangeKey(range)] as const,
  gateways: (id: string, params: MqttSnGroupParams, range: TimeRange | null = null) =>
    [...base(id), 'gateways', params, rangeKey(range)] as const,
  discovery: (id: string, gateway: MqttSnGatewayFilter | null, range: TimeRange | null = null) =>
    [...base(id), 'discovery', gateway, rangeKey(range)] as const,
  topics: (id: string, params: MqttSnTopicParams, range: TimeRange | null = null) =>
    [...base(id), 'topics', params, rangeKey(range)] as const,
  messages: (id: string, params: MqttSnMessageParams, range: TimeRange | null = null) =>
    [...base(id), 'messages', params, rangeKey(range)] as const,
};

/** `enabled`: false while the session is importing or failed (the routes answer 409). */
export function useMqttSnStats(id: string, enabled: boolean) {
  const range = useViewRange();
  return useQuery({ queryKey: mqttSnKeys.stats(id, range), queryFn: ({ signal }) => getMqttSnStats(id, signal, range), enabled });
}

export function useMqttSnSignals(id: string, enabled: boolean) {
  const range = useViewRange();
  return useQuery({ queryKey: mqttSnKeys.signals(id, range), queryFn: ({ signal }) => getMqttSnSignals(id, signal, range), enabled });
}

export function useMqttSnSessions(id: string, params: MqttSnSessionParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: mqttSnKeys.sessions(id, params, range),
    queryFn: ({ pageParam, signal }) => listMqttSnSessions(id, { ...params, limit: MQTT_SN_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** Detail of one session, fetched when its row is unfolded. */
export function useMqttSnSession(id: string, session: number, enabled: boolean) {
  return useQuery({ queryKey: mqttSnKeys.session(id, session), queryFn: ({ signal }) => getMqttSnSession(id, session, signal), enabled });
}

export function useMqttSnTranscript(id: string, session: number, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: mqttSnKeys.transcript(id, session, range),
    queryFn: ({ pageParam, signal }) =>
      listMqttSnTranscript(id, session, { limit: MQTT_SN_TRANSCRIPT_PAGE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    enabled,
  });
}

export function useMqttSnClients(id: string, params: MqttSnGroupParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: mqttSnKeys.clients(id, params, range),
    queryFn: ({ pageParam, signal }) => listMqttSnClients(id, { ...params, limit: MQTT_SN_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useMqttSnGateways(id: string, params: MqttSnGroupParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: mqttSnKeys.gateways(id, params, range),
    queryFn: ({ pageParam, signal }) => listMqttSnGateways(id, { ...params, limit: MQTT_SN_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useMqttSnDiscovery(id: string, gateway: MqttSnGatewayFilter | null, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: mqttSnKeys.discovery(id, gateway, range),
    queryFn: ({ pageParam, signal }) =>
      listMqttSnDiscovery(
        id,
        { ...(gateway === null ? {} : { gateway }), limit: MQTT_SN_DISCOVERY_PAGE, cursor: pageParam },
        signal,
        range,
      ),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    enabled,
  });
}

export function useMqttSnTopics(id: string, params: MqttSnTopicParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: mqttSnKeys.topics(id, params, range),
    queryFn: ({ pageParam, signal }) => listMqttSnTopics(id, { ...params, limit: MQTT_SN_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useMqttSnMessages(id: string, params: MqttSnMessageParams, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: mqttSnKeys.messages(id, params, range),
    queryFn: ({ pageParam, signal }) => listMqttSnMessages(id, { ...params, limit: MQTT_SN_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}
