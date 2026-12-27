import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { PageParams } from './sessions';
import {
  deleteSession,
  finishWatch,
  getSession,
  listAnomalies,
  listChunks,
  listSessions,
  renameSession,
  stopWatch,
} from './sessions';
import type { Page } from './types/Page';
import type { SessionSummary } from './types/SessionSummary';

// Query hooks of the sessions API (shared by Captures, Sources and the session-scoped views).

export const sessionKeys = {
  all: ['sessions'] as const,
  list: () => ['sessions', 'list'] as const,
  detail: (id: string) => ['sessions', 'detail', id] as const,
  chunks: (id: string) => ['sessions', 'detail', id, 'chunks'] as const,
  anomalies: (id: string) => ['sessions', 'detail', id, 'anomalies'] as const,
};

/** Upper bound of rows gathered by `fetchAll` (the UI never holds unbounded lists). */
export const FETCH_ALL_LIMIT = 20_000;
const PAGE_SIZE = 1000;

/**
 * Follows keyset cursors until the last page, `max` rows or a bounded number of pages.
 * `truncated` tells if rows may have been left (limit reached, or an empty page with a cursor,
 * which would otherwise loop forever).
 */
export async function fetchAll<T>(
  fetchPage: (params: PageParams) => Promise<Page<T>>,
  max: number = FETCH_ALL_LIMIT,
): Promise<{ items: T[]; truncated: boolean }> {
  const items: T[] = [];
  const maxPages = Math.ceil(max / PAGE_SIZE) + 1;
  let cursor: string | null = null;
  for (let pages = 1; ; pages++) {
    const page: Page<T> = await fetchPage({ limit: PAGE_SIZE, cursor });
    items.push(...page.items);
    cursor = page.next_cursor;
    if (cursor === null) return { items, truncated: false };
    if (items.length >= max) return { items: items.slice(0, max), truncated: true };
    if (page.items.length === 0 || pages >= maxPages) return { items, truncated: true };
  }
}

/** Refresh period of the session data while an import is running. */
const LIVE_REFRESH_MS = 3000;

/**
 * True while the session changes on its own: import running, folder watch active (ADR-041), or
 * re-analysis running (ADR-069).
 */
export function isLive(s: SessionSummary): boolean {
  return s.state === 'importing' || s.watch?.active === true || s.reanalyzing === true;
}

/** Sessions listed by Captures at most, most recent first. */
export const SESSIONS_LIMIT = 5000;

/** The sessions list: `truncated` when the server has more than {@link SESSIONS_LIMIT}. */
export interface SessionList {
  items: SessionSummary[];
  truncated: boolean;
}

export function useSessions() {
  return useQuery({
    queryKey: sessionKeys.list(),
    queryFn: ({ signal }): Promise<SessionList> => fetchAll((p) => listSessions(p, signal), SESSIONS_LIMIT),
    // Keep the list fresh while an import or a folder watch runs (state, packets, sizes change).
    refetchInterval: (q) => (q.state.data?.items.some(isLive) === true ? LIVE_REFRESH_MS : false),
  });
}

export function useSession(id: string, enabled = true) {
  return useQuery({
    queryKey: sessionKeys.detail(id),
    queryFn: ({ signal }) => getSession(id, signal),
    enabled,
    refetchInterval: (q) =>
      q.state.data?.state === 'importing' || q.state.data?.reanalyzing === true ? LIVE_REFRESH_MS : false,
  });
}

/** `live`: the session is still importing, the list is refreshed periodically. */
export function useChunks(id: string, live = false, enabled = true) {
  return useQuery({
    queryKey: sessionKeys.chunks(id),
    queryFn: ({ signal }) => fetchAll((p) => listChunks(id, p, signal)),
    refetchInterval: live ? LIVE_REFRESH_MS : false,
    enabled,
  });
}

export function useAnomalies(id: string, live = false, enabled = true) {
  return useQuery({
    queryKey: sessionKeys.anomalies(id),
    queryFn: ({ signal }) => fetchAll((p) => listAnomalies(id, p, signal)),
    refetchInterval: live ? LIVE_REFRESH_MS : false,
    enabled,
  });
}

export function useRenameSession() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, name }: { id: string; name: string }) => renameSession(id, name),
    onSuccess: (updated: SessionSummary) => {
      qc.setQueryData(sessionKeys.detail(updated.id), updated);
      qc.setQueryData<SessionList>(sessionKeys.list(), (old) =>
        old === undefined ? old : { ...old, items: old.items.map((s) => (s.id === updated.id ? updated : s)) },
      );
    },
  });
}

/** Stops (or dismisses, once stopped on an error) the folder watch of a session. */
export function useStopWatch() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => stopWatch(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: sessionKeys.all });
    },
  });
}

/** Finishes the folder watch of a session: adds its last chunks, then ends it (ADR-054). */
export function useFinishWatch() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => finishWatch(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: sessionKeys.all });
    },
  });
}

export function useDeleteSession() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => deleteSession(id),
    onSuccess: (_void, id) => {
      qc.setQueryData<SessionList>(sessionKeys.list(), (old) =>
        old === undefined ? old : { ...old, items: old.items.filter((s) => s.id !== id) },
      );
      qc.removeQueries({ queryKey: sessionKeys.detail(id) });
    },
  });
}
