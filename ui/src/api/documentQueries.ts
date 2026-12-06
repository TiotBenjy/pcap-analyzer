import { keepPreviousData, useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useViewRange } from '../app/timeRange';
import { rangeKey, type TimeRange } from '../lib/timeRange';
import { getDocumentStats, listDocuments, type DocumentFilters } from './documents';

// Query hooks of the Documents view, keyed under the session detail so a session refresh covers them.
// The list and its statistics apply the time range (ADR-030): it is the last element of their keys.

/** Rows fetched per page of the document list. */
export const DOCUMENTS_PAGE_SIZE = 200;

export const documentKeys = {
  stats: (id: string, range: TimeRange | null = null) => ['sessions', 'detail', id, 'documents', 'stats', rangeKey(range)] as const,
  list: (id: string, filters: DocumentFilters, range: TimeRange | null = null) =>
    ['sessions', 'detail', id, 'documents', 'list', filters, rangeKey(range)] as const,
};

/** `enabled`: false while the session is importing or failed (the routes answer 409). */
export function useDocumentStats(id: string, enabled: boolean) {
  const range = useViewRange();
  return useQuery({ queryKey: documentKeys.stats(id, range), queryFn: ({ signal }) => getDocumentStats(id, signal, range), enabled });
}

export function useDocuments(id: string, filters: DocumentFilters, enabled: boolean) {
  const range = useViewRange();
  return useInfiniteQuery({
    queryKey: documentKeys.list(id, filters, range),
    queryFn: ({ pageParam, signal }) => listDocuments(id, filters, { limit: DOCUMENTS_PAGE_SIZE, cursor: pageParam }, signal, range),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    placeholderData: keepPreviousData,
    enabled,
  });
}
