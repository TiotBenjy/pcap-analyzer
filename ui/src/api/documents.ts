// Typed client of the objects routes for the Documents view (crates/netsift-api-files/src/objects.rs,
// `kind=document`). The objects are only ever downloaded (`downloadObject` of ./objects), never displayed.

import { withRange, type TimeRange } from '../lib/timeRange';
import { apiGet } from './client';
import type { ObjectItem } from './types/ObjectItem';
import type { ObjectStats } from './types/ObjectStats';
import type { Page } from './types/Page';

/** Categories of the filter, in display order (`image` is left to the Pictures view). */
export const DOCUMENT_CATEGORIES = ['document', 'archive', 'executable', 'text', 'media', 'other'] as const;
export type DocumentCategory = (typeof DOCUMENT_CATEGORIES)[number];

/** Size ranges of the filter, bounds in bytes (inclusive). */
export const SIZE_RANGES = {
  small: { max: 100 * 1024 - 1 },
  medium: { min: 100 * 1024, max: 1024 * 1024 - 1 },
  large: { min: 1024 * 1024, max: 10 * 1024 * 1024 - 1 },
  huge: { min: 10 * 1024 * 1024 },
} as const satisfies Record<string, { min?: number; max?: number }>;
export type SizeRange = keyof typeof SIZE_RANGES;

/** Server-side filters of the document list. */
export interface DocumentFilters {
  category?: DocumentCategory | undefined;
  /** Origin: `http`, `ftp`. */
  source?: string | undefined;
  size?: SizeRange | undefined;
  /** Only the files whose name and content disagree. */
  mismatch?: boolean | undefined;
  /** Text in the URL, path or host, or start of the SHA-256. */
  q?: string | undefined;
  /** `time` (first seen, default) or `size` (largest first). */
  sort?: 'time' | 'size' | undefined;
}

export interface DocumentPageParams {
  limit?: number;
  cursor?: string | null;
}

const objectsPath = (id: string): `/${string}` => `/sessions/${encodeURIComponent(id)}/objects`;

function query(entries: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(entries)) {
    if (value === undefined || value === null || value === '' || value === false) continue;
    q.set(key, String(value));
  }
  const text = q.toString();
  return text === '' ? '' : `?${text}`;
}

export function getDocumentStats(id: string, signal?: AbortSignal, range: TimeRange | null = null): Promise<ObjectStats> {
  return apiGet(withRange(`${objectsPath(id)}/stats?kind=document`, range), signal);
}

export function listDocuments(
  id: string,
  filters: DocumentFilters,
  params: DocumentPageParams = {},
  signal?: AbortSignal,
  range: TimeRange | null = null,
): Promise<Page<ObjectItem>> {
  const sort = filters.sort ?? 'time';
  const size: { min?: number; max?: number } = filters.size === undefined ? {} : SIZE_RANGES[filters.size];
  const q = query({
    kind: 'document',
    limit: params.limit,
    cursor: params.cursor,
    sort,
    order: sort === 'size' ? 'desc' : 'asc',
    category: filters.category,
    source: filters.source,
    min_size: size.min,
    max_size: size.max,
    mismatch: filters.mismatch === true ? true : undefined,
    q: filters.q?.trim(),
  });
  return apiGet(withRange(`${objectsPath(id)}${q}`, range), signal);
}
