import type { ObjectItem } from '../../api/types/ObjectItem';

/** Label of a format identifier (`docx` -> `DOCX`; `bin` -> `BIN`). */
export function formatLabel(format: string): string {
  return format.toUpperCase();
}

/**
 * Name shown for a document: the last segment of its path or URL, without query nor fragment, raw
 * (shown through `CaptureText`, ADR-048).
 */
export function displayName(item: Pick<ObjectItem, 'uri'>): string | null {
  const path = (item.uri ?? '').split(/[?#]/)[0] ?? '';
  const segment = path.split(/[\\/]/).at(-1) ?? '';
  return segment.trim() === '' ? null : segment;
}
