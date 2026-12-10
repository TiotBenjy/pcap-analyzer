import type { ObjectItem } from '../../api/types/ObjectItem';

const TYPE_LABELS: Record<string, string> = {
  'image/png': 'PNG',
  'image/jpeg': 'JPEG',
  'image/gif': 'GIF',
  'image/webp': 'WebP',
  'image/bmp': 'BMP',
  'image/x-icon': 'ICO',
  'image/svg+xml': 'SVG',
};

/** Short name of a detected image type (`image/png` -> `PNG`). */
export function typeLabel(mime: string): string {
  return TYPE_LABELS[mime] ?? mime.replace(/^image\//, '').toUpperCase();
}

/**
 * Name shown under a tile: last segment of the URL path (or of the FTP or SMB path, `\\` included),
 * else the host, else the file name. An SMB path is a file name: never cut at `?` or `#`, never
 * percent-decoded. The name is raw text of the capture: shown through `CaptureText` (ADR-048).
 */
export function displayName(item: Pick<ObjectItem, 'uri' | 'host' | 'file_name'> & { source?: string }): string {
  const smb = item.source === 'smb';
  const path = smb ? (item.uri ?? '') : ((item.uri ?? '').split(/[?#]/)[0] ?? '');
  const segment = path
    .split(/[/\\]/)
    .filter((s) => s !== '')
    .at(-1);
  let name = segment ?? item.host ?? '';
  if (segment !== undefined && !smb) {
    try {
      name = decodeURIComponent(segment);
    } catch {
      name = segment;
    }
  }
  // Untrimmed: a leading control character is part of what the capture says.
  return name.trim() === '' ? item.file_name : name;
}

/** `640 x 480`, or `null` when unknown. */
export function dimensions(item: Pick<ObjectItem, 'width' | 'height'>): string | null {
  return item.width === null || item.height === null ? null : `${item.width} \u00d7 ${item.height}`;
}
