// Formatting helpers of the IBM MQ view (no component: shared by the lists and the details).

import type { MqMessageInfo } from '../../api/types/MqMessageInfo';
import { formatByteCount } from '../../lib/format';

/** Hexadecimal dump: offset, bytes, printable characters (a dot otherwise). */
export function hexDump(hex: string, perLine: number): string {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < hex.length; i += 2) bytes.push(Number.parseInt(hex.slice(i, i + 2), 16));
  const lines: string[] = [];
  for (let off = 0; off < bytes.length; off += perLine) {
    const chunk = bytes.slice(off, off + perLine);
    const hexPart = chunk
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(' ')
      .padEnd(perLine * 3 - 1, ' ');
    const ascii = chunk.map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join('');
    lines.push(`${off.toString(16).padStart(4, '0')}  ${hexPart}  ${ascii}`);
  }
  return lines.join('\n');
}

/** Bytes of a message that were not captured (continuation lost, or a cut capture). */
export function missingBytes(m: MqMessageInfo): number {
  if (m.data.len === null || m.seen === null || !m.len_known) return 0;
  return Math.max(0, m.data.len - m.seen);
}

/** Size of a message for a list (bytes of the whole message). */
export function messageSize(m: MqMessageInfo): string {
  return m.data.len === null ? formatByteCount(m.data.excerpt_len) : formatByteCount(m.data.len);
}
