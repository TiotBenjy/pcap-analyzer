import { cn } from '../lib/cn';
import { needsIsolation, visibleText } from '../lib/visibleText';
import { CaptureText } from './CaptureText';

/** Characters always kept visible at the end, besides the extension (sequence numbers, dates). */
const TAIL_CHARS = 8;
const EXTENSION = /(\.[A-Za-z0-9]{1,8}){1,2}$/;

/**
 * Truncates in the middle and keeps the end visible (extension such as `.pcapng` or `.pcap.gz`,
 * plus the last characters, often a sequence number), adapting to the available width.
 * The full text (or `title`, e.g. the full path of a file name) is in the tooltip. The text may
 * come from a capture: both parts go through `CaptureText`, the tooltip through `visibleText`.
 */
export function MiddleTruncate({ text, title, className }: { text: string; title?: string; className?: string }) {
  const ext = EXTENSION.exec(text)?.[0] ?? '';
  // Code points, not UTF-16 units: a cut never splits a surrogate pair.
  const chars = Array.from(text);
  const tailLength = Math.min(chars.length, ext.length + TAIL_CHARS);
  const head = chars.slice(0, chars.length - tailLength).join('');
  const tail = chars.slice(chars.length - tailLength).join('');
  return (
    <span
      data-testid="truncatable"
      title={visibleText(title ?? text)}
      // One direction for both parts (left to right when the text needs it), not one per part.
      dir={needsIsolation(text) ? 'ltr' : undefined}
      className={cn('flex min-w-0', className)}
    >
      {/* Right-aligned: once cut, the ellipsis ends where the tail begins, without the blank of
          the last glyph that did not fit (an untruncated head is as wide as its text). */}
      <span className="min-w-0 truncate text-right">
        <CaptureText value={head} isolate={false} />
      </span>
      <span className="shrink-0 whitespace-pre">
        <CaptureText value={tail} isolate={false} />
      </span>
    </span>
  );
}
