import { useLayoutEffect, useRef, useState } from 'react';
import { cn } from '../lib/cn';
import { needsIsolation, visibleText } from '../lib/visibleText';
import { CaptureText } from './CaptureText';
import { ellipsisGap } from './ellipsisGap';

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
  const headRef = useRef<HTMLSpanElement>(null);
  const [gap, setGap] = useState(0);

  // Once cut, the tail moves left against the ellipsis (the blank goes to the end of the row).
  useLayoutEffect(() => {
    const el = headRef.current;
    if (el === null || typeof ResizeObserver === 'undefined') return;
    const measure = () => {
      setGap(ellipsisGap(el));
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => {
      observer.disconnect();
    };
  }, [head]);

  return (
    <span
      data-testid="truncatable"
      title={visibleText(title ?? text)}
      // One direction for both parts (left to right when the text needs it), not one per part.
      dir={needsIsolation(text) ? 'ltr' : undefined}
      className={cn('flex min-w-0', className)}
    >
      <span ref={headRef} className="min-w-0 truncate">
        <CaptureText value={head} isolate={false} />
      </span>
      {/* Moved by relative positioning, out of the layout: the head keeps its width. */}
      <span className="relative shrink-0 whitespace-pre" style={gap > 0 ? { left: -gap } : undefined}>
        <CaptureText value={tail} isolate={false} />
      </span>
    </span>
  );
}
