import { useTranslation } from 'react-i18next';
import { cn } from '../lib/cn';
import { formatCount } from '../lib/format';
import { codePoint, invisibleKind, needsIsolation, visibleParts } from '../lib/visibleText';

interface CaptureTextProps {
  /** Raw text of the capture (a name, a URL, a header, a message). */
  value: string;
  /** Keeps line feeds (and CRLF) as they are: a raw message in a `<pre>`. */
  multiline?: boolean;
  className?: string;
}

/**
 * The only rendering of a text that comes from a capture (ADR-048): invisible characters
 * (controls, bidirectional overrides and isolates, zero-width characters) become discreet marks
 * with their code point, and the text is isolated, left to right, so that it cannot reorder what
 * surrounds it nor display as something else than its value. Ordinary text renders as is, without
 * any extra element. A copy of the value always takes the raw text (`CopyButton value={raw}`);
 * a `title` takes `visibleText(raw)`.
 */
export function CaptureText({ value, multiline = false, className }: CaptureTextProps) {
  if (!needsIsolation(value)) return className === undefined ? <>{value}</> : <span className={className}>{value}</span>;
  const parts = visibleParts(value, { multiline });
  return (
    <span dir="ltr" className={cn('[unicode-bidi:isolate]', className)}>
      {parts.map((part, i) =>
        // Parts never move: the index is a stable key.
        typeof part === 'string' ? part : <InvisibleMark key={i} code={part.code} count={part.count} />,
      )}
    </span>
  );
}

/**
 * One invisible character (or a run of the same one): its code point in a thin frame, its kind on
 * hover. Not selectable: a selection copied by hand never gains a text that is not in the value.
 */
export function InvisibleMark({ code, count = 1 }: { code: number; count?: number }) {
  const { t } = useTranslation();
  const cp = codePoint(code);
  const label = t(`captureText.${invisibleKind(code)}`, { code: cp });
  const title = count > 1 ? t('captureText.repeated', { label, count }) : label;
  return (
    <span
      data-invisible={cp}
      title={title}
      aria-label={title}
      role="img"
      className="mx-px rounded-sm border border-line px-0.5 font-mono text-[0.85em] font-normal text-muted not-italic select-none"
    >
      {count > 1 ? `${cp} \u00d7${formatCount(count)}` : cp}
    </span>
  );
}
