import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { cn } from '../lib/cn';

/**
 * The one form of the "Whole session" mention (docs/UI_GUIDELINES.md): the capitalized phrase in
 * faint text, apart from the value it qualifies, never in parentheses. On a line of its own under a
 * column header or a count, or `inline` after a value in a row of details. Under a time range, the
 * value was folded at import and stays that of the session (ADR-030, docs/specs/time-filter.md).
 */
export function WholeSessionLine({ className, inline = false }: { className?: string | undefined; inline?: boolean }) {
  const { t } = useTranslation();
  // `inline`: one more item of a row of details (keeps the line height of the row).
  return (
    <span className={cn(inline ? 'font-normal text-faint' : 'block leading-tight font-normal text-faint', className)}>
      {t('timeRange.wholeSession')}
    </span>
  );
}

interface WholeSessionHeaderProps {
  /** Short column title ("Messages", "Frames"). */
  label: ReactNode;
  /** A time range applies to the view: the "Whole session" line is shown under the label. */
  ranged: boolean;
  /** Extra classes of the "Whole session" line (`xl:whitespace-nowrap`...). */
  className?: string | undefined;
}

/**
 * Header of a column whose values were folded at import (counters, first and last seen): the
 * short label, and under a time range the "Whole session" line below it. Use it for every such
 * column, in a DataTable (`wholeSessionHeader`) or a hand-made table header.
 */
export function WholeSessionHeader({ label, ranged, className }: WholeSessionHeaderProps) {
  return (
    <>
      {label}
      {ranged && <WholeSessionLine className={className} />}
    </>
  );
}

interface WholeSessionValueProps {
  /** The value folded at import ("3 times", "12 messages, 4 min"). */
  children: ReactNode;
  /** A time range applies to the view: "Whole session" follows the value. */
  ranged: boolean;
  className?: string | undefined;
  title?: string | undefined;
}

/**
 * A value folded at import in a card or a detail (not a table column): the value, then under a
 * time range the faint "Whole session" after it, wrapping under it when the line is full.
 */
export function WholeSessionValue({ children, ranged, className, title }: WholeSessionValueProps) {
  return (
    <span title={title} className={cn('inline-flex min-w-0 flex-wrap items-baseline gap-x-1.5', className)}>
      <span>{children}</span>
      {ranged && <WholeSessionLine inline />}
    </span>
  );
}
