import { useVirtualizer } from '@tanstack/react-virtual';
import { ChevronRight } from 'lucide-react';
import { type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from './Button';
import { cn } from '../lib/cn';
import { MD_QUERY, useMediaQuery } from '../lib/useMediaQuery';
import { visibleText } from '../lib/visibleText';
import { NoHostLink } from './NoHostLink';

/** Lists longer than this (or with more pages to load) are virtualized, from 768 px. */
export const VIRTUALIZE_FROM = 100;
/**
 * From 768 px, a complete list of at most this many rows flows in the page: an expanded row
 * then never pushes the others out of a box that scrolls on its own.
 */
export const FLOW_ROWS = 25;
const ESTIMATED_ROW = 44;
/** Next page is requested when the last rendered row is this close to the end. */
const PREFETCH_ROWS = 20;

interface ExpandableListProps<T> {
  items: readonly T[];
  /** Stable key of a row (id); also keeps the expanded rows across pages. */
  getKey: (item: T) => string | number;
  /** Accessible name of the list. */
  ariaLabel: string;
  /** Column titles (wide layouts), above the scrolling rows. */
  header?: ReactNode;
  /** Summary of a row (inside its expand button). */
  renderRow: (item: T) => ReactNode;
  /** Content shown under an expanded row. */
  renderDetail: (item: T) => ReactNode;
  /** Accessible label of the expand button of a row (raw text of the capture: shown by `visibleText`). */
  rowLabel: (item: T) => string;
  hasMore: boolean;
  loadingMore: boolean;
  onLoadMore: () => void;
  /** Height of the box that scrolls a long list, from 768 px (never below: the list flows). */
  maxHeight?: number;
  /** Rows expanded when the list appears (the only session of a capture...); later rows start closed. */
  defaultExpanded?: (item: T, index: number) => boolean;
}

/**
 * Rows that expand in place, loaded page by page. Below 768 px, and from 768 px for a short
 * complete list, the rows flow in the page (more pages on request): no scrolling box inside the
 * scrolling page. Otherwise a long list scrolls in its own box, virtualized (rows of any height,
 * measured), loading the next page near its end.
 */
export function ExpandableList<T>({
  items,
  getKey,
  ariaLabel,
  header,
  renderRow,
  renderDetail,
  rowLabel,
  hasMore,
  loadingMore,
  onLoadMore,
  maxHeight = 640,
  defaultExpanded,
}: ExpandableListProps<T>) {
  const { t } = useTranslation();
  const scrollRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState<ReadonlySet<string | number>>(
    () => new Set(defaultExpanded === undefined ? [] : items.filter(defaultExpanded).map(getKey)),
  );
  const baseId = useId();
  const wide = useMediaQuery(MD_QUERY);
  const flow = !wide || (!hasMore && items.length <= FLOW_ROWS);
  const virtual = !flow && (hasMore || items.length > VIRTUALIZE_FROM);
  // eslint-disable-next-line react-hooks/incompatible-library -- TanStack Virtual is not memo-safe by design
  const virtualizer = useVirtualizer({
    count: virtual ? items.length : 0,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ESTIMATED_ROW,
    overscan: 8,
    getItemKey: (index) => {
      const item = items[index];
      return item === undefined ? index : getKey(item);
    },
  });
  const virtualItems = virtual ? virtualizer.getVirtualItems() : [];
  const lastIndex = virtualItems.at(-1)?.index ?? -1;

  useEffect(() => {
    if (virtual && hasMore && !loadingMore && lastIndex >= items.length - PREFETCH_ROWS) onLoadMore();
  }, [virtual, hasMore, loadingMore, lastIndex, items.length, onLoadMore]);

  const toggle = (key: string | number) => {
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const row = (item: T, index: number) => {
    const key = getKey(item);
    const expanded = open.has(key);
    // From the index, not the key: a text key (Call-ID...) may hold spaces or any character.
    const detailId = `${baseId}-detail-${index}`;
    return (
      <div
        key={key}
        role="listitem"
        data-index={index}
        ref={virtual ? virtualizer.measureElement : undefined}
        className="border-b border-line last:border-b-0"
      >
        <button
          type="button"
          aria-expanded={expanded}
          aria-controls={expanded ? detailId : undefined}
          aria-label={visibleText(rowLabel(item))}
          onClick={() => {
            toggle(key);
          }}
          className={cn(
            // Half-tone row backgrounds: the pill of a neutral Badge (bg-subtle) stays visible on them.
            'flex w-full min-w-0 items-start gap-2 px-3 py-2 text-left hover:bg-subtle/50 focus-visible:bg-subtle/50',
            expanded && 'bg-subtle/50',
          )}
        >
          <ChevronRight
            aria-hidden
            size={16}
            strokeWidth={1.75}
            className={cn('mt-0.5 shrink-0 text-faint transition-transform', expanded && 'rotate-90')}
          />
          <span className="block min-w-0 flex-1">
            <NoHostLink>{renderRow(item)}</NoHostLink>
          </span>
        </button>
        {expanded && (
          <div id={detailId} className="border-t border-line bg-app/40 px-3 py-3 sm:px-4">
            {renderDetail(item)}
          </div>
        )}
      </div>
    );
  };

  const padTop = virtualItems[0]?.start ?? 0;
  const padBottom = virtual ? virtualizer.getTotalSize() - (virtualItems.at(-1)?.end ?? 0) : 0;

  return (
    <div className="flex min-w-0 flex-col">
      {header}
      <div
        ref={scrollRef}
        data-testid="expandable-list-scroll"
        className={cn('relative min-w-0', !flow && 'overflow-y-auto overscroll-contain')}
        {...(flow ? {} : { style: { maxHeight } })}
      >
        <div role="list" aria-label={ariaLabel} style={virtual ? { paddingTop: padTop, paddingBottom: padBottom } : undefined}>
          {virtual
            ? virtualItems.map((v) => {
                const item = items[v.index];
                return item === undefined ? null : row(item, v.index);
              })
            : items.map(row)}
        </div>
      </div>
      {hasMore && (
        <div className="flex justify-center border-t border-line p-2">
          <Button variant="ghost" disabled={loadingMore} onClick={onLoadMore}>
            {loadingMore ? t('common.loading') : t('common.loadMore')}
          </Button>
        </div>
      )}
    </div>
  );
}
