import { useVirtualizer, type VirtualItem, type Virtualizer } from '@tanstack/react-virtual';

// Common behaviour of the virtualized lists (DataTable rows and cards, ExpandableList): rows of any
// height, measured once drawn, laid out in the flow between two spacers. Content drawn above the
// rows inside the scroll container (the sticky header of a table) is the `scrollMargin`: without
// it the virtualizer believes the first row starts at the top of the container and draws the
// wrong rows near the end of the list.

export interface VirtualListOptions {
  /** False draws every row (no virtualizer work, no spacers). */
  enabled: boolean;
  count: number;
  getScrollElement: () => HTMLElement | null;
  /** First guess of a row height, replaced by its measure. */
  estimateSize: number;
  overscan: number;
  /** Height of what precedes the first row in the scroll container (sticky header), in px. */
  scrollMargin?: number;
  getItemKey?: (index: number) => string | number;
  /** Initial size of the scroll container (jsdom and first render have no layout). */
  initialRect?: { width: number; height: number };
}

export interface VirtualList {
  virtualizer: Virtualizer<HTMLElement, Element>;
  /** Rows to draw, in order (empty when not enabled). */
  items: VirtualItem[];
  /** Spacers before and after the drawn rows, in px. */
  padTop: number;
  padBottom: number;
  /** Ref of a drawn row (measured), `undefined` when not enabled. */
  measureElement: ((el: Element | null) => void) | undefined;
}

/**
 * Spacers around the drawn rows: their starts include the scroll margin, the total size does not.
 * Before any row is drawn (scroll container not measured yet), the bottom spacer holds the whole
 * list: the container then gets its height, and the virtualizer a range to draw.
 */
export function virtualPadding(
  items: readonly Pick<VirtualItem, 'start' | 'end'>[],
  totalSize: number,
  scrollMargin: number,
): { padTop: number; padBottom: number } {
  const first = items[0];
  const last = items.at(-1);
  if (first === undefined || last === undefined) return { padTop: 0, padBottom: Math.max(0, totalSize) };
  return {
    padTop: Math.max(0, first.start - scrollMargin),
    padBottom: Math.max(0, totalSize - (last.end - scrollMargin)),
  };
}

export function useVirtualList({
  enabled,
  count,
  getScrollElement,
  estimateSize,
  overscan,
  scrollMargin = 0,
  getItemKey,
  initialRect,
}: VirtualListOptions): VirtualList {
  // eslint-disable-next-line react-hooks/incompatible-library -- TanStack Virtual is not memo-safe by design
  const virtualizer = useVirtualizer<HTMLElement, Element>({
    count: enabled ? count : 0,
    getScrollElement,
    estimateSize: () => estimateSize,
    overscan,
    scrollMargin,
    ...(getItemKey === undefined ? {} : { getItemKey }),
    ...(initialRect === undefined ? {} : { initialRect }),
  });
  const items = enabled ? virtualizer.getVirtualItems() : [];
  const { padTop, padBottom } = enabled ? virtualPadding(items, virtualizer.getTotalSize(), scrollMargin) : { padTop: 0, padBottom: 0 };
  return { virtualizer, items, padTop, padBottom, measureElement: enabled ? virtualizer.measureElement : undefined };
}
