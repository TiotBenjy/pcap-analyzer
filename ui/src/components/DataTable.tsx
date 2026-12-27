import {
  type Cell,
  type ColumnDef,
  flexRender,
  type Header,
  type RowData,
  getCoreRowModel,
  getSortedRowModel,
  type SortingState,
  type Table,
  useReactTable,
} from '@tanstack/react-table';
import { ArrowDown, ArrowUp, ChevronsRight, type LucideIcon } from 'lucide-react';
import { type KeyboardEvent, type ReactNode, useCallback, useEffect, useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { cn } from '../lib/cn';
import { labelOf } from './wholeSessionHeader';
import { MD_QUERY, useMediaQuery } from '../lib/useMediaQuery';
import { useVirtualList } from '../lib/useVirtualList';
import { CaptureText } from './CaptureText';
import { EmptyState } from './EmptyState';
import { NoHostLink } from './NoHostLink';

declare module '@tanstack/react-table' {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- signature imposed by TanStack
  interface ColumnMeta<TData extends RowData, TValue> {
    /** `right` for numeric columns (header and cells). */
    align?: 'left' | 'right';
    /**
     * Place of the column in the cards drawn below 768 px (`cards`): `title` on the first line,
     * `action` at its end, `block` on a line of its own without a visible label (badges, banners),
     * `hidden` left out; by default a short "label value" pair, pairs flowing on shared lines.
     */
    card?: 'title' | 'action' | 'block' | 'hidden';
    /**
     * True when a row has nothing to show in this column: its card leaves the pair (or the block)
     * out. By default, a column whose value (`accessorFn`) is null, empty text or an empty list.
     */
    empty?: (row: TData) => boolean;
    /**
     * Translated name of a column whose `header` is not plain text (a function): announced by its
     * resize handle. A column without a readable name must set `enableResizing: false` (icons,
     * actions). `wholeSessionHeader` carries its label itself.
     */
    label?: string;
    /**
     * Long text (a reason, a detail): in the cards, its "label value" pair takes a line of its own
     * and wraps instead of being cut. The cell drops its own `truncate` below 768 px (`md:truncate`).
     */
    wrap?: boolean;
  }
}

/** Above this many rows the body is virtualized (docs/UI_GUIDELINES.md). */
export const VIRTUALIZE_THRESHOLD = 200;
const ROW_HEIGHT = 32;
/** First guess of a card height, measured once drawn. */
const CARD_HEIGHT = 96;
/** Overflow hidden by no more than this is the padding of the last cell: no scroll hint for it. */
const SCROLL_HINT_SLACK = 12;
/** Width change of one arrow key press on a resize handle, and with Shift, in px. */
export const RESIZE_STEP = 16;
export const RESIZE_STEP_LARGE = 64;
/** Bounds of a resized column, unless the column sets its own. */
const MIN_COLUMN = 48;
const MAX_COLUMN = 960;

interface DataTableProps<T> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- TanStack column value types are heterogeneous
  columns: ColumnDef<T, any>[];
  data: readonly T[];
  getRowId: (row: T, index: number) => string;
  /**
   * Maximum height of the scroll container, in px. Cards below 768 px ignore it unless virtualized:
   * a short list of cards flows in the page instead of scrolling inside it.
   */
  maxHeight?: number;
  /**
   * The table grows with its rows, in the page, until it is virtualized: for a list paginated by
   * the server (« Load more » under it), which would otherwise scroll inside a box above its button.
   */
  flow?: boolean;
  emptyText?: string;
  /** Icon of the empty state. */
  emptyIcon?: LucideIcon;
  onRowClick?: (row: T) => void;
  /** Accessible table name. */
  ariaLabel: string;
  /**
   * Below 768 px, draws one card per row instead of the table (docs/UI_GUIDELINES.md): `title`
   * and `action` columns on the first line, the others as labelled pairs (`meta.card`). Cards are
   * never sorted: they keep the order of `data`.
   */
  cards?: boolean;
}

/**
 * Generic table: sticky header, columns resizable with the mouse or the keyboard (a focusable
 * handle per column: arrows, Shift for larger steps, Home and End), client-side sorting,
 * virtualization above 200 rows (`useVirtualList`, the header being its scroll margin). Horizontal overflow scrolls inside the container, never the page, with a hint under
 * the table while columns are out of sight. With `cards`, rows become stacked cards below 768 px,
 * so that no column hides in a horizontal scroll.
 */
export function DataTable<T>({
  columns,
  data,
  getRowId,
  maxHeight = 560,
  flow = false,
  emptyText,
  emptyIcon,
  onRowClick,
  ariaLabel,
  cards = false,
}: DataTableProps<T>) {
  const { t } = useTranslation();
  const wide = useMediaQuery(MD_QUERY);
  const asCards = cards && !wide;
  const tableId = useId();
  const [sorting, setSorting] = useState<SortingState>([]);
  const scrollRef = useRef<HTMLDivElement>(null);
  // The scroll container is also kept in state: it is remounted when the table switches between
  // modes or gains a wrapper, and the overflow observer must follow it.
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  const attachScroll = useCallback((el: HTMLDivElement | null) => {
    scrollRef.current = el;
    setScrollEl(el);
  }, []);

  // eslint-disable-next-line react-hooks/incompatible-library -- TanStack Table is not memo-safe by design
  const table = useReactTable({
    columns,
    data: data as T[],
    getRowId,
    // Cards have no sortable header: they keep the order of the data.
    state: { sorting: asCards ? NO_SORTING : sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    columnResizeMode: 'onChange',
    enableColumnResizing: true,
    defaultColumn: { minSize: MIN_COLUMN, maxSize: MAX_COLUMN },
  });

  const rows = table.getRowModel().rows;
  const overflowing = useHorizontalOverflow(scrollEl, !asCards && data.length > 0);
  const virtual = rows.length > VIRTUALIZE_THRESHOLD;
  // The sticky header sits above the rows in the scroll container: it is the scroll margin.
  const [headEl, setHeadEl] = useState<HTMLTableSectionElement | null>(null);
  const headHeight = useElementHeight(asCards ? null : headEl);
  const { virtualizer, items, padTop, padBottom, measureElement } = useVirtualList({
    enabled: virtual,
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: asCards ? CARD_HEIGHT : ROW_HEIGHT,
    overscan: asCards ? 6 : 12,
    scrollMargin: asCards ? 0 : headHeight,
  });
  // Sizes measured in one mode (cards) must not be applied to the other (rows).
  useEffect(() => {
    virtualizer.measure();
  }, [asCards, virtualizer]);
  const [announcement, setAnnouncement] = useState('');

  if (data.length === 0) {
    return <EmptyState {...(emptyIcon === undefined ? {} : { icon: emptyIcon })} title={emptyText ?? t('common.noData')} />;
  }

  const visible = (
    virtual ? items.map((v) => ({ row: rows[v.index], pos: v.index })) : rows.map((row, pos) => ({ row, pos }))
  ).filter((v): v is { row: (typeof rows)[number]; pos: number } => v.row !== undefined);
  const colCount = table.getVisibleLeafColumns().length;
  const clickProps = (row: T) =>
    onRowClick === undefined
      ? {}
      : {
          tabIndex: 0,
          onClick: () => {
            onRowClick(row);
          },
          onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
            // Enter or Space on a nested control (copy, download) belongs to that control.
            if (e.target !== e.currentTarget) return;
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              onRowClick(row);
            }
          },
        };

  // Rows that open something: their addresses are not links (no button in the row's action).
  const wrap = (node: ReactNode) => (onRowClick === undefined ? node : <NoHostLink>{node}</NoHostLink>);

  if (asCards) {
    const headers = new Map(table.getFlatHeaders().map((h) => [h.column.id, h]));
    return wrap(
      <div
        ref={attachScroll}
        className={cn('relative w-full min-w-0', virtual && 'overflow-auto')}
        {...(virtual ? { style: { maxHeight } } : {})}
        data-testid="datatable"
      >
        <ul aria-label={ariaLabel} className="divide-y divide-line">
          {padTop > 0 && <li aria-hidden style={{ height: padTop }} />}
          {visible.map(({ row, pos }) => {
            const cells = row.getVisibleCells();
            const place = (c: (typeof cells)[number]) => c.column.columnDef.meta?.card;
            const title = cells.filter((c) => place(c) === 'title');
            const actions = cells.filter((c) => place(c) === 'action');
            const lines = cells.filter((c) => (place(c) === undefined || place(c) === 'block') && !isEmptyCell(c));
            return (
              <li
                key={row.id}
                data-index={pos}
                ref={measureElement}
                {...clickProps(row.original)}
                className={cn(
                  'flex min-w-0 flex-col gap-1.5 px-3 py-2.5',
                  onRowClick !== undefined && 'cursor-pointer hover:bg-subtle/50 focus-visible:bg-subtle/50',
                )}
              >
                {(title.length > 0 || actions.length > 0) && (
                  <div className="flex min-w-0 items-center gap-2">
                    <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1 font-medium">
                      {title.map((c) => (
                        <div key={c.id} className="max-w-full min-w-0">
                          {renderCell(c)}
                        </div>
                      ))}
                    </div>
                    {actions.map((c) => (
                      <div key={c.id} className="shrink-0">
                        {renderCell(c)}
                      </div>
                    ))}
                  </div>
                )}
                {lines.length > 0 && (
                  <dl className="flex min-w-0 flex-wrap gap-x-4 gap-y-1 text-meta">
                    {lines.map((c) => {
                      const header = headers.get(c.column.id);
                      const label = header === undefined ? null : flexRender(c.column.columnDef.header, header.getContext());
                      return place(c) === 'block' ? (
                        <div key={c.id} className="min-w-0 basis-full">
                          <dt className="sr-only">{label}</dt>
                          <dd className="min-w-0">{renderCell(c)}</dd>
                        </div>
                      ) : c.column.columnDef.meta?.wrap === true ? (
                        <div key={c.id} className="flex min-w-0 basis-full items-baseline gap-1.5">
                          <dt className="shrink-0 text-muted">{label}</dt>
                          <dd className="min-w-0 break-words">{renderCell(c)}</dd>
                        </div>
                      ) : (
                        <div key={c.id} className="flex max-w-full min-w-0 items-baseline gap-1.5">
                          <dt className="shrink-0 text-muted">{label}</dt>
                          <dd className="min-w-0 truncate">{renderCell(c)}</dd>
                        </div>
                      );
                    })}
                  </dl>
                )}
              </li>
            );
          })}
          {padBottom > 0 && <li aria-hidden style={{ height: padBottom }} />}
        </ul>
      </div>
    );
  }

  return wrap(
    <div className="relative flex w-full min-w-0 flex-col">
      <div
        ref={attachScroll}
        className="relative w-full min-w-0 overflow-auto"
        {...(flow && !virtual ? {} : { style: { maxHeight } })}
        data-testid="datatable"
      >
        <table
          aria-label={ariaLabel}
          aria-rowcount={rows.length + 1}
          className="w-full table-fixed border-collapse text-table"
          style={{ minWidth: table.getTotalSize() }}
        >
          <thead ref={setHeadEl} className="sticky top-0 z-10 bg-surface">
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id}>
                {hg.headers.map((header, index) => {
                  const sorted = header.column.getIsSorted();
                  // The header is named by its label only, not by its resize handle.
                  const labelId = `${tableId}-col-${String(index)}`;
                  const right = header.column.columnDef.meta?.align === 'right';
                  return (
                    <th
                      key={header.id}
                      scope="col"
                      aria-labelledby={header.isPlaceholder ? undefined : labelId}
                      style={{ width: header.getSize() }}
                      aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : 'none'}
                      className={cn(
                        'relative h-8 border-b border-line px-3 text-meta font-medium text-muted select-none',
                        right ? 'text-right' : 'text-left',
                      )}
                    >
                      {header.isPlaceholder ? null : header.column.getCanSort() ? (
                        <button
                          type="button"
                          onClick={header.column.getToggleSortingHandler()}
                          // A button centers its lines: a two-line header ("Whole session" under the
                          // label) follows the alignment of its column instead.
                          className={cn(
                            'inline-flex max-w-full items-center gap-1 hover:text-fg',
                            right ? 'flex-row-reverse text-right' : 'text-left',
                          )}
                        >
                          <span id={labelId} className="truncate">
                            {flexRender(header.column.columnDef.header, header.getContext())}
                          </span>
                          {sorted === 'asc' && <ArrowUp aria-hidden size={14} strokeWidth={1.75} />}
                          {sorted === 'desc' && <ArrowDown aria-hidden size={14} strokeWidth={1.75} />}
                        </button>
                      ) : (
                        <span id={labelId} className="truncate">
                            {flexRender(header.column.columnDef.header, header.getContext())}
                          </span>
                      )}
                      {header.column.getCanResize() && <ResizeHandle table={table} header={header} onAnnounce={setAnnouncement} />}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {padTop > 0 && (
              <tr aria-hidden>
                <td colSpan={colCount} style={{ height: padTop }} />
              </tr>
            )}
            {visible.map(({ row, pos }) => (
              <tr
                key={row.id}
                data-index={pos}
                // Rows taller than one line (wrapped badges) are measured, as cards are.
                ref={measureElement}
                style={{ height: ROW_HEIGHT }}
                aria-rowindex={pos + 2}
                {...clickProps(row.original)}
                className={cn(
                  'border-b border-line last:border-b-0',
                  onRowClick !== undefined && 'cursor-pointer hover:bg-subtle/50 focus-visible:bg-subtle/50',
                )}
              >
                {row.getVisibleCells().map((cell) => (
                  <td
                    key={cell.id}
                    // Vertical padding: a cell that wraps (badges) keeps its distance to the row lines.
                    className={cn('truncate px-3 py-1', cell.column.columnDef.meta?.align === 'right' && 'text-right')}
                  >
                    {renderCell(cell)}
                  </td>
                ))}
              </tr>
            ))}
            {padBottom > 0 && (
              <tr aria-hidden>
                <td colSpan={colCount} style={{ height: padBottom }} />
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <p role="status" aria-live="polite" className="sr-only" data-testid="datatable-announcement">
        {announcement}
      </p>
      {overflowing && (
        <p data-testid="datatable-scroll-hint" className="flex items-center gap-1.5 border-t border-line px-3 py-1.5 text-meta text-muted">
          <ChevronsRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0" />
          <span className="min-w-0">{t('common.scrollColumns')}</span>
        </p>
      )}
    </div>
  );
}

const NO_SORTING: SortingState = [];

/**
 * Readable name of a column: `meta.label`, else its header when it is text or carries a label
 * (`wholeSessionHeader`). Never the column id, which is not translated: an unnamed resizable
 * column gets an empty name, refused by the shots (`data-column-name`).
 */
function columnName<T>(header: Header<T, unknown>): string {
  const def = header.column.columnDef;
  if (def.meta?.label !== undefined) return def.meta.label;
  const h = def.header;
  if (typeof h === 'string') return h;
  return labelOf(h) ?? '';
}

/**
 * Resize handle at the right edge of a header cell: dragged with the mouse (or a finger), or
 * focused and moved with the keyboard (window splitter pattern of WAI-ARIA: a vertical
 * `separator` whose value is the width). Each keyboard change is announced in a live region.
 */
function ResizeHandle<T>({
  table,
  header,
  onAnnounce,
}: {
  table: Table<T>;
  header: Header<T, unknown>;
  onAnnounce: (text: string) => void;
}) {
  const { t } = useTranslation();
  const column = header.column;
  const name = columnName(header);
  const min = Math.max(column.columnDef.minSize ?? MIN_COLUMN, 1);
  const max = Math.max(min, column.columnDef.maxSize ?? MAX_COLUMN);
  const width = header.getSize();
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? RESIZE_STEP_LARGE : RESIZE_STEP;
    let next: number;
    if (e.key === 'ArrowRight' || e.key === 'ArrowUp') next = width + step;
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowDown') next = width - step;
    else if (e.key === 'Home') next = min;
    else if (e.key === 'End') next = max;
    else return;
    e.preventDefault();
    e.stopPropagation();
    next = Math.round(Math.min(max, Math.max(min, next)));
    table.setColumnSizing((sizes) => ({ ...sizes, [column.id]: next }));
    onAnnounce(t('common.columnWidth', { column: name, width: next }));
  };
  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={t('common.resizeColumn', { column: name })}
      data-column-name={name}
      aria-valuenow={width}
      aria-valuemin={min}
      aria-valuemax={max}
      aria-valuetext={t('common.widthPx', { width })}
      tabIndex={0}
      onKeyDown={onKeyDown}
      onMouseDown={header.getResizeHandler()}
      onTouchStart={header.getResizeHandler()}
      // Click on the handle never sorts the column.
      onClick={(e) => {
        e.stopPropagation();
      }}
      className={cn(
        'absolute top-0 right-0 h-full w-1.5 cursor-col-resize touch-none outline-none hover:bg-accent focus-visible:bg-accent',
        column.getIsResizing() && 'bg-accent',
      )}
    />
  );
}

/** Height of an element, followed while it changes (0 without element or layout). */
function useElementHeight(el: HTMLElement | null): number {
  const [height, setHeight] = useState(0);
  useEffect(() => {
    if (el === null) return undefined;
    const check = () => {
      setHeight(Math.round(el.getBoundingClientRect().height));
    };
    check();
    const ro = new ResizeObserver(check);
    ro.observe(el);
    return () => {
      ro.disconnect();
    };
  }, [el]);
  return el === null ? 0 : height;
}

/** True while the content of the element is wider than the element (columns out of sight). */
function useHorizontalOverflow(el: HTMLElement | null, enabled: boolean): boolean {
  const [overflowing, setOverflowing] = useState(false);
  useEffect(() => {
    if (!enabled || el === null) return undefined;
    const check = () => {
      setOverflowing(el.scrollWidth > el.clientWidth + SCROLL_HINT_SLACK);
    };
    check();
    const ro = new ResizeObserver(check);
    ro.observe(el);
    // Column resizing changes the width of the table, not of its container.
    if (el.firstElementChild !== null) ro.observe(el.firstElementChild);
    return () => {
      ro.disconnect();
    };
  }, [el, enabled]);
  return enabled && overflowing;
}

/** A cell with nothing to show (`meta.empty`, or an empty value): its card leaves it out. */
function isEmptyCell<T>(cell: Cell<T, unknown>): boolean {
  const empty = cell.column.columnDef.meta?.empty;
  if (empty !== undefined) return empty(cell.row.original);
  if (cell.column.accessorFn === undefined) return false;
  const value = cell.getValue();
  return value === null || value === undefined || value === '' || (Array.isArray(value) && value.length === 0);
}

/**
 * Content of a cell: a plain string (a column without a renderer, or one that returns the value)
 * is text of the capture, shown through `CaptureText` (ADR-048).
 */
function renderCell<T>(cell: Cell<T, unknown>): ReactNode {
  const content: unknown = flexRender(cell.column.columnDef.cell, cell.getContext());
  return typeof content === 'string' ? <CaptureText value={content} /> : (content as ReactNode);
}
