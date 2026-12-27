import type { ColumnDef } from '@tanstack/react-table';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import '../i18n';
import { setViewportWide } from '../test/renderApp';
import { setupUser } from '../test/user';
import { DataTable, RESIZE_STEP, RESIZE_STEP_LARGE } from './DataTable';
import { wholeSessionHeader } from './wholeSessionHeader';

interface Row {
  id: string;
  host: string;
  bytes: number;
  secret: string;
}

const rows: Row[] = [
  { id: '1', host: 'a.test', bytes: 10, secret: 'x' },
  { id: '2', host: 'b.test', bytes: 20, secret: 'y' },
];

const columns: ColumnDef<Row, unknown>[] = [
  { id: 'host', header: 'Host', meta: { card: 'title' }, cell: ({ row }) => row.original.host },
  { id: 'bytes', header: 'Bytes', meta: { align: 'right' }, cell: ({ row }) => `${row.original.bytes} B` },
  { id: 'secret', header: 'Secret', meta: { card: 'hidden' }, cell: ({ row }) => row.original.secret },
  { id: 'open', header: 'Open', meta: { card: 'action' }, cell: () => <button type="button">Open</button> },
];

describe('DataTable', () => {
  afterEach(() => {
    setViewportWide(true);
  });

  it('stays a table from 768 px, even with cards', () => {
    setViewportWide(true);
    render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />);
    expect(screen.getByRole('table', { name: 'Flows' })).toBeInTheDocument();
    expect(screen.queryByRole('list', { name: 'Flows' })).toBeNull();
  });

  it('draws one card per row below 768 px: title, action, then labelled lines', async () => {
    setViewportWide(false);
    const onRowClick = vi.fn();
    render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards onRowClick={onRowClick} />);
    expect(screen.queryByRole('table')).toBeNull();
    const cards = within(screen.getByRole('list', { name: 'Flows' })).getAllByRole('listitem');
    expect(cards).toHaveLength(2);
    const first = within(cards[0] as HTMLElement);
    expect(first.getByText('a.test')).toBeInTheDocument();
    expect(first.getByRole('button', { name: 'Open' })).toBeInTheDocument();
    expect(first.getByRole('term')).toHaveTextContent('Bytes');
    expect(first.getByRole('definition')).toHaveTextContent('10 B');
    expect(first.queryByText('x')).toBeNull();
    await setupUser().click(first.getByText('a.test'));
    expect(onRowClick).toHaveBeenCalledWith(rows[0]);
  });

  it('wraps a long value on a line of its own in the cards instead of cutting it', () => {
    setViewportWide(false);
    const wrapped: ColumnDef<Row, unknown>[] = [
      { id: 'host', header: 'Host', meta: { card: 'title' }, cell: ({ row }) => row.original.host },
      { id: 'bytes', header: 'Bytes', cell: ({ row }) => `${row.original.bytes} B` },
      { id: 'secret', header: 'Detail', meta: { wrap: true }, cell: ({ row }) => row.original.secret },
    ];
    render(<DataTable columns={wrapped} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />);
    const card = within(within(screen.getByRole('list', { name: 'Flows' })).getAllByRole('listitem')[0] as HTMLElement);
    const [bytes, detail] = card.getAllByRole('definition');
    expect(bytes).toHaveClass('truncate');
    expect(detail).toHaveTextContent('x');
    expect(detail).not.toHaveClass('truncate');
    expect(detail).toHaveClass('break-words');
    expect(detail?.parentElement).toHaveClass('basis-full');
  });

  it('leaves Enter and Space on a nested button to that button, in rows and cards', () => {
    for (const wide of [true, false]) {
      setViewportWide(wide);
      const onRowClick = vi.fn();
      const { unmount } = render(
        <DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards onRowClick={onRowClick} />,
      );
      const button = screen.getAllByRole('button', { name: 'Open' })[0] as HTMLElement;
      fireEvent.keyDown(button, { key: 'Enter' });
      fireEvent.keyDown(button, { key: ' ' });
      expect(onRowClick).not.toHaveBeenCalled();
      // On the row (or card) itself, Enter still opens it.
      const row = button.closest('[tabindex="0"]') as HTMLElement;
      fireEvent.keyDown(row, { key: 'Enter' });
      expect(onRowClick).toHaveBeenCalledWith(rows[0]);
      unmount();
    }
  });

  it('never sorts cards: below 768 px the rows keep the order of the data', async () => {
    setViewportWide(true);
    const sortable: ColumnDef<Row, unknown>[] = [
      { id: 'host', accessorKey: 'host', header: 'Host', meta: { card: 'title' } },
      { id: 'bytes', accessorKey: 'bytes', header: 'Bytes', meta: { align: 'right' } },
    ];
    const view = <DataTable columns={sortable} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />;
    const { rerender } = render(view);
    // Descending sort on the table (numbers sort descending first).
    await setupUser().click(screen.getByRole('button', { name: 'Bytes' }));
    const hosts = () => screen.getAllByText(/^[ab]\.test$/).map((el) => el.textContent);
    expect(hosts()).toEqual(['b.test', 'a.test']);
    setViewportWide(false);
    rerender(view);
    expect(screen.queryByRole('button', { name: 'Bytes' })).toBeNull();
    expect(hosts()).toEqual(['a.test', 'b.test']);
  });

  it('puts block columns on a line of their own, labelled for assistive technologies only', () => {
    setViewportWide(false);
    const withBlock: ColumnDef<Row, unknown>[] = [
      ...columns,
      { id: 'ports', header: 'Ports', meta: { card: 'block' }, cell: () => <span>80/tcp 443/tcp</span> },
    ];
    render(<DataTable columns={withBlock} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />);
    const card = within(within(screen.getByRole('list', { name: 'Flows' })).getAllByRole('listitem')[0] as HTMLElement);
    const terms = card.getAllByRole('term');
    expect(terms.map((t) => t.textContent)).toEqual(['Bytes', 'Ports']);
    expect(terms[1]).toHaveClass('sr-only');
    expect(card.getByText('80/tcp 443/tcp')).toBeInTheDocument();
  });

  it('lets a short list of cards flow in the page instead of scrolling inside it', () => {
    setViewportWide(false);
    render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards maxHeight={300} />);
    const container = screen.getByTestId('datatable');
    expect(container.style.maxHeight).toBe('');
    expect(container).not.toHaveClass('overflow-auto');
  });

  it('says that columns are out of sight when the table is wider than its container', () => {
    setViewportWide(true);
    const scroll = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(900);
    const client = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(400);
    try {
      render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />);
      expect(screen.getByTestId('datatable-scroll-hint')).toHaveTextContent('Scroll sideways for more columns');
    } finally {
      scroll.mockRestore();
      client.mockRestore();
    }
  });

  it('shows no scroll hint when every column fits, nor on cards', () => {
    setViewportWide(true);
    const { unmount } = render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />);
    expect(screen.queryByTestId('datatable-scroll-hint')).toBeNull();
    unmount();
    setViewportWide(false);
    const scroll = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(900);
    try {
      render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />);
      expect(screen.queryByTestId('datatable-scroll-hint')).toBeNull();
    } finally {
      scroll.mockRestore();
    }
  });

  it('leaves out of a card the pairs and blocks with nothing to show', () => {
    setViewportWide(false);
    const sparse: ColumnDef<Row, unknown>[] = [
      ...columns,
      // An empty value (accessor), and an emptiness the column declares.
      { id: 'comment', header: 'Comment', accessorFn: (r) => (r.id === '1' ? '' : 'note') },
      {
        id: 'banner',
        header: 'Banner',
        meta: { card: 'block', empty: (r) => r.id === '1' },
        cell: ({ row }) => <span>{row.original.id === '1' ? 'None' : 'SSH-2.0'}</span>,
      },
    ];
    render(<DataTable columns={sparse} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" cards />);
    const [first, second] = within(screen.getByRole('list', { name: 'Flows' })).getAllByRole('listitem') as HTMLElement[];
    expect(within(first as HTMLElement).getAllByRole('term').map((t) => t.textContent)).toEqual(['Bytes']);
    expect(within(first as HTMLElement).queryByText('None')).toBeNull();
    expect(within(second as HTMLElement).getAllByRole('term').map((t) => t.textContent)).toEqual(['Bytes', 'Comment', 'Banner']);
  });

  it('shows no scroll hint for an overflow that only hides the padding of the last cell', () => {
    setViewportWide(true);
    const scroll = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(410);
    const client = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(400);
    try {
      render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
      expect(screen.queryByTestId('datatable-scroll-hint')).toBeNull();
    } finally {
      scroll.mockRestore();
      client.mockRestore();
    }
  });

  it('follows its scroll container when the table is remounted under a wrapper', () => {
    setViewportWide(true);
    const scroll = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(400);
    const client = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(400);
    try {
      const { rerender } = render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
      expect(screen.queryByTestId('datatable-scroll-hint')).toBeNull();
      const before = screen.getByTestId('datatable');
      // Clickable rows wrap the table: a new scroll container, now too narrow, is measured.
      scroll.mockReturnValue(900);
      rerender(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" onRowClick={() => undefined} />);
      expect(screen.getByTestId('datatable')).not.toBe(before);
      expect(screen.getByTestId('datatable-scroll-hint')).toBeInTheDocument();
    } finally {
      scroll.mockRestore();
      client.mockRestore();
    }
  });

  it('grows in the page with `flow` until it is virtualized', () => {
    setViewportWide(true);
    const { unmount } = render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" maxHeight={300} flow />);
    expect(screen.getByTestId('datatable').style.maxHeight).toBe('');
    unmount();
    const many = Array.from({ length: 201 }, (_, i) => ({ id: String(i), host: `h${i}.test`, bytes: i, secret: '' }));
    render(<DataTable columns={columns} data={many} getRowId={(r) => r.id} ariaLabel="Flows" maxHeight={300} flow />);
    expect(screen.getByTestId('datatable').style.maxHeight).toBe('300px');
  });

  it('keeps the table below 768 px without cards (scrolling inside its container)', () => {
    setViewportWide(false);
    render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
    expect(screen.getByRole('table', { name: 'Flows' })).toBeInTheDocument();
  });

  it('resizes a column from the keyboard and announces its width', async () => {
    setViewportWide(true);
    const user = setupUser();
    const sized: ColumnDef<Row, unknown>[] = [
      { id: 'host', header: 'Host', size: 200, minSize: 80, maxSize: 400, cell: ({ row }) => row.original.host },
      { id: 'bytes', header: 'Bytes', size: 120, cell: ({ row }) => `${row.original.bytes} B` },
    ];
    render(<DataTable columns={sized} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
    const handle = screen.getByRole('separator', { name: 'Resize column Host' });
    expect(handle).toHaveAttribute('aria-orientation', 'vertical');
    expect(handle).toHaveAttribute('aria-valuenow', '200');
    const th = screen.getByRole('columnheader', { name: /Host/ });
    // Reached by Tab (the columns have no accessor: no sort button before it).
    await user.tab();
    expect(handle).toHaveFocus();
    await user.keyboard('{ArrowRight}');
    expect(handle).toHaveAttribute('aria-valuenow', String(200 + RESIZE_STEP));
    expect(th).toHaveStyle({ width: `${200 + RESIZE_STEP}px` });
    expect(screen.getByTestId('datatable-announcement')).toHaveTextContent(`Host: ${200 + RESIZE_STEP} px`);
    await user.keyboard('{Shift>}{ArrowLeft}{/Shift}');
    expect(handle).toHaveAttribute('aria-valuenow', String(200 + RESIZE_STEP - RESIZE_STEP_LARGE));
    // Bounded by the column's own limits.
    await user.keyboard('{Home}');
    expect(handle).toHaveAttribute('aria-valuenow', '80');
    await user.keyboard('{ArrowLeft}');
    expect(handle).toHaveAttribute('aria-valuenow', '80');
    await user.keyboard('{End}');
    expect(handle).toHaveAttribute('aria-valuenow', '400');
    // Other keys and the sorting are left alone.
    await user.keyboard('{Enter}');
    expect(th).toHaveAttribute('aria-sort', 'none');
  });

  it('gives each resize handle a default range', () => {
    setViewportWide(true);
    render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
    const handle = screen.getByRole('separator', { name: 'Resize column Bytes' });
    expect(handle).toHaveAttribute('aria-valuemin', '48');
    expect(handle).toHaveAttribute('aria-valuemax', '960');
    fireEvent.keyDown(handle, { key: 'End' });
    expect(handle).toHaveAttribute('aria-valuenow', '960');
  });

  it('names every resize handle after its visible header, never after the column id', () => {
    setViewportWide(true);
    const named: ColumnDef<Row, unknown>[] = [
      { id: 'host', header: 'Host', cell: ({ row }) => row.original.host },
      // A header drawn by a function names its column with `meta.label`.
      { id: 'sent', header: () => <span title="Bytes sent">Sent</span>, meta: { label: 'Sent' }, cell: () => '1' },
      // The "Whole session" header of a time range carries its label.
      { id: 'packets', header: wholeSessionHeader('Packets', true), cell: () => '2' },
      // Icons and actions have no visible name: not resizable.
      { id: 'actions', header: () => <span className="sr-only">Actions</span>, enableResizing: false, cell: () => '' },
    ];
    render(<DataTable columns={named} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
    const handles = screen.getAllByRole('separator');
    expect(handles.map((h) => h.getAttribute('aria-label'))).toEqual([
      'Resize column Host',
      'Resize column Sent',
      'Resize column Packets',
    ]);
    for (const handle of handles) {
      const name = handle.getAttribute('data-column-name') ?? '';
      expect(name).not.toBe('');
      expect(handle.closest('th')?.textContent).toContain(name);
    }
  });

  it('gives an unnamed resizable column an empty name, refused by the shots, not its id', () => {
    setViewportWide(true);
    const unnamed: ColumnDef<Row, unknown>[] = [{ id: 'bytes_fwd', header: () => <span>Sent</span>, cell: () => '1' }];
    render(<DataTable columns={unnamed} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
    const handle = screen.getByRole('separator');
    expect(handle).toHaveAttribute('data-column-name', '');
    expect(handle.getAttribute('aria-label')).not.toContain('bytes_fwd');
  });
});
