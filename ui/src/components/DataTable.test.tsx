import type { ColumnDef } from '@tanstack/react-table';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import '../i18n';
import { setViewportWide } from '../test/renderApp';
import { setupUser } from '../test/user';
import { DataTable } from './DataTable';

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

  it('keeps the table below 768 px without cards (scrolling inside its container)', () => {
    setViewportWide(false);
    render(<DataTable columns={columns} data={rows} getRowId={(r) => r.id} ariaLabel="Flows" />);
    expect(screen.getByRole('table', { name: 'Flows' })).toBeInTheDocument();
  });
});
