import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import '../i18n';
import { setViewportWide } from '../test/renderApp';
import { setupUser } from '../test/user';
import { ExpandableList, FLOW_ROWS } from './ExpandableList';

interface Item {
  id: string;
  name: string;
}

const ITEMS: Item[] = [
  { id: 'a', name: 'First' },
  { id: 'b', name: 'Second' },
];

function renderList(
  overrides: { hasMore?: boolean; onLoadMore?: () => void; items?: Item[]; defaultExpanded?: (item: Item) => boolean } = {},
) {
  return render(
    <ExpandableList
      items={overrides.items ?? ITEMS}
      getKey={(i) => i.id}
      ariaLabel="Items"
      header={<div>Name</div>}
      renderRow={(i) => i.name}
      renderDetail={(i) => `Detail of ${i.name}`}
      rowLabel={(i) => `Show ${i.name}`}
      hasMore={overrides.hasMore ?? false}
      loadingMore={false}
      onLoadMore={overrides.onLoadMore ?? vi.fn()}
      maxHeight={480}
      {...(overrides.defaultExpanded === undefined ? {} : { defaultExpanded: overrides.defaultExpanded })}
    />,
  );
}

const many = (n: number): Item[] => Array.from({ length: n }, (_, i) => ({ id: `i${i}`, name: `Item ${i}` }));

describe('ExpandableList', () => {
  afterEach(() => {
    setViewportWide(false);
  });

  it('expands and folds a row in place', async () => {
    const user = setupUser();
    renderList();
    expect(screen.getByRole('list', { name: 'Items' })).toBeInTheDocument();
    expect(screen.getByText('Name')).toBeInTheDocument();
    const row = screen.getByRole('button', { name: 'Show First' });
    expect(row).toHaveAttribute('aria-expanded', 'false');
    await user.click(row);
    expect(row).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('Detail of First')).toBeInTheDocument();
    expect(screen.queryByText('Detail of Second')).not.toBeInTheDocument();
    await user.click(row);
    expect(screen.queryByText('Detail of First')).not.toBeInTheDocument();
  });

  it('expands the rows asked at start, and only when the list appears', async () => {
    const user = setupUser();
    const { rerender } = renderList({ defaultExpanded: (i) => i.id === 'b' });
    expect(screen.getByRole('button', { name: 'Show Second' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('Detail of Second')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Show Second' }));
    expect(screen.queryByText('Detail of Second')).not.toBeInTheDocument();
    // A row loaded later starts closed.
    rerender(
      <ExpandableList
        items={[...ITEMS, { id: 'c', name: 'Third' }]}
        getKey={(i) => i.id}
        ariaLabel="Items"
        renderRow={(i) => i.name}
        renderDetail={(i) => `Detail of ${i.name}`}
        rowLabel={(i) => `Show ${i.name}`}
        hasMore={false}
        loadingMore={false}
        onLoadMore={vi.fn()}
        defaultExpanded={() => true}
      />,
    );
    expect(screen.getByRole('button', { name: 'Show Third' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('links a row to its detail with a valid id, whatever the text key', async () => {
    const user = setupUser();
    render(
      <ExpandableList
        items={[{ id: 'a84b4c76e66710@pc33 "x" <y>', name: 'Call' }]}
        getKey={(i) => i.id}
        ariaLabel="Calls"
        renderRow={(i) => i.name}
        renderDetail={(i) => `Detail of ${i.name}`}
        rowLabel={(i) => `Show ${i.name}`}
        hasMore={false}
        loadingMore={false}
        onLoadMore={vi.fn()}
      />,
    );
    const row = screen.getByRole('button', { name: 'Show Call' });
    await user.click(row);
    const controls = row.getAttribute('aria-controls') ?? '';
    expect(controls).not.toMatch(/\s/);
    expect(document.getElementById(controls)).toHaveTextContent('Detail of Call');
  });

  it('loads the next page on request', async () => {
    const user = setupUser();
    const onLoadMore = vi.fn();
    renderList({ hasMore: true, onLoadMore });
    await user.click(screen.getByRole('button', { name: 'Load more' }));
    expect(onLoadMore).toHaveBeenCalled();
  });

  it('flows in the page below 768 px, even with more pages: they load on request only', () => {
    setViewportWide(false);
    const onLoadMore = vi.fn();
    renderList({ items: many(150), hasMore: true, onLoadMore });
    const box = screen.getByTestId('expandable-list-scroll');
    expect(box.style.maxHeight).toBe('');
    expect(box).not.toHaveClass('overflow-y-auto');
    // Every loaded row is drawn (no virtualization), and nothing loads by itself.
    expect(screen.getAllByRole('listitem')).toHaveLength(150);
    expect(onLoadMore).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Load more' })).toBeInTheDocument();
  });

  it('from 768 px, lets a short complete list flow and scrolls a long one in its box', () => {
    setViewportWide(true);
    const { unmount } = renderList({ items: many(FLOW_ROWS) });
    expect(screen.getByTestId('expandable-list-scroll').style.maxHeight).toBe('');
    unmount();
    renderList({ items: many(FLOW_ROWS + 1) });
    const box = screen.getByTestId('expandable-list-scroll');
    expect(box.style.maxHeight).toBe('480px');
    expect(box).toHaveClass('overflow-y-auto');
  });
});
