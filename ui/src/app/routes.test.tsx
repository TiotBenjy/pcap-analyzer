import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as client from '../api/client';
import { ApiError } from '../api/client';
import * as api from '../api/sessions';
import { renderApp, setViewportWide } from '../test/renderApp';
import { page, session } from '../test/sessionFixtures';
import { findNavItem, NAV_ITEMS, navHref } from './nav';
import { forgetSession, getLastSessionId, parseSessionPath, rememberSession } from './session';

vi.mock('../api/sessions');
vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof client>()),
  apiGet: vi.fn(),
}));
// Some navigations end on the Overview: its charts would import ECharts (about 2 s) mid-test.
vi.mock('../components/Chart', () => ({ Chart: () => null }));

const m = vi.mocked(api);
const ID = '01JC0FFEE0000000000000000A';

async function sidebar() {
  // Desktop sidebar (>= 1024 px).
  return within((await screen.findAllByRole('navigation', { name: 'NetSift' }))[0] as HTMLElement);
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(client.apiGet).mockResolvedValue({ version: 'test', read_only: false, can_browse: true, status: 'ok' });
  m.listSessions.mockResolvedValue(page([]));
  m.getSession.mockResolvedValue(session());
  m.listChunks.mockResolvedValue(page([]));
  m.listAnomalies.mockResolvedValue(page([]));
  forgetSession(getLastSessionId() ?? '');
  setViewportWide(true);
});

describe('session paths', () => {
  it('parses and resolves session-scoped locations', () => {
    expect(parseSessionPath(`/sessions/${ID}/dns`)).toEqual({ sessionId: ID, rest: '/dns' });
    expect(parseSessionPath('/captures')).toBeNull();
    expect(findNavItem(`/sessions/${ID}/sources`)?.id).toBe('sources');
    expect(findNavItem('/captures')?.id).toBe('captures');
    const overview = NAV_ITEMS.find((i) => i.id === 'overview');
    if (overview === undefined) throw new Error('missing overview');
    expect(navHref(overview, null)).toBeNull();
    expect(navHref(overview, ID)).toBe(`/sessions/${ID}/overview`);
    // Only ULIDs reach the storage.
    rememberSession('../../etc');
    expect(getLastSessionId()).toBeNull();
    rememberSession(ID);
    expect(getLastSessionId()).toBe(ID);
    forgetSession(ID);
  });
});

describe('session routes', () => {
  it('disables the analysis entries without a session and sends /overview to Captures', async () => {
    const { router } = renderApp('/overview');
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/captures');
    });
    const nav = await sidebar();
    expect(nav.getByRole('link', { name: /Captures/ })).toBeInTheDocument();
    expect(nav.queryByRole('link', { name: /Overview/ })).not.toBeInTheDocument();
    expect(nav.getByText('Overview').closest('[aria-disabled]')).toHaveAttribute(
      'title',
      'Overview: open a session first',
    );
  });

  it('shows the item counts of the session in the sidebar, dimming the views at 0', async () => {
    vi.mocked(client.apiGet).mockImplementation((path: string) =>
      Promise.resolve(
        path.endsWith('/summary')
          ? { modules: [{ id: 'dns', count: 12345, scope: null }, { id: 'http', count: 0, scope: null }] }
          : { version: 'test', read_only: false, can_browse: true, status: 'ok' },
      ),
    );
    renderApp(`/sessions/${ID}/sources`);
    const nav = await sidebar();
    const dns = nav.getByRole('link', { name: 'DNS' });
    await waitFor(() => {
      expect(dns).toHaveTextContent('12,345');
    });
    // At 0, a lighter icon and label, not the look of a disabled entry; the badge stays readable.
    const http = nav.getByRole('link', { name: 'HTTP' });
    expect(http).not.toHaveClass('opacity-60');
    expect(within(http).getByText('HTTP')).toHaveClass('opacity-70');
    expect(within(http).getByText('0').closest('[title]')).toBeNull();
    // No count for a view without a module counter.
    expect(nav.getByRole('link', { name: 'Sources' })).toHaveTextContent(/^Sources$/);
    // Whole-session counters, never under the range of the URL.
    expect(vi.mocked(client.apiGet).mock.calls.map((c) => c[0]).filter((p) => p.endsWith('/summary'))).toEqual([
      `/sessions/${ID}/summary`,
    ]);
  });

  it('titles the sidebar counts as whole session under a time range', async () => {
    vi.mocked(client.apiGet).mockImplementation((path: string) =>
      Promise.resolve(
        path.endsWith('/summary')
          ? { modules: [{ id: 'dns', count: 7, scope: null }] }
          : { version: 'test', read_only: false, can_browse: true, status: 'ok' },
      ),
    );
    renderApp(`/sessions/${ID}/dns?from_us=1700000000000000&to_us=1700000060000000`);
    const nav = await sidebar();
    const dns = nav.getByRole('link', { name: 'DNS' });
    await waitFor(() => {
      expect(within(dns).getByText('7').closest('[title]')).toHaveAttribute('title', 'Whole session');
    });
  });

  it('remembers the opened session and points the sidebar and /overview to it', async () => {
    const first = renderApp(`/sessions/${ID}/sources`);
    expect(await screen.findByRole('heading', { level: 1, name: 'Sources' })).toBeInTheDocument();
    await waitFor(() => {
      expect(getLastSessionId()).toBe(ID);
    });
    expect((await sidebar()).getByRole('link', { name: /Overview/ })).toHaveAttribute('href', `/sessions/${ID}/overview`);
    expect((await sidebar()).getByRole('link', { name: /Sources/ })).toHaveAttribute('aria-current', 'page');
    first.unmount();

    const second = renderApp('/overview');
    await waitFor(() => {
      expect(second.router.state.location.pathname).toBe(`/sessions/${ID}/overview`);
    });
    // A code-split view and a route of its `subPaths` (the page of a host), inside the session.
    const summary = {
      host: {
        endpoint: { ip: '2001:db8::1', names: [], category: 'reserved', country: null },
        macs: [],
        bytes_sent: 0,
        bytes_received: 0,
        packets_sent: 0,
        packets_received: 0,
        first_ts_us: 0,
        last_ts_us: 0,
      },
      peers: 0,
      flows_initiated: 0,
      flows_received: 0,
      roles: [],
    };
    vi.mocked(client.apiGet).mockImplementation((path: string) =>
      Promise.resolve(
        /\/hosts\/2001[^/]*$/.test(path)
          ? summary
          : path.includes('/hosts')
            ? { items: [], next_cursor: null, total_estimate: 0 }
            : { version: 'test', read_only: false, can_browse: true, status: 'ok' },
      ),
    );
    // Every section folded: the page sends the summary request only.
    localStorage.setItem('netsift.hosts.folded', JSON.stringify(['identity', 'activity', 'peers', 'services', 'web', 'credentials', 'files', 'other']));
    await second.router.navigate({ to: `/sessions/${ID}/hosts` });
    expect(await screen.findByText('No host matches the filters')).toBeInTheDocument();
    await second.router.navigate({ to: `/sessions/${ID}/hosts/2001:db8::1` });
    expect(await screen.findByRole('heading', { level: 1, name: '2001:db8::1' })).toBeInTheDocument();
    expect(findNavItem(second.router.state.location.pathname)?.id).toBe('hosts');
    localStorage.removeItem('netsift.hosts.folded');
  });

  it('forgets an unknown session and shows a not-found state', async () => {
    rememberSession('01JD0NE00000000000000000GZ');
    m.getSession.mockRejectedValue(new ApiError(404, 'urn:netsift:problem:not-found', 'no such session'));
    renderApp('/sessions/01JD0NE00000000000000000GZ/overview');
    expect(await screen.findByRole('heading', { level: 1, name: 'Session not found' })).toBeInTheDocument();
    await waitFor(() => {
      expect(getLastSessionId()).toBeNull();
    });
  });
});
