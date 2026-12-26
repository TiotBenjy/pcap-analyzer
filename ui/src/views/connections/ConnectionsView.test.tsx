import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../api/client';
import * as connectionsApi from '../../api/connections';
import * as exportsApi from '../../api/exports';
import * as api from '../../api/sessions';
import type { ConnectionMatrix } from '../../api/types/ConnectionMatrix';
import type { ConnectionStats } from '../../api/types/ConnectionStats';
import type { ConversationInfo } from '../../api/types/ConversationInfo';
import type { Endpoint } from '../../api/types/Endpoint';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/connections', async (importOriginal) => ({
  ...(await importOriginal<typeof connectionsApi>()),
  getConnectionStats: vi.fn(),
  getConnectionTop: vi.fn(),
  listConversations: vi.fn(),
}));
vi.mock('../../api/exports', async (importOriginal) => ({
  ...(await importOriginal<typeof exportsApi>()),
  listConversationFlows: vi.fn(),
  listExports: vi.fn(),
  startPcapExport: vi.fn(),
}));

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;

const ep = (ip: string, category: Endpoint['category'], country: string | null = null, names: string[] = []): Endpoint => ({
  ip,
  names,
  category,
  country,
});

function stats(): ConnectionStats {
  return {
    analyzed: true,
    sources: {
      countries: [
        { country: 'FR', bytes: 6_000, hosts: 2 },
        { country: 'DE', bytes: 1_000, hosts: 1 },
      ],
      unknown: { bytes: 500, hosts: 1 },
      local: { bytes: 2_500, hosts: 3 },
      total_bytes: 10_000,
    },
    destinations: {
      countries: [],
      unknown: { bytes: 0, hosts: 0 },
      local: { bytes: 10_000, hosts: 4 },
      total_bytes: 10_000,
    },
  };
}

function matrix(): ConnectionMatrix {
  return {
    nodes: [
      { endpoint: ep('192.168.1.10', 'private', null, ['ws.lan']), bytes: 9_000 },
      { endpoint: ep('81.2.3.4', 'public', 'FR'), bytes: 6_000 },
      { endpoint: ep('192.168.1.1', 'private'), bytes: 3_000 },
      { endpoint: null, bytes: 100 },
    ],
    matrix: [
      [0, 1_000, 500, 50],
      [5_000, 0, 0, 0],
      [0, 2_500, 0, 0],
      [50, 0, 0, 0],
    ],
    conversations: 4,
    total_bytes: 9_100,
    exclude_dns: false,
  };
}

function conversation(i: number): ConversationInfo {
  return {
    id: String(i),
    src: ep(`192.168.1.${i}`, 'private'),
    dst: ep('81.2.3.4', 'public', 'FR', ['cdn.example.test']),
    bytes_fwd: 1_000 * i,
    bytes_rev: 100 * i,
    bytes_total: 1_100 * i,
    packets_fwd: 10,
    packets_rev: 5,
    packets_total: 15,
    flows: 2,
    protocols: ['dns', 'tls'],
    first_ts_us: T0,
    last_ts_us: T0 + 90_000_000,
    duration_us: 90_000_000,
  };
}

describe('Connections view', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setViewportWide(false);
    vi.mocked(api.getSession).mockResolvedValue(session());
    vi.mocked(connectionsApi.getConnectionStats).mockResolvedValue(stats());
    vi.mocked(connectionsApi.getConnectionTop).mockResolvedValue(matrix());
    vi.mocked(connectionsApi.listConversations).mockImplementation((_id, filters) =>
      Promise.resolve({
        items: filters.from === undefined || filters.from === '' ? [conversation(3), conversation(2)] : [conversation(2)],
        next_cursor: null,
        total_estimate: filters.from === undefined || filters.from === '' ? 2 : 1,
      }),
    );
  });

  it('lists the top countries with the hosts without country apart', async () => {
    renderApp(`/sessions/${ID}/connections`);
    const sources = await screen.findByRole('list', { name: 'Country list: Download sources' });
    const items = within(sources).getAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent('France');
    expect(items[0]).toHaveTextContent('2 hosts');
    expect(screen.getByText('Public, country unknown')).toBeInTheDocument();
    expect(screen.getAllByText('Private and local addresses')).toHaveLength(2);
    // Destinations: no geolocated host, said explicitly.
    expect(screen.getByText('No geolocated host')).toBeInTheDocument();
  });

  it('draws a choropleth of the countries with a legend and a table as its text equivalent', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/connections`);
    await screen.findByRole('list', { name: 'Country list: Download sources' });
    // Only the side with geolocated hosts has a map: legend steps up to its largest country.
    const legends = screen.getAllByTestId('country-legend');
    expect(legends).toHaveLength(1);
    const legend = within(legends[0] as HTMLElement);
    expect(legend.getByText('Bytes per country')).toBeInTheDocument();
    // From the smallest country (1 000 bytes), not from 1 byte.
    expect(legend.getByText(/^From 1[,.\u00a0\u202f]?000 B$/)).toBeInTheDocument();
    expect(legend.queryByText('From 1 B')).toBeNull();
    expect(legend.getByText('No traffic')).toBeInTheDocument();
    await user.click(screen.getByText('Table of the 2 countries'));
    const table = screen.getByRole('table', { name: 'Bytes per country: Download sources' });
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(rows[1]).toHaveTextContent(/France\s*5\.9\sKiB\s*60(\.0)?\s?%\s*2/);
  });

  it('shows the ranked pairs below 768 px and reloads the matrix with the controls', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/connections`);
    const pairs = await screen.findByRole('list', { name: 'Pairs of endpoints ranked by bytes' });
    const items = within(pairs).getAllByRole('listitem');
    // Largest pair first: the workstation and the public host (1 000 + 5 000 bytes).
    expect(items[0]).toHaveTextContent('ws.lan / 81.2.3.4');
    expect(items[0]).toHaveTextContent('5.9 KiB');
    expect(within(pairs).getByText(/Other hosts/)).toBeInTheDocument();
    expect(screen.getByText('4 conversations, 8.9 KiB')).toBeInTheDocument();
    expect(connectionsApi.getConnectionTop).toHaveBeenLastCalledWith(ID, 10, false, expect.anything(), null);

    await user.click(screen.getByRole('radio', { name: 'Top 50' }));
    await waitFor(() => {
      expect(connectionsApi.getConnectionTop).toHaveBeenLastCalledWith(ID, 50, false, expect.anything(), null);
    });
    await user.click(screen.getByRole('switch', { name: 'Include DNS' }));
    await waitFor(() => {
      expect(connectionsApi.getConnectionTop).toHaveBeenLastCalledWith(ID, 50, true, expect.anything(), null);
    });
    // The legend lists the address categories, as in Network (one shared legend).
    const legend = screen.getByRole('list', { name: 'Address categories' });
    for (const c of ['LAN', 'Public', 'Broadcast', 'Multicast', 'Link-local', 'Loopback', 'CGNAT', 'Other']) {
      expect(within(legend).getByText(c)).toBeInTheDocument();
    }
  });

  it('lists the conversations sorted by the server and filters them by source', async () => {
    const user = setupUser();
    setViewportWide(true);
    renderApp(`/sessions/${ID}/connections`);
    const table = await screen.findByRole('table', { name: 'Conversations between hosts' });
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(rows[1]).toHaveTextContent('192.168.1.3');
    expect(rows[1]).toHaveTextContent('cdn.example.test');
    expect(rows[1]).toHaveTextContent('3.2 KiB');
    expect(rows[1]).toHaveTextContent('DNS, TLS');
    expect(rows[1]).toHaveTextContent('1 min 30 s');

    await user.type(screen.getByRole('searchbox', { name: 'Filter sources' }), '1.2');
    await waitFor(() => {
      expect(connectionsApi.listConversations).toHaveBeenLastCalledWith(ID, { from: '1.2', to: '' }, null, expect.anything(), null);
    });
    await waitFor(() => {
      expect(within(screen.getByRole('table', { name: 'Conversations between hosts' })).getAllByRole('row')).toHaveLength(2);
    });
  });

  it('filters the conversations by protocol and address category, and orders them', async () => {
    const user = setupUser();
    setViewportWide(true);
    renderApp(`/sessions/${ID}/connections`);
    await screen.findByRole('table', { name: 'Conversations between hosts' });
    await user.selectOptions(screen.getByRole('combobox', { name: 'Protocol' }), 'IBM MQ');
    await user.selectOptions(screen.getByRole('combobox', { name: 'Order' }), 'Latest activity');
    await user.click(screen.getByRole('button', { name: /Address categories/ }));
    await user.click(screen.getByRole('checkbox', { name: 'Public' }));
    await waitFor(() => {
      expect(connectionsApi.listConversations).toHaveBeenLastCalledWith(
        ID,
        {
          from: '',
          to: '',
          protocol: 'ibm_mq',
          categories: expect.not.arrayContaining(['public']) as string[],
          sort: 'last',
        },
        null,
        expect.anything(),
        null,
      );
    });
    const filters = vi.mocked(connectionsApi.listConversations).mock.lastCall?.[1];
    expect(filters?.categories).toContain('private');
  });

  it('stacks the conversations as cards below 768 px', async () => {
    renderApp(`/sessions/${ID}/connections`);
    const list = await screen.findByRole('list', { name: 'Conversations between hosts' });
    expect(screen.queryByRole('table', { name: 'Conversations between hosts' })).toBeNull();
    const cards = within(list).getAllByRole('listitem');
    expect(cards).toHaveLength(2);
    // Source on the first line with the flows action, the other columns as labelled lines.
    expect(cards[0]).toHaveTextContent('192.168.1.3');
    expect(within(cards[0] as HTMLElement).getByRole('button', { name: /^Flows from 192\.168\.1\.3/ })).toBeInTheDocument();
    expect(within(cards[0] as HTMLElement).getAllByRole('term').map((t) => t.textContent)).toContain('To');
  });

  it('shows explicit empty states for a session without traffic', async () => {
    vi.mocked(connectionsApi.getConnectionStats).mockResolvedValue({
      analyzed: true,
      sources: { countries: [], unknown: { bytes: 0, hosts: 0 }, local: { bytes: 0, hosts: 0 }, total_bytes: 0 },
      destinations: { countries: [], unknown: { bytes: 0, hosts: 0 }, local: { bytes: 0, hosts: 0 }, total_bytes: 0 },
    });
    vi.mocked(connectionsApi.getConnectionTop).mockResolvedValue({ ...matrix(), nodes: [], matrix: [], conversations: 0, total_bytes: 0 });
    vi.mocked(connectionsApi.listConversations).mockResolvedValue({ items: [], next_cursor: null, total_estimate: 0 });
    renderApp(`/sessions/${ID}/connections`);
    expect(await screen.findByText('No traffic between hosts')).toBeInTheDocument();
    expect(await screen.findAllByText('No traffic')).toHaveLength(2);
    expect(await screen.findByText('No conversation in this session')).toBeInTheDocument();
  });

  it('waits for the end of an import without calling the connection routes', async () => {
    vi.mocked(api.getSession).mockResolvedValue(session({ state: 'importing' }));
    renderApp(`/sessions/${ID}/connections`);
    expect(await screen.findByText('Import in progress')).toBeInTheDocument();
    expect(connectionsApi.getConnectionStats).not.toHaveBeenCalled();
    expect(connectionsApi.listConversations).not.toHaveBeenCalled();
  });

  it('presents a session imported before the view as not analyzed', async () => {
    vi.mocked(connectionsApi.getConnectionStats).mockResolvedValue({ ...stats(), analyzed: false });
    renderApp(`/sessions/${ID}/connections`);
    expect(await screen.findByText('Not analyzed')).toBeInTheDocument();
    expect(
      screen.getByText('This session was imported before connections were analyzed. Import the capture again to list them.'),
    ).toBeInTheDocument();
    expect(screen.queryByText('Download sources')).not.toBeInTheDocument();
  });

  it('explains a session created by a newer version without calling the connection routes', async () => {
    vi.mocked(api.getSession).mockResolvedValue(session({ problem: 'urn:netsift:problem:session-too-new' }));
    renderApp(`/sessions/${ID}/connections`);
    expect(
      await screen.findByText('This session was created by a newer version of NetSift. Update the application to open it.'),
    ).toBeInTheDocument();
    expect(connectionsApi.getConnectionStats).not.toHaveBeenCalled();
    expect(connectionsApi.listConversations).not.toHaveBeenCalled();
  });

  it('gives the translated reason and the detail of a refused request', async () => {
    vi.mocked(connectionsApi.getConnectionStats).mockRejectedValue(
      new ApiError(400, 'urn:netsift:problem:bad-request', 'range: too wide', 'range: too wide'),
    );
    renderApp(`/sessions/${ID}/connections`);
    const alerts = await screen.findAllByText('The countries could not be loaded');
    expect(alerts.length).toBeGreaterThan(0);
    expect(screen.getAllByText('The request was refused as invalid').length).toBeGreaterThan(0);
    expect(screen.getAllByText('range: too wide').length).toBeGreaterThan(0);
  });

  it('lists the flows of a conversation and saves one as PCAP', async () => {
    const user = setupUser();
    const flow = {
      id: '42',
      transport: 6,
      src_port: 40000,
      dst_port: 443,
      app_proto: 'tls',
      tcp_state: 'closed',
      bytes_fwd: 1000,
      bytes_rev: 2048,
      packets_total: 12,
      first_ts_us: T0,
      last_ts_us: T0 + 5_000_000,
      duration_us: 5_000_000,
    };
    vi.mocked(exportsApi.listConversationFlows).mockResolvedValue({
      items: [flow, { ...flow, id: '43', transport: 1, src_port: 0, dst_port: 0, app_proto: null }],
      next_cursor: null,
      total_estimate: null,
    });
    vi.mocked(exportsApi.listExports).mockResolvedValue([]);
    const running = {
      id: '01JC0FFEE0000000000000JOB1',
      session_id: ID,
      scope: 'flow',
      from_us: null,
      to_us: null,
      flow_id: '42',
      state: 'running',
      file_name: 'netsift-01jc0ffe-flow-42-00000job1.pcapng',
      folder: '/data/exports',
      packets: 0,
      bytes_written: 0,
      bytes_read: 0,
      bytes_total: 100,
      read_errors: 0,
      error: null,
      created_at_us: 0,
    } satisfies Awaited<ReturnType<typeof exportsApi.startPcapExport>>;
    vi.mocked(exportsApi.startPcapExport).mockResolvedValue(running);
    renderApp(`/sessions/${ID}/connections`);
    await user.click(await screen.findByRole('button', { name: 'Flows from 192.168.1.3 to cdn.example.test' }));
    const dialog = await screen.findByRole('dialog', { name: 'Flows' });
    const list = await within(dialog).findByRole('list', { name: 'Flows of the conversation' });
    const items = within(list).getAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent('TCP');
    expect(items[0]).toHaveTextContent('Port 40000 to 443');
    expect(items[0]).toHaveTextContent('3.0 KiB');
    expect(items[0]).toHaveTextContent('12 packets');
    expect(items[1]).toHaveTextContent('ICMP');
    expect(items[1]).toHaveTextContent('No ports');
    expect(exportsApi.listConversationFlows).toHaveBeenCalledWith(ID, '3', null, expect.anything(), null);

    vi.mocked(exportsApi.listExports).mockResolvedValue([
      { ...running, state: 'done', packets: 12, bytes_written: 999 },
    ]);
    await user.click(within(items[0] as HTMLElement).getByRole('button', { name: /^Save this flow as PCAP: TCP Port 40000 to 443/ }));
    expect(exportsApi.startPcapExport).toHaveBeenCalledWith(ID, { scope: 'flow', flow_id: '42' });
    expect(await within(dialog).findByText('Saved: 12 packets, 999 B')).toBeInTheDocument();
  });

  it('asks every route for the time range of the URL and says how flows are counted', async () => {
    const user = setupUser();
    const range = { fromUs: T0, toUs: T0 + 59_999_999 };
    vi.mocked(exportsApi.listConversationFlows).mockResolvedValue({ items: [], next_cursor: null, total_estimate: null });
    vi.mocked(exportsApi.listExports).mockResolvedValue([]);
    renderApp(`/sessions/${ID}/connections?from_us=${range.fromUs}&to_us=${range.toUs}`);
    expect(await screen.findByText('Flows active in the range are counted in full.')).toBeInTheDocument();
    await waitFor(() => {
      expect(connectionsApi.getConnectionStats).toHaveBeenCalledWith(ID, expect.anything(), range);
    });
    expect(connectionsApi.getConnectionTop).toHaveBeenCalledWith(ID, 10, false, expect.anything(), range);
    expect(connectionsApi.listConversations).toHaveBeenCalledWith(ID, expect.anything(), null, expect.anything(), range);
    await user.click(await screen.findByRole('button', { name: 'Flows from 192.168.1.3 to cdn.example.test' }));
    await waitFor(() => {
      expect(exportsApi.listConversationFlows).toHaveBeenCalledWith(ID, '3', null, expect.anything(), range);
    });
  });

  it('shows no note without a time range', async () => {
    renderApp(`/sessions/${ID}/connections`);
    await screen.findByRole('list', { name: 'Country list: Download sources' });
    expect(screen.queryByText('Flows active in the range are counted in full.')).not.toBeInTheDocument();
    expect(connectionsApi.getConnectionStats).toHaveBeenCalledWith(ID, expect.anything(), null);
  });
});
