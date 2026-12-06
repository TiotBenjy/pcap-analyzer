import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../api/client';
import * as hostsApi from '../../api/hosts';
import * as api from '../../api/sessions';
import type { Endpoint } from '../../api/types/Endpoint';
import type { HostItem } from '../../api/types/HostItem';
import type { HostSummary } from '../../api/types/HostSummary';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/hosts', async (importOriginal) => ({
  ...(await importOriginal<typeof hostsApi>()),
  listHosts: vi.fn(),
  getHostListStats: vi.fn(),
  getHostSummary: vi.fn(),
  getHostTimeline: vi.fn(),
  getHostPeers: vi.fn(),
  getHostServices: vi.fn(),
  getHostWeb: vi.fn(),
  getHostLocal: vi.fn(),
  getHostFiles: vi.fn(),
  getHostMessaging: vi.fn(),
  getHostCredentials: vi.fn(),
}));
// The chart would import ECharts (about 2 s): its option is unit-tested in hostChart.test.ts.
vi.mock('../../components/Chart', () => ({ Chart: () => null }));

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;
const m = vi.mocked(hostsApi);

const ep = (ip: string, names: string[] = [], category: Endpoint['category'] = 'private'): Endpoint => ({ ip, names, category, country: null });

function item(ip: string, names: string[] = [], sent = 1000): HostItem {
  return {
    endpoint: ep(ip, names),
    macs: ['08:00:27:00:00:10', '02:00:00:00:00:01'],
    bytes_sent: sent,
    bytes_received: 2048,
    packets_sent: 10,
    packets_received: 20,
    first_ts_us: T0,
    last_ts_us: T0 + 60_000_000,
  };
}

const summary: HostSummary = {
  host: item('192.168.1.10', ['laptop.lan']),
  peers: 3,
  flows_initiated: 7,
  flows_received: 1,
  roles: ['dns'],
};

beforeEach(() => {
  vi.resetAllMocks();
  localStorage.removeItem('netsift.hosts.folded');
  setViewportWide(true);
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  m.listHosts.mockResolvedValue({ ...page([item('192.168.1.10', ['laptop.lan'], 5000), item('81.0.0.80')]), total_estimate: 2 });
  m.getHostListStats.mockResolvedValue({
    hosts: 2,
    categories: [
      { category: 'private', count: 1 },
      { category: 'public', count: 1 },
    ],
    countries: [
      { country: null, count: 1 },
      { country: 'FR', count: 1 },
    ],
  });
  m.getHostSummary.mockResolvedValue(summary);
  m.getHostTimeline.mockResolvedValue({ start_us: T0, bucket_us: 1_000_000, sent: [1, 2], received: [3, 4] });
  m.getHostPeers.mockResolvedValue({
    total: 3,
    peers: [{ endpoint: ep('192.168.1.1', ['router.lan']), bytes_sent: 400, bytes_received: 300, protocols: ['dns', 'udp'] }],
  });
  m.getHostServices.mockResolvedValue({
    ports: [
      {
        port: 443,
        transport: 'tcp',
        service: 'https',
        detected: 'http',
        evidence: 'syn_ack',
        clients: 2,
        first_ts_us: T0,
        last_ts_us: T0,
        banner: null,
      },
    ],
    ports_total: 1,
    roles: ['dns'],
    client_protocols: ['dns', 'tls'],
    server_protocols: ['http'],
  });
  m.getHostWeb.mockResolvedValue({
    dns_queries: 12,
    dns_names: 2,
    dns_errors: 1,
    asked: [{ name: 'www.example.test', count: 11, errors: 0, types: ['A'] }],
    resolved: [{ name: 'LAPTOP', proto: 'nbns', count: 2 }],
    http_requested: [{ name: 'www.example.test', count: 3 }],
    http_served: [],
    tls_requested: [],
    tls_served: [],
    activity: [{ view: 'dns', protocol: 'dns', role: 'client', unit: 'messages', count: 12, peers: 1, first_ts_us: T0, last_ts_us: T0 }],
  });
  m.getHostLocal.mockResolvedValue({
    macs: [
      {
        address: { mac: '08:00:27:00:00:10', vendor: 'PCS Systemtechnik GmbH', kind: 'unicast', local: false, group: null },
        registry: 'ma-l',
        in_packets: true,
        in_arp: true,
      },
    ],
    activity: [],
  });
  m.getHostFiles.mockResolvedValue({ images: 0, others: 0, bytes: 0, recent: [], activity: [] });
  m.getHostMessaging.mockResolvedValue({
    activity: [{ view: 'mqtt', protocol: 'mqtt', role: 'client', unit: 'connections', count: 2, peers: 1, first_ts_us: T0, last_ts_us: T0 }],
  });
  m.getHostCredentials.mockResolvedValue({
    items: [
      {
        id: 'a'.repeat(32),
        protocol: 'ftp',
        kind: 'ftp',
        secret_state: 'plaintext',
        flow_id: '1',
        client: { endpoint: ep('192.168.1.10', ['laptop.lan']), port: 40000 },
        server: { endpoint: ep('192.168.1.2', ['ftp.lan']), port: 21 },
        username: 'alice',
        domain: null,
        workstation: null,
        has_secret: true,
        hashcat_mode: null,
        details: [],
        seen_count: 1,
        first_ts_us: T0,
        last_ts_us: T0,
      },
    ],
    next_cursor: null,
    total_estimate: 1,
  });
});

describe('host list', () => {
  it('lists the hosts, keeps its filters in the URL and opens a host', async () => {
    const user = setupUser();
    const { router } = renderApp(`/sessions/${ID}/hosts`);
    const table = await screen.findByRole('table', { name: 'Hosts of the session' });
    expect(within(table).getByText('laptop.lan')).toBeInTheDocument();
    expect(within(table).getAllByText('+1')).toHaveLength(2);
    // Addresses of clickable rows are not links (no button in the row).
    expect(within(table).queryByRole('button', { name: /^Open the page/ })).toBeNull();

    await user.selectOptions(screen.getByLabelText('Country'), 'FR');
    await waitFor(() => {
      expect(router.state.location.search).toMatchObject({ country: 'FR' });
    });
    expect(m.listHosts).toHaveBeenLastCalledWith(ID, expect.objectContaining({ country: 'FR' }), null, expect.anything(), null);
    await user.click(screen.getByRole('radio', { name: 'Address' }));
    await waitFor(() => {
      expect(router.state.location.search).toMatchObject({ sort: 'address', country: 'FR' });
    });
    await user.type(screen.getByRole('searchbox'), 'lap');
    await waitFor(() => {
      expect(router.state.location.search).toMatchObject({ q: 'lap' });
    });

    await user.click(within(table).getByText('laptop.lan'));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/sessions/${ID}/hosts/192.168.1.10`);
    });
    expect(await screen.findByRole('heading', { level: 1, name: 'laptop.lan' })).toBeInTheDocument();
  });
});

describe('host page', () => {
  it('shows every section, without secret, with links to the other views and hosts', async () => {
    const user = setupUser();
    const { router } = renderApp(`/sessions/${ID}/hosts/192.168.1.10`);
    expect(await screen.findByRole('heading', { level: 1, name: 'laptop.lan' })).toBeInTheDocument();
    expect(screen.getAllByText('DNS server').length).toBeGreaterThan(0);
    expect(await screen.findByText('PCS Systemtechnik GmbH')).toBeInTheDocument();
    expect(screen.getByText('7 initiated, 1 received')).toBeInTheDocument();
    expect(await screen.findByRole('list', { name: 'Peers of laptop.lan, most bytes first' })).toBeInTheDocument();
    expect(screen.getByText('dns, udp')).toBeInTheDocument();
    expect(await screen.findByText('443/tcp')).toBeInTheDocument();
    expect(screen.getByText('detected: http')).toBeInTheDocument();
    expect(await screen.findByRole('list', { name: 'Names asked by laptop.lan' })).toBeInTheDocument();
    expect(screen.getByText('LAPTOP')).toBeInTheDocument();
    const creds = await screen.findByRole('list', { name: 'Credentials of laptop.lan' });
    expect(within(creds).getByText('alice')).toBeInTheDocument();
    expect(within(creds).queryByText(/secret/i)).toBeNull();
    expect(screen.getByText('No extracted file involves this host')).toBeInTheDocument();
    const other = await screen.findByRole('list', { name: 'Activity of laptop.lan in the other tabs' });
    expect(within(other).getByText('12 messages')).toBeInTheDocument();
    expect(within(other).getByText('2 connections')).toBeInTheDocument();
    expect(within(other).getByRole('link', { name: 'See MQTT' })).toHaveAttribute('href', `/sessions/${ID}/mqtt`);
    // The credentials of the host are asked by address.
    expect(m.getHostCredentials).toHaveBeenCalledWith(ID, '192.168.1.10', expect.anything(), null);

    // A peer opens its own page; the host itself is never a link on its page.
    expect(screen.queryByRole('button', { name: 'Open the page of host 192.168.1.10' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Open the page of host 192.168.1.1' }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/sessions/${ID}/hosts/192.168.1.1`);
    });
  });

  it('folds a section for every host and no longer asks for it', async () => {
    const user = setupUser();
    // Not implemented by jsdom.
    Element.prototype.scrollIntoView = vi.fn();
    const first = renderApp(`/sessions/${ID}/hosts/192.168.1.10`);
    await screen.findByText('443/tcp');
    await user.click(screen.getByRole('button', { name: 'Fold the section Services and protocols' }));
    expect(screen.queryByText('443/tcp')).toBeNull();
    expect(localStorage.getItem('netsift.hosts.folded')).toBe('["services"]');
    first.unmount();

    m.getHostServices.mockClear();
    renderApp(`/sessions/${ID}/hosts/192.168.1.1`);
    expect(await screen.findByRole('button', { name: 'Unfold the section Services and protocols' })).toHaveAttribute('aria-expanded', 'false');
    await screen.findByText('dns, udp');
    expect(m.getHostServices).not.toHaveBeenCalled();
    // The section link unfolds it.
    await user.click(within(screen.getByRole('navigation', { name: 'Sections of the page' })).getByRole('button', { name: 'Services and protocols' }));
    expect(await screen.findByText('443/tcp')).toBeInTheDocument();
  });

  it('says when the host has no activity in the range, and clears it', async () => {
    const user = setupUser();
    m.getHostSummary.mockRejectedValue(new ApiError(404, 'urn:netsift:problem:not-found', 'not found'));
    const { router } = renderApp(`/sessions/${ID}/hosts/192.168.1.10?from_us=${T0}&to_us=${T0 + 1}`);
    expect(await screen.findByText('No activity of this host in the range')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Show the whole session' }));
    await waitFor(() => {
      expect(router.state.location.search).not.toHaveProperty('from_us');
    });
  });

  it('tells an unknown address apart', async () => {
    m.getHostSummary.mockRejectedValue(new ApiError(404, 'urn:netsift:problem:not-found', 'not found'));
    renderApp(`/sessions/${ID}/hosts/2001:db8::99`);
    expect(await screen.findByText('Unknown host')).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: '2001:db8::99' })).toBeInTheDocument();
  });
});
