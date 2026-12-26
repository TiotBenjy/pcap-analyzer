import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import * as serversApi from '../../api/servers';
import * as api from '../../api/sessions';
import type { Endpoint } from '../../api/types/Endpoint';
import type { RoleServer } from '../../api/types/RoleServer';
import type { RoleServers } from '../../api/types/RoleServers';
import type { ServerRole } from '../../api/types/ServerRole';
import type { ServersOverview } from '../../api/types/ServersOverview';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';
import { activeFilter } from './filter';

vi.mock('../../api/sessions');
vi.mock('../../api/servers');

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;
const ROLES: ServerRole[] = ['dns', 'dhcp', 'ldap', 'ntp', 'kerberos', 'smb', 'http', 'mqtt', 'ibm_mq'];

function endpoint(ip: string, names: string[] = []): Endpoint {
  return { ip, names, category: 'private', country: null };
}

const router: RoleServer = {
  endpoint: endpoint('192.168.1.1'),
  count: 19,
  first_ts_us: T0,
  last_ts_us: T0 + 60_000_000,
  evidence: [
    { kind: 'dns_response', count: 18, clients: 2, first_ts_us: T0, last_ts_us: T0 + 60_000_000, example: null },
    { kind: 'open_port', count: 1, clients: 1, first_ts_us: T0, last_ts_us: T0, example: '53/udp' },
  ],
};

const dhcpServer: RoleServer = {
  endpoint: endpoint('192.168.1.1'),
  count: 2,
  first_ts_us: T0,
  last_ts_us: T0,
  evidence: [
    { kind: 'dhcp_offer', count: 1, clients: 1, first_ts_us: T0, last_ts_us: T0, example: '192.168.1.30' },
    { kind: 'dhcp_ack', count: 1, clients: 1, first_ts_us: T0, last_ts_us: T0, example: '192.168.1.30' },
  ],
};

function overview(overrides: Partial<ServersOverview> = {}, filled: Partial<Record<ServerRole, RoleServer[]>> = {}): ServersOverview {
  const roles: RoleServers[] = ROLES.map((role) => {
    const servers = filled[role] ?? [];
    return { role, analyzed: true, total: servers.length, servers };
  });
  return { analyzed: true, roles, signals: [], signals_total: 0, ...overrides };
}

beforeEach(() => {
  setViewportWide(true);
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  vi.mocked(serversApi.getServers).mockResolvedValue(overview({}, { dns: [router], dhcp: [dhcpServer] }));
});

it('shows populated role cards with their evidence and an empty state for the others', async () => {
  renderApp(`/sessions/${ID}/servers`);
  const dns = await screen.findByRole('table', { name: 'DNS servers' });
  expect(within(dns).getByText('192.168.1.1')).toBeInTheDocument();
  expect(within(dns).getByText('DNS responses')).toBeInTheDocument();
  expect(within(dns).getByText('Open port 53/udp')).toBeInTheDocument();
  // The same host also plays the DHCP role: shown as a badge.
  const other = within(dns).getByText('DHCP');
  expect(other.className).not.toContain('text-accent');
  expect(screen.getByRole('table', { name: 'DHCP servers' })).toBeInTheDocument();
  expect(screen.getByText('No LDAP server detected')).toBeInTheDocument();
  expect(screen.getByText('No Kerberos server detected')).toBeInTheDocument();
  const badges = screen.getByRole('list', { name: 'Detected roles' });
  expect(within(badges).getAllByRole('listitem')).toHaveLength(9);
  expect(screen.getByText('No MQTT server detected')).toBeInTheDocument();
  expect(screen.getByText('No IBM MQ server detected')).toBeInTheDocument();
  // No signal: no Signals card.
  expect(screen.queryByRole('list', { name: 'Signals of the servers' })).toBeNull();
});

it('expands the evidence of a server', async () => {
  const user = setupUser();
  renderApp(`/sessions/${ID}/servers`);
  await screen.findByRole('table', { name: 'DHCP servers' });
  const dhcp = screen.getByRole('table', { name: 'DHCP servers' });
  await user.click(within(dhcp).getByRole('button', { name: 'Show the evidence of 192.168.1.1' }));
  const detail = await screen.findByRole('table', { name: 'Evidence of 192.168.1.1' });
  expect(within(detail).getByText('DHCP offers')).toBeInTheDocument();
  expect(within(detail).getAllByText('192.168.1.30')).toHaveLength(2);
});

it('renders cards below md', async () => {
  setViewportWide(false);
  renderApp(`/sessions/${ID}/servers`);
  const list = await screen.findByRole('list', { name: 'DNS servers' });
  expect(within(list).getByText('192.168.1.1')).toBeInTheDocument();
  expect(screen.queryByRole('table', { name: 'DNS servers' })).toBeNull();
});

it('sends the category filter to the API', async () => {
  const user = setupUser();
  renderApp(`/sessions/${ID}/servers`);
  await screen.findByRole('table', { name: 'DNS servers' });
  await user.click(screen.getByRole('button', { name: /Address categories/ }));
  await user.click(screen.getByRole('checkbox', { name: 'Public' }));
  await waitFor(() =>
    expect(vi.mocked(serversApi.getServers)).toHaveBeenLastCalledWith(
      ID,
      { categories: ['private', 'broadcast', 'multicast', 'link_local', 'loopback', 'cgnat', 'unspecified', 'reserved'] },
      expect.anything(),
      null,
    ),
  );
});

it('sends the search to the API', async () => {
  const user = setupUser();
  renderApp(`/sessions/${ID}/servers`);
  await screen.findByRole('table', { name: 'DNS servers' });
  await user.type(screen.getByRole('searchbox'), ' 192.168 ');
  await waitFor(() =>
    expect(vi.mocked(serversApi.getServers)).toHaveBeenLastCalledWith(ID, { q: '192.168' }, expect.anything(), null),
  );
});

it('says that nothing matches the search rather than that nothing was detected', async () => {
  const user = setupUser();
  renderApp(`/sessions/${ID}/servers`);
  await screen.findByRole('table', { name: 'DNS servers' });
  vi.mocked(serversApi.getServers).mockResolvedValue(overview());
  await user.type(screen.getByRole('searchbox'), 'no-such-server');
  expect(await screen.findByText('No server name or address matches the search.')).toBeInTheDocument();
  expect(screen.getByText('No DNS server matches the search')).toBeInTheDocument();
  expect(screen.queryByText('No DNS server detected')).toBeNull();
});

it('names the filter that leaves nothing', () => {
  expect(activeFilter(false, false)).toBeNull();
  expect(activeFilter(true, false)).toBe('search');
  expect(activeFilter(false, true)).toBe('categories');
  expect(activeFilter(true, true)).toBe('both');
});

it('presents a session imported before the view as not analyzed', async () => {
  vi.mocked(serversApi.getServers).mockResolvedValue(overview({ analyzed: false }));
  renderApp(`/sessions/${ID}/servers`);
  expect(await screen.findByText('Not analyzed in this session')).toBeInTheDocument();
  expect(screen.queryByText('No DNS server detected')).toBeNull();
});

it('offers a retry when the servers cannot be loaded', async () => {
  vi.mocked(serversApi.getServers).mockRejectedValue(new Error('boom'));
  renderApp(`/sessions/${ID}/servers`);
  expect(await screen.findByText('Could not load the servers')).toBeInTheDocument();
});

it('asks for the time range of the URL and marks folded counts as those of the session', async () => {
  const user = setupUser();
  const ntp: RoleServer = {
    endpoint: endpoint('192.168.1.2'),
    count: 40,
    first_ts_us: T0,
    last_ts_us: T0,
    evidence: [
      { kind: 'ntp_response', count: 40, clients: 2, first_ts_us: T0, last_ts_us: T0, example: 'stratum 2' },
      { kind: 'open_port', count: 3, clients: 1, first_ts_us: T0, last_ts_us: T0, example: '123/udp' },
    ],
  };
  vi.mocked(serversApi.getServers).mockResolvedValue(overview({}, { ntp: [ntp] }));
  const range = { fromUs: T0, toUs: T0 + 59_999_999 };
  renderApp(`/sessions/${ID}/servers?from_us=${range.fromUs}&to_us=${range.toUs}`);
  const table = await screen.findByRole('table', { name: 'NTP servers' });
  expect(serversApi.getServers).toHaveBeenCalledWith(ID, expect.anything(), expect.anything(), range);
  // The count holding folded evidence says it is that of the session.
  expect(within(table).getByText('Whole session')).toBeInTheDocument();
  expect(within(table).getByText('NTP responses')).toBeInTheDocument();
  await user.click(within(table).getByRole('button', { name: 'Show the evidence of 192.168.1.2' }));
  const detail = await screen.findByRole('table', { name: 'Evidence of 192.168.1.2' });
  // In the detail, only the folded row (NTP), not the open port.
  expect(within(detail).getAllByText('Whole session')).toHaveLength(1);
});

it('lists brokers and queue managers with their evidence', async () => {
  const broker: RoleServer = {
    endpoint: endpoint('192.168.1.40'),
    count: 3,
    first_ts_us: T0,
    last_ts_us: T0,
    evidence: [
      { kind: 'mqtt_connection', count: 2, clients: 2, first_ts_us: T0, last_ts_us: T0, example: 'mosquitto version 2.0.18' },
      { kind: 'open_port', count: 1, clients: 1, first_ts_us: T0, last_ts_us: T0, example: '1883/tcp' },
    ],
  };
  const qmgr: RoleServer = {
    endpoint: endpoint('192.168.1.45'),
    count: 1,
    first_ts_us: T0,
    last_ts_us: T0,
    evidence: [{ kind: 'mq_connection', count: 1, clients: 1, first_ts_us: T0, last_ts_us: T0, example: 'QM1' }],
  };
  vi.mocked(serversApi.getServers).mockResolvedValue(overview({}, { mqtt: [broker], ibm_mq: [qmgr] }));
  renderApp(`/sessions/${ID}/servers`);
  const mqtt = await screen.findByRole('table', { name: 'MQTT servers' });
  expect(within(mqtt).getByText('MQTT connections')).toBeInTheDocument();
  expect(within(mqtt).getByText('Open port 1883/tcp')).toBeInTheDocument();
  const mq = screen.getByRole('table', { name: 'IBM MQ servers' });
  expect(within(mq).getByText('IBM MQ connections')).toBeInTheDocument();
});

it('says when the analyzer of a role did not run', async () => {
  const base = overview({}, { dns: [router] });
  vi.mocked(serversApi.getServers).mockResolvedValue({
    ...base,
    roles: base.roles.map((r) => (r.role === 'ibm_mq' ? { ...r, analyzed: false } : r)),
  });
  renderApp(`/sessions/${ID}/servers`);
  await screen.findByRole('table', { name: 'DNS servers' });
  expect(screen.getByText('Not analyzed in this session')).toBeInTheDocument();
  expect(screen.queryByText('No IBM MQ server detected')).toBeNull();
  expect(screen.getByText('No MQTT server detected')).toBeInTheDocument();
});

it('explains the signals of rogue DHCP servers and marks the servers to check', async () => {
  const rogue: RoleServer = { ...dhcpServer, endpoint: endpoint('192.168.1.66'), count: 1 };
  vi.mocked(serversApi.getServers).mockResolvedValue(
    overview(
      {
        signals: [
          {
            role: 'dhcp',
            endpoint: endpoint('192.168.1.1'),
            kind: 'dhcp_id_mismatch',
            count: 2,
            first_ts_us: T0,
            last_ts_us: T0,
            other: endpoint('192.168.1.66', ['rogue.lan']),
          },
          {
            role: 'dhcp',
            endpoint: endpoint('192.168.1.66'),
            kind: 'dhcp_competing',
            count: 1,
            first_ts_us: T0,
            last_ts_us: T0,
            other: endpoint('192.168.1.1'),
          },
          // The same pair seen from the router: one incident with the row above.
          {
            role: 'dhcp',
            endpoint: endpoint('192.168.1.1'),
            kind: 'dhcp_competing',
            count: 1,
            first_ts_us: T0,
            last_ts_us: T0,
            other: endpoint('192.168.1.66'),
          },
        ],
        signals_total: 3,
      },
      { dhcp: [dhcpServer, rogue] },
    ),
  );
  renderApp(`/sessions/${ID}/servers`);
  const list = await screen.findByRole('list', { name: 'Signals of the servers' });
  const [first, second, ...rest] = within(list).getAllByTestId('server-signal');
  if (first === undefined || second === undefined) throw new Error('two signals expected');
  expect(rest).toHaveLength(0);
  expect(within(first).getByText('Server identifier differs from the sender')).toBeInTheDocument();
  expect(within(first).getByText('2 replies')).toBeInTheDocument();
  expect(within(first).getByText('Sent from')).toBeInTheDocument();
  expect(within(first).getByText('rogue.lan')).toBeInTheDocument();
  expect(within(second).getByText('Several DHCP servers answer the same clients')).toBeInTheDocument();
  expect(within(second).getByText('1 shared transaction')).toBeInTheDocument();
  expect(within(second).getByText('Servers')).toBeInTheDocument();
  expect(within(second).getByText('192.168.1.66')).toBeInTheDocument();
  expect(within(second).getByText('192.168.1.1')).toBeInTheDocument();
  // Two incidents, all listed: no "shown" line, the counter says 2.
  expect(screen.queryByText(/ shown$/)).toBeNull();
  const card = list.closest('section');
  if (card === null) throw new Error('Signals card expected');
  expect(within(card).getByText('2')).toBeInTheDocument();
  // Both DHCP servers have signals: both marked in their card.
  const dhcp = screen.getByRole('table', { name: 'DHCP servers' });
  expect(within(dhcp).getAllByText('To check')).toHaveLength(2);
});

it('counts a competing pair once when the signals are cut by the limit', async () => {
  const competing = (ip: string, other: string, count: number) => ({
    role: 'dhcp' as const,
    endpoint: endpoint(ip),
    kind: 'dhcp_competing' as const,
    count,
    first_ts_us: T0,
    last_ts_us: T0,
    other: endpoint(other),
  });
  vi.mocked(serversApi.getServers).mockResolvedValue(
    overview({
      // Two rows of one pair listed, two rows past the limit.
      signals: [competing('192.168.1.66', '192.168.1.1', 4), competing('192.168.1.1', '192.168.1.66', 4)],
      signals_total: 4,
    }),
  );
  renderApp(`/sessions/${ID}/servers`);
  const list = await screen.findByRole('list', { name: 'Signals of the servers' });
  expect(within(list).getAllByTestId('server-signal')).toHaveLength(1);
  expect(screen.getByText('1 of 3 shown')).toBeInTheDocument();
});
