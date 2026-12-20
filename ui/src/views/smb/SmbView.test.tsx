import { screen, waitFor, within } from '@testing-library/react';
import type { ComponentProps } from 'react';
import { beforeEach, expect, it, vi } from 'vitest';
import * as api from '../../api/sessions';
import * as smbApi from '../../api/smb';
import type { Endpoint } from '../../api/types/Endpoint';
import type { SmbAnnounceInfo } from '../../api/types/SmbAnnounceInfo';
import type { SmbAuthInfo } from '../../api/types/SmbAuthInfo';
import type { SmbStats } from '../../api/types/SmbStats';
import type { Chart } from '../../components/Chart';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/smb');

// ECharts does not run in jsdom: the chart is replaced by a probe.
type ChartProps = ComponentProps<typeof Chart>;
vi.mock('../../components/Chart', () => ({
  Chart: (props: ChartProps) => <div data-testid="chart" data-empty={String(props.empty === true)} />,
}));

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;

function endpoint(ip: string, names: string[] = []): Endpoint {
  return { ip, names, category: 'private', country: null };
}

function announce(overrides: Partial<SmbAnnounceInfo> = {}): SmbAnnounceInfo {
  return {
    source: endpoint('192.168.1.50'),
    kind: 'host',
    server_name: 'FILESRV01',
    dst_name: 'WORKGROUP<1D>',
    os_label: 'Windows 10 / Server 2016+',
    os_version: '10.0',
    roles: ['workstation', 'server', 'master_browser'],
    comment: 'File server',
    announce_count: 2,
    first_ts_us: T0,
    last_ts_us: T0 + 60_000_000,
    ...overrides,
  };
}

function auth(overrides: Partial<SmbAuthInfo> = {}): SmbAuthInfo {
  return {
    flow_id: '42',
    first_ts_us: T0,
    client: endpoint('192.168.1.10'),
    client_port: 50_000,
    server: endpoint('192.168.1.20'),
    server_port: 445,
    protocol: 'smb2',
    dialect: 'SMB 3.1.1',
    signing: 'required',
    domain: 'CORP',
    account: 'alice',
    workstation: 'WS01',
    ntlm_phase: 'authenticate',
    encrypted: 0,
    ...overrides,
  };
}

function stats(overrides: Partial<SmbStats> = {}): SmbStats {
  return {
    os: [
      { label: 'Windows 10 / Server 2016+', count: 2 },
      { label: 'Windows XP', count: 1 },
    ],
    // One host announced under both labels: three slices of hosts, two distinct hosts.
    os_hosts: 2,
    announce_count: 3,
    session_count: 1,
    auth_count: 1,
    file_count: 0,
    stored_file_count: 0,
    incomplete_file_count: 0,
    encrypted_session_count: 0,
    files_analyzed: true,
    ...overrides,
  };
}

beforeEach(() => {
  setViewportWide(true);
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  vi.mocked(smbApi.getSmbStats).mockResolvedValue(stats());
  vi.mocked(smbApi.listSmbAnnounces).mockResolvedValue(
    page([announce(), announce({ server_name: 'LEGACYPC', os_label: 'Windows XP', os_version: '5.1', roles: ['workstation'] })]),
  );
  vi.mocked(smbApi.listSmbAuth).mockResolvedValue(page([auth()]));
});

it('shows the OS legend and the announcements with endpoints and roles', async () => {
  renderApp(`/sessions/${ID}/smb`);
  await waitFor(() => expect(screen.getByText('FILESRV01')).toBeInTheDocument());
  const legend = screen.getByTestId('os-legend');
  expect(within(legend).getByText('Windows 10 / Server 2016+')).toBeInTheDocument();
  expect(within(legend).getByText('Windows XP')).toBeInTheDocument();
  // The total counts distinct hosts, not the sum of the slices.
  expect(screen.getByTestId('donut-total')).toHaveTextContent(/^2hosts$/);
  expect(screen.getAllByText(/Master browser/).length).toBeGreaterThan(0);
  // The announcing address is rendered through the shared Endpoint component.
  expect(screen.getAllByText('192.168.1.50').length).toBeGreaterThan(0);
});

it('switches to the authentications tab without exposing any secret', async () => {
  const user = setupUser();
  renderApp(`/sessions/${ID}/smb`);
  await waitFor(() => expect(screen.getByText('FILESRV01')).toBeInTheDocument());

  await user.click(screen.getByRole('radio', { name: /Authentications/ }));
  await waitFor(() => expect(screen.getByText('alice')).toBeInTheDocument());
  expect(screen.getByText('CORP')).toBeInTheDocument();
  expect(document.body.textContent ?? '').not.toMatch(/hashcat|NTLMSSP|[0-9a-f]{32}/i);
});

it('draws cards below 768 px: count on the first line, client to server, domain and account', async () => {
  setViewportWide(false);
  const user = setupUser();
  renderApp(`/sessions/${ID}/smb`);
  const announces = await screen.findByRole('list', { name: 'Host announcements' });
  const card = within(within(announces).getAllByRole('listitem')[0] as HTMLElement);
  expect(card.getByText('FILESRV01')).toBeInTheDocument();
  expect(card.getByText('2 times')).toBeInTheDocument();
  expect(card.getByText('Master browser')).toBeInTheDocument();
  expect(screen.queryByRole('table')).toBeNull();

  await user.click(screen.getByRole('radio', { name: /Authentications/ }));
  const sessions = await screen.findByRole('list', { name: 'SMB authentications' });
  const first = within(within(sessions).getAllByRole('listitem')[0] as HTMLElement);
  expect(first.getByText('192.168.1.10')).toBeInTheDocument();
  expect(first.getByText('192.168.1.20')).toBeInTheDocument();
  expect(first.getByText('CORP / alice')).toBeInTheDocument();
});

it('summarizes the files and the encrypted sessions', async () => {
  vi.mocked(smbApi.getSmbStats).mockResolvedValue(
    stats({ file_count: 7, stored_file_count: 5, incomplete_file_count: 2, encrypted_session_count: 1 }),
  );
  vi.mocked(smbApi.listSmbAuth).mockResolvedValue(page([auth({ encrypted: 6 })]));
  const user = setupUser();
  renderApp(`/sessions/${ID}/smb`);
  const note = await screen.findByTestId('smb-files');
  expect(within(note).getByText('7 files read or written over SMB')).toBeInTheDocument();
  expect(within(note).getByText('5 stored')).toBeInTheDocument();
  expect(within(note).getByText('2 incomplete')).toBeInTheDocument();
  expect(within(note).getByText('1 encrypted session (SMB3), content not analyzed')).toBeInTheDocument();
  expect(within(note).getByRole('link', { name: 'Documents' })).toBeInTheDocument();
  await user.click(screen.getByRole('radio', { name: /Authentications/ }));
  await waitFor(() => expect(screen.getByText('Encrypted')).toBeInTheDocument());
});

it('has no files note without files nor encryption', async () => {
  renderApp(`/sessions/${ID}/smb`);
  await waitFor(() => expect(screen.getByText('FILESRV01')).toBeInTheDocument());
  expect(screen.queryByTestId('smb-files')).toBeNull();
});

it('says when the files of an older session were not extracted', async () => {
  vi.mocked(smbApi.getSmbStats).mockResolvedValue(stats({ files_analyzed: false }));
  renderApp(`/sessions/${ID}/smb`);
  const note = await screen.findByTestId('smb-files');
  expect(note).toHaveTextContent('imported by an earlier version');
});

it('searches the announcements and the authentications in the page', async () => {
  const user = setupUser();
  renderApp(`/sessions/${ID}/smb`);
  await waitFor(() => expect(screen.getByText('FILESRV01')).toBeInTheDocument());
  await user.type(screen.getByRole('searchbox', { name: 'Name, address, OS or comment' }), 'windows xp');
  await waitFor(() => expect(screen.queryByText('FILESRV01')).toBeNull());
  expect(screen.getByText('LEGACYPC')).toBeInTheDocument();
  await user.clear(screen.getByRole('searchbox', { name: 'Name, address, OS or comment' }));
  await user.type(screen.getByRole('searchbox', { name: 'Name, address, OS or comment' }), 'nothing');
  expect(await screen.findByText('No announcement matches the search')).toBeInTheDocument();

  await user.click(screen.getByRole('radio', { name: /Authentications/ }));
  await waitFor(() => expect(screen.getByText('alice')).toBeInTheDocument());
  await user.type(screen.getByRole('searchbox', { name: 'Host, domain or account' }), 'bob');
  expect(await screen.findByText('No authentication matches the search')).toBeInTheDocument();
  await user.clear(screen.getByRole('searchbox', { name: 'Host, domain or account' }));
  await user.type(screen.getByRole('searchbox', { name: 'Host, domain or account' }), 'ALICE');
  expect(await screen.findByText('alice')).toBeInTheDocument();
});

it('says when the loaded list is cut, so that the search is read on it only', async () => {
  // Always one more page: the loading stops at its bound and says so.
  let n = 0;
  vi.mocked(smbApi.listSmbAnnounces).mockImplementation(() => {
    n += 1;
    return Promise.resolve({ items: [announce({ server_name: n === 1 ? 'FILESRV01' : `HOST${n}` })], next_cursor: 'more', total_estimate: 9_999 });
  });
  renderApp(`/sessions/${ID}/smb`);
  await waitFor(() => expect(screen.getByText('FILESRV01')).toBeInTheDocument());
  expect(await screen.findByText(/^Only the first \d+ announcements are loaded/)).toBeInTheDocument();
});
