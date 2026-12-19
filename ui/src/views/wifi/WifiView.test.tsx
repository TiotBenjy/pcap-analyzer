import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as api from '../../api/sessions';
import type { MacAddress } from '../../api/types/MacAddress';
import type { WifiAccessPoint } from '../../api/types/WifiAccessPoint';
import type { WifiCounts } from '../../api/types/WifiCounts';
import * as wifiApi from '../../api/wifi';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/wifi', async (importOriginal) => {
  const real = await importOriginal<typeof wifiApi>();
  return {
    ...real,
    getWifiCounts: vi.fn(),
    listWifiAccessPoints: vi.fn(),
    listWifiBroadcast: vi.fn(),
    listWifiClientLinks: vi.fn(),
    listWifiProbeRequests: vi.fn(),
  };
});

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;

function mac(address: string, vendor: string | null = 'Cisco Systems, Inc'): MacAddress {
  return { mac: address, vendor, kind: 'unicast', local: false, group: null };
}

function counts(overrides: Partial<WifiCounts> = {}): WifiCounts {
  return { access_points: 2, broadcast: 3, client_links: 1, probe_requests: 2, ...overrides };
}

function ap(overrides: Partial<WifiAccessPoint> = {}): WifiAccessPoint {
  return {
    bssid: mac('00:00:0c:aa:bb:cc'),
    ssid: 'Corp-Secure',
    channel: 36,
    encryption: 'wpa3',
    beacons: 42,
    probe_responses: 3,
    first_ts_us: T0,
    last_ts_us: T0 + 60_000_000,
    ...overrides,
  };
}

beforeEach(() => {
  setViewportWide(true);
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  vi.mocked(wifiApi.getWifiCounts).mockResolvedValue(counts());
  vi.mocked(wifiApi.listWifiAccessPoints).mockResolvedValue(page([ap(), ap({ bssid: mac('08:00:27:11:22:33'), ssid: null, channel: null, encryption: 'open' })]));
  vi.mocked(wifiApi.listWifiBroadcast).mockResolvedValue(
    page([{ address: mac('00:1b:21:44:55:66'), frames: 12, first_ts_us: T0, last_ts_us: T0 + 1_000_000 }]),
  );
  vi.mocked(wifiApi.listWifiClientLinks).mockResolvedValue(
    page([{ source: mac('00:1b:21:44:55:66'), destination: mac('08:00:27:11:22:33'), frames: 4, first_ts_us: T0, last_ts_us: T0 + 1_000_000 }]),
  );
  vi.mocked(wifiApi.listWifiProbeRequests).mockResolvedValue(
    page([
      { id: 1, station: mac('08:00:27:11:22:33'), ssid: 'HomeNet', wildcard: false, count: 7, first_ts_us: T0, last_ts_us: T0 + 1_000_000 },
      { id: 2, station: mac('08:00:27:11:22:33'), ssid: '', wildcard: true, count: 2, first_ts_us: T0, last_ts_us: T0 + 1_000_000 },
      // Two SSIDs that differ only by invalid UTF-8 bytes read the same once decoded (lossy).
      { id: 3, station: mac('08:00:27:11:22:33'), ssid: 'Cafe\uFFFD', wildcard: false, count: 1, first_ts_us: T0, last_ts_us: T0 + 1_000_000 },
      { id: 4, station: mac('08:00:27:11:22:33'), ssid: 'Cafe\uFFFD', wildcard: false, count: 1, first_ts_us: T0, last_ts_us: T0 + 1_000_000 },
    ]),
  );
});

describe('Wi-Fi view', () => {
  it('shows the four sub-tab counts and the access points by default', async () => {
    renderApp(`/sessions/${ID}/wifi`);
    await screen.findByTestId('wifi-tabs');
    expect(screen.getByRole('radio', { name: /Access points \(2\)/ })).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: /Broadcast \(3\)/ })).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: /Probe requests \(2\)/ })).toBeInTheDocument();
    const table = await waitFor(() => screen.getByRole('table', { name: 'Access points' }));
    expect(within(table).getByText('Corp-Secure')).toBeInTheDocument();
    expect(within(table).getByText('WPA3')).toBeInTheDocument();
    // An access point that never announced a name is marked hidden.
    expect(within(table).getByText('Hidden (no SSID)')).toBeInTheDocument();
  });

  it('opens on the sub-tab named in the URL and shows wildcard probes', async () => {
    renderApp(`/sessions/${ID}/wifi?tab=probe-requests`);
    await waitFor(() => expect(screen.getByRole('table', { name: 'Probe requests' })).toBeInTheDocument());
    expect(screen.getByText('HomeNet')).toBeInTheDocument();
    expect(screen.getByText('Any network')).toBeInTheDocument();
  });

  it('filters the access points by search and encryption', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/wifi`);
    const filters = await screen.findByTestId('wifi-ap-filters');
    await user.type(within(filters).getByRole('searchbox'), 'Corp');
    await waitFor(() => {
      expect(wifiApi.listWifiAccessPoints).toHaveBeenLastCalledWith(ID, expect.objectContaining({ q: 'Corp' }), expect.anything(), expect.anything(), expect.anything(), null);
    });
    await user.click(within(filters).getByRole('radio', { name: 'WPA3' }));
    await waitFor(() => {
      expect(wifiApi.listWifiAccessPoints).toHaveBeenLastCalledWith(
        ID,
        expect.objectContaining({ encryption: 'wpa3' }),
        expect.anything(),
        expect.anything(),
        expect.anything(),
        null,
      );
    });
  });

  it('keeps the search, the sort and the encryption in the URL', async () => {
    const user = setupUser();
    const { router } = renderApp(`/sessions/${ID}/wifi`);
    const filters = await screen.findByTestId('wifi-ap-filters');
    await user.type(within(filters).getByRole('searchbox'), 'Corp');
    await waitFor(() => {
      expect(router.state.location.search).toMatchObject({ q: 'Corp' });
    });
    await user.click(within(filters).getByRole('radio', { name: 'WPA3' }));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Order' }), 'last_seen');
    await waitFor(() => {
      expect(router.state.location.search).toMatchObject({ q: 'Corp', encryption: 'wpa3', sort: 'last_seen' });
    });
    // Back to the defaults: nothing left in the URL.
    await user.click(within(filters).getByRole('radio', { name: 'All' }));
    await waitFor(() => {
      expect(router.state.location.search).not.toHaveProperty('encryption');
    });
    // Another sub-tab starts without the filters of the previous one.
    await user.click(screen.getByRole('radio', { name: /Broadcast \(3\)/ }));
    await waitFor(() => {
      expect(router.state.location.search).toEqual({ tab: 'broadcast' });
    });
  });

  it('opens with the filters named in the URL', async () => {
    renderApp(`/sessions/${ID}/wifi?tab=broadcast&q=intel&sort=first_seen`);
    const filters = await screen.findByTestId('wifi-broadcast-filters');
    expect(within(filters).getByRole('searchbox')).toHaveValue('intel');
    expect(screen.getByRole('combobox', { name: 'Order' })).toHaveValue('first_seen');
    await waitFor(() => {
      expect(wifiApi.listWifiBroadcast).toHaveBeenLastCalledWith(ID, { q: 'intel' }, 'first_seen', expect.anything(), expect.anything(), null);
    });
  });

  it('ignores invalid filters in the URL', async () => {
    renderApp(`/sessions/${ID}/wifi?encryption=nope&sort=nope`);
    const filters = await screen.findByTestId('wifi-ap-filters');
    expect(within(filters).getByRole('radio', { name: 'All' })).toBeChecked();
    await waitFor(() => {
      expect(wifiApi.listWifiAccessPoints).toHaveBeenLastCalledWith(ID, { q: '' }, 'frames', expect.anything(), expect.anything(), null);
    });
  });

  it('names the counter of each sub-tab in its sort order', async () => {
    renderApp(`/sessions/${ID}/wifi?tab=probe-requests`);
    const order = await screen.findByRole('combobox', { name: 'Order' });
    expect(within(order).getByRole('option', { name: 'Most requests' })).toBeInTheDocument();
  });

  it('marks the counters as those of the whole session under a range', async () => {
    renderApp(`/sessions/${ID}/wifi?tab=broadcast&from_us=${T0}&to_us=${T0 + 59_999_999}`);
    const table = await screen.findByRole('table', { name: 'Broadcast and multicast senders' });
    const frames = within(table).getByRole('columnheader', { name: /Frames/ });
    expect(within(frames).getByText('Whole session')).toBeInTheDocument();
  });

  it('chooses the encryption in a list on narrow screens, with a note on the counters', async () => {
    setViewportWide(false);
    const user = setupUser();
    renderApp(`/sessions/${ID}/wifi?from_us=${T0}&to_us=${T0 + 59_999_999}`);
    const filters = await screen.findByTestId('wifi-ap-filters');
    await user.selectOptions(within(filters).getByRole('combobox', { name: 'Encryption' }), 'wep');
    await waitFor(() => {
      expect(wifiApi.listWifiAccessPoints).toHaveBeenLastCalledWith(ID, expect.objectContaining({ encryption: 'wep' }), expect.anything(), expect.anything(), expect.anything(), expect.anything());
    });
    expect(screen.getByText('In a time range, the counters are those of the whole session.')).toBeInTheDocument();
  });

  it('lists probe requests whose SSIDs read the same once decoded', async () => {
    renderApp(`/sessions/${ID}/wifi?tab=probe-requests`);
    const table = await screen.findByRole('table', { name: 'Probe requests' });
    await waitFor(() => expect(within(table).getAllByTitle('Cafe\uFFFD')).toHaveLength(2));
  });

  it('applies the time range to the counts and the list', async () => {
    const range = { fromUs: T0, toUs: T0 + 59_999_999 };
    renderApp(`/sessions/${ID}/wifi?from_us=${range.fromUs}&to_us=${range.toUs}`);
    await waitFor(() => {
      expect(wifiApi.getWifiCounts).toHaveBeenCalledWith(ID, expect.anything(), range);
    });
    await waitFor(() => {
      expect(wifiApi.listWifiAccessPoints).toHaveBeenCalledWith(ID, expect.anything(), expect.anything(), expect.anything(), expect.anything(), range);
    });
    await screen.findByRole('table', { name: 'Access points' });
    expect(screen.getAllByText('Whole session').length).toBeGreaterThanOrEqual(1);
  });

  it('says when the range is empty', async () => {
    vi.mocked(wifiApi.getWifiCounts).mockResolvedValue(counts({ access_points: 0, broadcast: 0, client_links: 0, probe_requests: 0 }));
    renderApp(`/sessions/${ID}/wifi?from_us=${T0}&to_us=${T0 + 1}`);
    expect(await screen.findByText('Nothing in the range')).toBeInTheDocument();
  });

  it('waits for a running import', async () => {
    vi.mocked(api.getSession).mockResolvedValue(session({ state: 'importing' }));
    renderApp(`/sessions/${ID}/wifi`);
    expect(await screen.findByText('Import in progress')).toBeInTheDocument();
    expect(wifiApi.getWifiCounts).not.toHaveBeenCalled();
  });
});

describe('Wi-Fi SSIDs', () => {
  it('marks bidi and invisible characters of an SSID instead of applying them', async () => {
    vi.mocked(wifiApi.listWifiAccessPoints).mockResolvedValue(page([ap({ ssid: 'Free\u202eWifi\u200b' })]));
    renderApp(`/sessions/${ID}/wifi`);
    const table = await screen.findByRole('table', { name: 'Access points' });
    const ssid = await within(table).findByTitle('Free[U+202E]Wifi[U+200B]');
    expect(within(ssid).getByRole('img', { name: 'Bidirectional control character U+202E' })).toBeInTheDocument();
  });
});
