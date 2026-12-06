import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as mqttApi from '../../api/mqtt';
import * as snApi from '../../api/mqttSn';
import * as api from '../../api/sessions';
import type { Endpoint } from '../../api/types/Endpoint';
import type { MqttSnMessageInfo } from '../../api/types/MqttSnMessageInfo';
import type { MqttSnSessionDetail } from '../../api/types/MqttSnSessionDetail';
import type { MqttSnSessionInfo } from '../../api/types/MqttSnSessionInfo';
import type { MqttSnStats } from '../../api/types/MqttSnStats';
import type { MqttStats } from '../../api/types/MqttStats';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/mqtt', async (importOriginal) => {
  const actual = await importOriginal<typeof mqttApi>();
  return { ...actual, getMqttStats: vi.fn(), getMqttSignals: vi.fn(), listMqttConnections: vi.fn(), listMqttMessages: vi.fn() };
});
vi.mock('../../api/mqttSn', async (importOriginal) => {
  const actual = await importOriginal<typeof snApi>();
  return {
    ...actual,
    getMqttSnStats: vi.fn(),
    getMqttSnSignals: vi.fn(),
    listMqttSnSessions: vi.fn(),
    getMqttSnSession: vi.fn(),
    listMqttSnTranscript: vi.fn(),
    listMqttSnClients: vi.fn(),
    listMqttSnGateways: vi.fn(),
    listMqttSnDiscovery: vi.fn(),
    listMqttSnTopics: vi.fn(),
    listMqttSnMessages: vi.fn(),
  };
});

const ID = '01JC0FFEE0000000000000000B';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;

function endpoint(ip: string, category: Endpoint['category'] = 'private'): Endpoint {
  return { ip, names: [], category, country: null };
}

function mqttStats(connections: number): MqttStats {
  return {
    connections,
    tcp: connections,
    ws: 0,
    v31: 0,
    v311: connections,
    v5: 0,
    unknown_version: 0,
    clients: connections,
    brokers: connections,
    public_brokers: 0,
    accepted: connections,
    rejected: 0,
    no_answer: 0,
    anonymous_accepted: 0,
    with_password: 0,
    publish_c2s: 0,
    publish_s2c: 0,
    payload_bytes: 0,
    subscriptions: 0,
    topics: 0,
    unfollowed: 0,
    connack_codes: [],
    signals: [],
    encrypted: 0,
  };
}

function snStats(): MqttSnStats {
  return {
    sessions: 12,
    connected: 9,
    partial: 2,
    connectionless: 1,
    clients: 8,
    forwarded_clients: 2,
    gateways: 3,
    gateways_announced: 2,
    public_gateways: 1,
    asleep: 1,
    sleeps: 4,
    wakeups: 3,
    publish_c2g: 20,
    publish_g2c: 9,
    qos_m1: 4,
    payload_bytes: 512,
    registered: 7,
    topics: 9,
    unresolved: 2,
    rejections: 3,
    advertise: 2,
    searchgw: 1,
    gwinfo: 2,
    unfollowed: 0,
    signals: [{ kind: 'connectionless', count: 1 }],
  };
}

function info(overrides: Partial<MqttSnSessionInfo> = {}): MqttSnSessionInfo {
  return {
    id: 63,
    first_ts_us: T0,
    last_ts_us: T0 + 601_000_000,
    client: endpoint('192.168.1.70'),
    client_port: 49_158,
    gateway: endpoint('192.168.1.50'),
    gateway_port: 1884,
    node_id: null,
    kind: 'connected',
    client_id: 'sensor-node-17',
    clean_session: true,
    keep_alive: 60,
    connack_code: 0,
    last_state: 'asleep',
    end: 'reconnect',
    end_ts_us: T0 + 601_000_000,
    expires_ts_us: T0 + 1_051_000_000,
    sleeps: 2,
    wakeups: 2,
    port_changes: 0,
    flows: 3,
    publish_c2g: 4,
    publish_g2c: 4,
    qos_m1: 0,
    payload_bytes_c2g: 36,
    payload_bytes_g2c: 15,
    registered: 5,
    unresolved: 0,
    subscribe_count: 2,
    rejections: 0,
    pings: 4,
    stored_messages: 27,
    messages_truncated: false,
    malformed: 0,
    protocol_errors: 0,
    signals: [],
    client_key: 'id:sensor-node-17',
    ...overrides,
  };
}

function message(overrides: Partial<MqttSnMessageInfo> = {}): MqttSnMessageInfo {
  return {
    id: 1,
    session_id: 63,
    seq: 8,
    ts_us: T0 + 300_000,
    dir: 'client',
    msg_type: 'publish',
    code: 12,
    qos: 1,
    retain: false,
    dup: false,
    topic_type: 'normal',
    topic_id: 1,
    topic: 'plant/line1/temperature',
    topic_source: 'client',
    msg_id: 3,
    return_code: null,
    duration: null,
    client_id: null,
    size: 17,
    payload: { len: 10, excerpt_len: 10, truncated: false, hex: '7b2274223a32312e377d', text: '{"t":21.7}' },
    ack_state: 'acked',
    ack_code: 0,
    ack_delay_us: 30_500,
    buffered: false,
    malformed: false,
    peer: null,
    ...overrides,
  };
}

function detail(): MqttSnSessionDetail {
  return {
    session: info(),
    connack_ts_us: T0 + 150_000,
    will: {
      topic: 'plant/sensors/17/status',
      qos: 1,
      retain: true,
      payload: { len: 7, excerpt_len: 7, truncated: false, hex: '6f66666c696e65', text: 'offline' },
      updates: 0,
    },
    sleep_max_s: 300,
    last_sleep_s: 300,
    last_ping_ts_us: T0 + 900_000,
    datagrams_c2g: 23,
    datagrams_g2c: 23,
    bytes_c2g: 300,
    bytes_g2c: 200,
    state_dropped: 0,
    inherited_from: null,
    inherited_topics: 0,
    cycles: [{ start_ts_us: T0 + 1_000_000, duration_s: 300, wake_ts_us: T0 + 301_000_000, delivered: 2 }],
    registry: [
      { topic_id: 1, topic: 'plant/line1/temperature', source: 'client', ts_us: T0 + 200_000, return_code: 0 },
      { topic_id: 11, topic: 'plant/cmd/17/setpoint', source: 'gateway', ts_us: T0 + 301_100_000, return_code: 0 },
    ],
    unknown_ids: [3],
    subscriptions: [
      {
        ts_us: T0 + 400_000,
        topic_type: 'predefined',
        filter: null,
        topic_id: 20,
        qos: 0,
        granted_qos: 0,
        granted_topic_id: 20,
        return_code: 0,
        wildcard: false,
        unsubscribed_ts_us: null,
      },
    ],
    topics: [],
  };
}

beforeEach(() => {
  setViewportWide(true);
  window.location.hash = '';
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  vi.mocked(mqttApi.getMqttStats).mockResolvedValue(mqttStats(0));
  vi.mocked(mqttApi.getMqttSignals).mockResolvedValue([]);
  vi.mocked(mqttApi.listMqttConnections).mockResolvedValue(page([]));
  vi.mocked(mqttApi.listMqttMessages).mockResolvedValue(page([]));
  vi.mocked(snApi.getMqttSnStats).mockResolvedValue(snStats());
  vi.mocked(snApi.getMqttSnSignals).mockResolvedValue([
    {
      kind: 'connectionless',
      count: 1,
      items: [{ client: null, gateway: endpoint('82.165.30.13', 'public'), gateway_port: 1883, gw_id: null, filter: null, sessions: 1 }],
    },
  ]);
  vi.mocked(snApi.listMqttSnSessions).mockResolvedValue(
    page([
      info(),
      info({ id: 28, client_id: null, kind: 'connectionless', connack_code: null, client: endpoint('192.168.1.73'), gateway: endpoint('82.165.30.13', 'public'), end: 'timeout', sleeps: 0 }),
    ]),
  );
  vi.mocked(snApi.getMqttSnSession).mockResolvedValue(detail());
  vi.mocked(snApi.listMqttSnTranscript).mockResolvedValue(
    page([
      message({ id: 1, seq: 0, msg_type: 'connect', code: 4, qos: null, topic_type: null, topic_id: null, topic: null, topic_source: null, msg_id: null, payload: null, ack_state: null, ack_code: null, ack_delay_us: null, duration: 60, client_id: 'sensor-node-17' }),
      message({ id: 2 }),
      message({ id: 3, seq: 9, topic: null, topic_id: 3, topic_source: 'unresolved', qos: 0, msg_id: 0, ack_state: 'none' }),
      message({ id: 4, seq: 10, dir: 'gateway', topic_type: 'predefined', topic_id: 20, topic: null, topic_source: 'predefined', qos: 0, msg_id: 0, ack_state: 'none', buffered: true }),
      message({ id: 5, seq: 11, msg_type: 'disconnect', code: 0x18, qos: null, topic_type: null, topic_id: null, topic: null, topic_source: null, msg_id: null, payload: null, ack_state: null, ack_code: null, ack_delay_us: null, duration: 300 }),
    ]),
  );
  vi.mocked(snApi.listMqttSnTopics).mockResolvedValue(
    page([
      { topic_type: 'normal', topic: 'plant/line1/temperature', topic_id: null, messages_c2g: 4, messages_g2c: 0, qos_m1: 0, sessions: 2, clients: 1, payload_bytes: 40, last_ts_us: T0, in_mqtt_tree: true },
      { topic_type: 'predefined', topic: null, topic_id: 20, messages_c2g: 0, messages_g2c: 1, qos_m1: 0, sessions: 1, clients: 1, payload_bytes: 4, last_ts_us: T0, in_mqtt_tree: false },
      { topic_type: 'normal', topic: null, topic_id: 3, messages_c2g: 1, messages_g2c: 0, qos_m1: 0, sessions: 1, clients: 1, payload_bytes: 10, last_ts_us: T0, in_mqtt_tree: false },
    ]),
  );
  vi.mocked(snApi.listMqttSnMessages).mockResolvedValue(page([message({ peer: { client_id: 'sensor-node-17', client: endpoint('192.168.1.70'), node_id: null, gateway: endpoint('192.168.1.50'), gateway_port: 1884, client_key: 'id:sensor-node-17' } })]));
});

describe('MQTT-SN sub-tab', () => {
  it('opens on MQTT-SN without MQTT connection, with its card and signals', async () => {
    renderApp(`/sessions/${ID}/mqtt`);
    const summary = await screen.findByTestId('mqtt-summary');
    expect(within(summary).getByText('MQTT-SN')).toBeInTheDocument();
    expect(within(summary).getByText('3 gateways, 1 asleep')).toBeInTheDocument();
    const sn = await screen.findByTestId('mqtt-sn');
    expect(within(sn).getByText('MQTT-SN 1.2 has no authentication.')).toBeInTheDocument();
    expect(within(sn).getByText('1 without connection')).toBeInTheDocument();
    const signals = await screen.findByTestId('mqtt-signals');
    expect(within(signals).getByText('MQTT-SN: Publishing without connection')).toBeInTheDocument();
    const list = await screen.findByRole('list', { name: 'MQTT-SN sessions' });
    expect(within(list).getByText('sensor-node-17')).toBeInTheDocument();
    expect(within(list).getByText('Without connection')).toBeInTheDocument();
  });

  it('expands a sleeping sensor: sleep cycles, registered topics, transcript', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/mqtt`);
    const list = await screen.findByRole('list', { name: 'MQTT-SN sessions' });
    await user.click(within(list).getAllByRole('button', { expanded: false })[0] as HTMLElement);
    const cycles = await screen.findByTestId('mqtt-sn-cycles');
    expect(cycles.textContent).toContain('for 300 s');
    expect(cycles.textContent).toContain('2 messages delivered');
    const registry = screen.getByTestId('mqtt-sn-registry');
    expect(within(registry).getByText('plant/cmd/17/setpoint')).toBeInTheDocument();
    expect(within(registry).getByText('Gateway')).toBeInTheDocument();
    expect(screen.getByText('id 3: unknown, registered before the capture')).toBeInTheDocument();
    expect(screen.getAllByText('predefined 20').length).toBeGreaterThan(0);
    const transcript = await screen.findByTestId('mqtt-sn-transcript');
    expect(transcript.textContent).toContain('PUBACK');
    expect(transcript.textContent).toContain('unknown topic (id 3)');
    expect(transcript.textContent).toContain('predefined 20');
    expect(transcript.textContent).toContain('delivered at wake-up');
    expect(transcript.textContent).toContain('sleep 300 s');
    expect(screen.getByText('offline')).toBeInTheDocument();
  });

  it('filters the sessions from an MQTT-SN signal and shows the topics in the URL section', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/mqtt`);
    const signals = await screen.findByTestId('mqtt-signals');
    await user.click(within(signals).getByRole('button', { name: 'Show the MQTT-SN sessions: MQTT-SN: Publishing without connection' }));
    await waitFor(() => {
      expect(snApi.listMqttSnSessions).toHaveBeenLastCalledWith(ID, expect.objectContaining({ signal: 'connectionless' }), expect.anything(), null);
    });
    expect(screen.getByRole('button', { name: 'Remove the filter Signal: Publishing without connection' })).toBeInTheDocument();
  });

  it('lists unresolved and predefined topics and opens their messages', async () => {
    const user = setupUser();
    window.location.hash = `#/sessions/${ID}/mqtt?tab=sn&sn=topics`;
    renderApp(`/sessions/${ID}/mqtt?tab=sn&sn=topics`);
    const table = await screen.findByRole('table', { name: 'MQTT-SN topics' });
    expect(within(table).getByText('predefined 20')).toBeInTheDocument();
    expect(within(table).getByText('id 3 unresolved')).toBeInTheDocument();
    expect(within(table).getByText('Show in MQTT')).toBeInTheDocument();
    await user.click(within(table).getByText('predefined 20'));
    await waitFor(() => {
      expect(snApi.listMqttSnMessages).toHaveBeenLastCalledWith(
        ID,
        expect.objectContaining({ topicType: 'predefined', topicId: 20 }),
        expect.anything(),
        null,
      );
    });
  });

  it('keeps the MQTT tabs when MQTT-SN cannot be read', async () => {
    vi.mocked(mqttApi.getMqttStats).mockResolvedValue(mqttStats(2));
    vi.mocked(snApi.getMqttSnStats).mockRejectedValue(new Error('boom'));
    vi.mocked(snApi.getMqttSnSignals).mockRejectedValue(new Error('boom'));
    renderApp(`/sessions/${ID}/mqtt`);
    const summary = await screen.findByTestId('mqtt-summary');
    expect(within(summary).queryByText('MQTT-SN')).not.toBeInTheDocument();
    expect(screen.queryByTestId('mqtt-sn')).not.toBeInTheDocument();
  });

  it('falls back on the connections for ?tab=sn without MQTT-SN', async () => {
    vi.mocked(mqttApi.getMqttStats).mockResolvedValue(mqttStats(2));
    vi.mocked(snApi.getMqttSnStats).mockResolvedValue({ ...snStats(), sessions: 0, advertise: 0, searchgw: 0, gwinfo: 0 });
    window.location.hash = `#/sessions/${ID}/mqtt?tab=sn`;
    renderApp(`/sessions/${ID}/mqtt?tab=sn`);
    await screen.findByTestId('mqtt-summary');
    await waitFor(() => {
      expect(mqttApi.listMqttConnections).toHaveBeenCalled();
    });
    expect(screen.queryByTestId('mqtt-sn')).not.toBeInTheDocument();
  });

  it('shows a whole-session mention under a time range', async () => {
    window.location.hash = `#/sessions/${ID}/mqtt?tab=sn&from_us=${T0}&to_us=${T0 + 10_000_000}`;
    renderApp(`/sessions/${ID}/mqtt?tab=sn&from_us=${T0}&to_us=${T0 + 10_000_000}`);
    await screen.findByRole('list', { name: 'MQTT-SN sessions' });
    expect(screen.getAllByText(/whole session/i).length).toBeGreaterThan(0);
  });
});
