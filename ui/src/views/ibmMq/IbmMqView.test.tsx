import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as mqApi from '../../api/ibmMq';
import * as overviewApi from '../../api/overview';
import * as api from '../../api/sessions';
import * as tlsApi from '../../api/tls';
import type { Endpoint } from '../../api/types/Endpoint';
import type { IbmMqStats } from '../../api/types/IbmMqStats';
import type { MqConnectionDetail } from '../../api/types/MqConnectionDetail';
import type { MqConnectionInfo } from '../../api/types/MqConnectionInfo';
import type { MqOperationInfo } from '../../api/types/MqOperationInfo';
import type { MqTlsSessionInfo } from '../../api/types/MqTlsSessionInfo';
import type { OverviewSummary } from '../../api/types/OverviewSummary';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/tls', async (importOriginal) => ({
  ...(await importOriginal<typeof tlsApi>()),
  getTlsSession: vi.fn(),
}));
vi.mock('../../api/overview', async (importOriginal) => {
  const actual = await importOriginal<typeof overviewApi>();
  return { ...actual, getOverviewSummary: vi.fn() };
});
vi.mock('../../api/ibmMq', async (importOriginal) => {
  const actual = await importOriginal<typeof mqApi>();
  return {
    ...actual,
    getIbmMqStats: vi.fn(),
    getIbmMqSignals: vi.fn(),
    listIbmMqConnections: vi.fn(),
    getIbmMqConnection: vi.fn(),
    listIbmMqOperations: vi.fn(),
    listIbmMqQueueManagers: vi.fn(),
    listIbmMqQueues: vi.fn(),
    listIbmMqMessages: vi.fn(),
    listIbmMqTls: vi.fn(),
  };
});

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 11, 1, 9, 30, 0) * 1000;
const SECRET = 'mq-fixture';

function endpoint(ip: string, category: Endpoint['category'] = 'private'): Endpoint {
  return { ip, names: [], category, country: null };
}

function stats(): IbmMqStats {
  return {
    connections: 3,
    client_connections: 2,
    message_connections: 1,
    queue_managers: 2,
    channels: 3,
    clients: 2,
    queues: 2,
    messages_put: 3,
    messages_get: 1,
    messages_transmit: 2,
    message_bytes: 2048,
    accepted: 2,
    rejected: 1,
    no_answer: 0,
    unfollowed: 0,
    encrypted: 1,
    reasons: [{ rc: 2035, name: 'NOT_AUTHORIZED', count: 1 }],
    signals: [{ kind: 'cleartext-password', connections: 1 }],
    object_qmgrs: ['QM1', 'QM2'],
  };
}

function info(overrides: Partial<MqConnectionInfo> = {}): MqConnectionInfo {
  return {
    flow_id: 7,
    first_ts_us: T0,
    last_ts_us: T0 + 4_000_000,
    client: endpoint('192.168.1.70'),
    client_port: 49_152,
    server: endpoint('192.168.1.45'),
    server_port: 1414,
    kind: 'client',
    by_initial_data: false,
    partial: false,
    channel: 'APP1.SVRCONN',
    qmgr: 'QM1',
    user: 'appuser',
    has_password: true,
    appl_name: 'orders-service',
    login: 'accepted',
    conn_rc: 0,
    conn_rc_name: 'NONE',
    puts: 2,
    gets: 1,
    put_bytes: 40,
    get_bytes: 32,
    calls: 10,
    failed_calls: 1,
    end: 'disc',
    signals: ['cleartext-password'],
    ...overrides,
  };
}

const MESSAGE: MqOperationInfo = {
  id: 3,
  flow_id: 7,
  seq: 2,
  conversation: 1,
  ts_us: T0 + 1_000_000,
  reply_ts_us: T0 + 1_001_000,
  call: 134,
  call_name: 'MQPUT',
  hobj: 1,
  object_name: 'ORDERS.IN',
  object_qmgr: 'QM1',
  object_type_name: 'Q',
  object_source: 'handle',
  alt_user: null,
  cc: 0,
  rc: 0,
  rc_name: 'NONE',
  options: 68,
  message: {
    dir: 'put',
    data: {
      len: 40,
      excerpt_len: 40,
      truncated: false,
      hex: '3c7363726970743e',
      text: '<script>alert(1)</script> \\u{202e}',
    },
    len_known: true,
    seen: 40,
    format: 'MQSTR',
    msg_type: 8,
    persistence: 1,
    priority: 4,
    expiry: -1,
    ccsid: 1208,
    encoding: 546,
    msg_id: '414d5120514d31',
    correl_id: '000000',
    reply_to_q: null,
    reply_to_qmgr: null,
    user: 'appuser',
    put_appl_name: 'orders-service',
    put_appl_type_name: 'JAVA',
    put_datetime: '2026-12-01 09:30:00.00',
    remote_q: null,
    remote_qmgr: null,
  },
  peer: null,
};

function operation(overrides: Partial<MqOperationInfo>): MqOperationInfo {
  return { ...MESSAGE, message: null, ...overrides };
}

function detail(): MqConnectionDetail {
  return {
    connection: info(),
    qmgr_requested: 'QM1',
    qmgr_answered: 'QM1',
    fap_level: 13,
    client_product: 'MQMM09040000',
    client_version: '9.4.0.0',
    server_product: 'MQMM09040000',
    server_version: '9.4.0.0',
    max_trans_size: 32_748,
    max_msg_size: 4_194_304,
    heartbeat: 300,
    sharecnv: 10,
    negotiation_error: null,
    byte_order: 'little',
    encoding: 546,
    ccsid: 819,
    user_id: 'appuser',
    long_user_id: 'appuser',
    password: SECRET,
    password_len: 10,
    appl_type: 28,
    appl_type_name: 'JAVA',
    platform: 'java',
    csp_auth_type: 1,
    conn_ts_us: T0 + 100_000,
    conn_cc: 0,
    conversations: 1,
    other_segments: [{ segment_type: 9, count: 2 }],
    bytes_c2s: 2000,
    bytes_s2c: 3000,
    stored_operations: 3,
    operations_truncated: false,
    malformed: 0,
    gaps: 0,
    objects: [
      {
        name: 'ORDERS.IN',
        qmgr: 'QM1',
        object_type: 1,
        opens: 1,
        puts: 2,
        gets: 0,
        put_bytes: 40,
        get_bytes: 0,
        failures: 0,
      },
    ],
    alt_users: [],
  };
}

function summary(): OverviewSummary {
  return {
    modules: [
      { id: 'ibmMq', count: 4, scope: null },
      { id: 'mqtt', count: 3, scope: null },
    ],
    range: null,
  } as unknown as OverviewSummary;
}

beforeEach(() => {
  setViewportWide(true);
  window.location.hash = '';
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  vi.mocked(overviewApi.getOverviewSummary).mockResolvedValue(summary());
  vi.mocked(mqApi.getIbmMqStats).mockResolvedValue(stats());
  vi.mocked(mqApi.getIbmMqSignals).mockResolvedValue([
    {
      kind: 'cleartext-password',
      connections: 1,
      items: [
        {
          client: null,
          server: endpoint('192.168.1.45'),
          server_port: 1414,
          qmgr: 'QM1',
          channel: 'APP1.SVRCONN',
          user: 'appuser',
          connections: 1,
        },
      ],
    },
  ]);
  vi.mocked(mqApi.listIbmMqConnections).mockResolvedValue(
    page([
      info(),
      info({
        flow_id: 9,
        kind: 'message',
        channel: 'QM1.TO.QM2',
        user: null,
        appl_name: null,
        login: null,
        conn_rc: null,
        conn_rc_name: null,
        signals: [],
      }),
      info({
        flow_id: 11,
        channel: 'SYSTEM.DEF.SVRCONN',
        user: 'guest',
        login: 'rejected',
        conn_rc: 2035,
        conn_rc_name: 'NOT_AUTHORIZED',
      }),
    ]),
  );
  vi.mocked(mqApi.getIbmMqConnection).mockResolvedValue(detail());
  vi.mocked(mqApi.listIbmMqOperations).mockResolvedValue(
    page([
      operation({
        id: 1,
        seq: 0,
        call: 129,
        call_name: 'MQCONN',
        object_name: null,
        object_source: null,
      }),
      MESSAGE,
      operation({
        id: 4,
        seq: 3,
        call: 133,
        call_name: 'MQGET',
        cc: 2,
        rc: 2033,
        rc_name: 'NO_MSG_AVAILABLE',
      }),
    ]),
  );
  vi.mocked(mqApi.listIbmMqQueues).mockResolvedValue(
    page([
      {
        qmgr: 'QM1',
        name: 'ORDERS.IN',
        object_type: 1,
        connections: 2,
        applications: ['orders-service'],
        opens: 2,
        puts: 4,
        gets: 0,
        put_bytes: 80,
        get_bytes: 0,
        failures: 0,
        formats: [{ format: 'MQSTR', count: 4 }],
        first_ts_us: T0,
        last_ts_us: T0 + 1_000_000,
      },
    ]),
  );
  vi.mocked(mqApi.listIbmMqMessages).mockResolvedValue(
    page([
      {
        ...MESSAGE,
        peer: {
          client: endpoint('192.168.1.70'),
          server: endpoint('192.168.1.45'),
          server_port: 1414,
          channel: 'APP1.SVRCONN',
          appl_name: 'orders-service',
        },
      },
    ]),
  );
  vi.mocked(mqApi.listIbmMqQueueManagers).mockResolvedValue(page([]));
  vi.mocked(mqApi.listIbmMqTls).mockResolvedValue(page([]));
});

describe('IBM MQ view', () => {
  it('shows the figures, the signals and the connections with their result', async () => {
    renderApp(`/sessions/${ID}/ibm-mq`);
    const summaryBand = await screen.findByTestId('ibm-mq-summary');
    expect(within(summaryBand).getByText('applications 2, message channels 1')).toBeInTheDocument();
    expect(screen.getByText(/partial decoding of an unpublished protocol/)).toBeInTheDocument();
    const signals = await screen.findByTestId('ibm-mq-signals');
    expect(within(signals).getByText('Channel password in clear text')).toBeInTheDocument();
    const list = await screen.findByRole('list', {
      name: 'IBM MQ connections',
    });
    expect(within(list).getByText('QM1.TO.QM2')).toBeInTheDocument();
    expect(within(list).getByText('Message channel')).toBeInTheDocument();
    expect(within(list).getByText('Refused')).toBeInTheDocument();
    expect(within(list).getByText('NOT_AUTHORIZED')).toBeInTheDocument();
    expect(mqApi.getIbmMqConnection).not.toHaveBeenCalled();
    expect(screen.queryByTestId('ibm-mq-unfollowed')).not.toBeInTheDocument();
    // The session also holds MQTT: discreet link.
    expect(await screen.findByTestId('ibm-mq-see-mqtt')).toHaveTextContent('See also MQTT');
  });

  it('opens a tab from the URL and lists its counters', async () => {
    window.location.hash = `#/sessions/${ID}/ibm-mq?tab=queues`;
    renderApp(`/sessions/${ID}/ibm-mq?tab=queues`);
    const table = await screen.findByRole('table', {
      name: 'IBM MQ queues and objects',
    });
    expect(within(table).getByText('MQSTR')).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: 'Messages 6' })).toBeInTheDocument();
  });

  it('expands a connection: password masked then shown, transcript, Text and Hex', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/ibm-mq`);
    const list = await screen.findByRole('list', {
      name: 'IBM MQ connections',
    });
    await user.click(
      within(list).getAllByRole('button', {
        expanded: false,
      })[0] as HTMLElement,
    );
    const transcript = await screen.findByTestId('ibm-mq-transcript');
    expect(mqApi.getIbmMqConnection).toHaveBeenCalledWith(ID, 7, expect.anything());
    expect(document.body.textContent).not.toContain(SECRET);
    expect(screen.getAllByText('9.4.0.0, announced').length).toBe(2);
    expect(screen.getByText('Java, deduced')).toBeInTheDocument();
    expect(screen.getByText('user and password, protected, not extracted')).toBeInTheDocument();
    expect(screen.getByText('2 undocumented segments')).toBeInTheDocument();
    expect(transcript.textContent).toContain('MQCONN');
    expect(transcript.textContent).toContain('ORDERS.IN');
    expect(transcript.textContent).toContain('NO_MSG_AVAILABLE (2033)');
    await user.click(
      within(transcript).getByRole('button', {
        name: 'Message of the operation 2',
      }),
    );
    const excerpt = await within(transcript).findByTestId('ibm-mq-excerpt');
    expect(excerpt.textContent).toContain('<script>alert(1)</script>');
    expect(excerpt.querySelector('script')).toBeNull();
    await user.click(within(transcript).getByRole('radio', { name: 'Hex' }));
    expect(within(transcript).getByTestId('ibm-mq-excerpt').textContent).toContain('3c 73 63 72');
    await user.click(screen.getByRole('button', { name: 'Show Password' }));
    expect(document.body.textContent).toContain(SECRET);
  });

  it('filters the connections from a signal and removes the chip', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/ibm-mq`);
    const signals = await screen.findByTestId('ibm-mq-signals');
    await user.click(
      within(signals).getByRole('button', {
        name: 'Show the connections: Channel password in clear text',
      }),
    );
    await waitFor(() => {
      expect(mqApi.listIbmMqConnections).toHaveBeenLastCalledWith(
        ID,
        expect.objectContaining({ signal: 'cleartext-password' }),
        expect.anything(),
        null,
      );
    });
    await user.click(
      screen.getByRole('button', {
        name: 'Remove the filter Signal: Channel password in clear text',
      }),
    );
    await waitFor(() => {
      expect(mqApi.listIbmMqConnections).toHaveBeenLastCalledWith(
        ID,
        expect.not.objectContaining({ signal: 'cleartext-password' }),
        expect.anything(),
        null,
      );
    });
  });

  it('opens the messages of a queue and shows a message', async () => {
    const user = setupUser();
    window.location.hash = `#/sessions/${ID}/ibm-mq?tab=queues`;
    renderApp(`/sessions/${ID}/ibm-mq?tab=queues`);
    const table = await screen.findByRole('table', {
      name: 'IBM MQ queues and objects',
    });
    await user.click(within(table).getByText('ORDERS.IN'));
    const messages = await screen.findByRole('list', {
      name: 'IBM MQ messages',
    });
    expect(mqApi.listIbmMqMessages).toHaveBeenLastCalledWith(
      ID,
      expect.objectContaining({ queue: 'ORDERS.IN', qmgr: 'QM1' }),
      expect.anything(),
      null,
    );
    expect(
      screen.getByRole('button', {
        name: 'Remove the filter Queue: ORDERS.IN (QM1)',
      }),
    ).toBeInTheDocument();
    await user.click(
      within(messages).getAllByRole('button', {
        expanded: false,
      })[0] as HTMLElement,
    );
    expect(await screen.findByText('2026-12-01 09:30:00.00 GMT')).toBeInTheDocument();
    expect(screen.getByText('datagram')).toBeInTheDocument();
  });

  it('shows a whole-session mention under a time range', async () => {
    renderApp(`/sessions/${ID}/ibm-mq?from_us=${T0}&to_us=${T0 + 10_000_000}`);
    await screen.findByRole('list', { name: 'IBM MQ connections' });
    expect(screen.getAllByText(/whole session/i).length).toBeGreaterThan(0);
  });

  it('notes the connections not analyzed during the import', async () => {
    vi.mocked(mqApi.getIbmMqStats).mockResolvedValue({
      ...stats(),
      unfollowed: 1240,
    });
    renderApp(`/sessions/${ID}/ibm-mq`);
    const note = await screen.findByTestId('ibm-mq-unfollowed');
    expect(note.textContent).toBe('At least 1,240 IBM MQ connections not analyzed (connection or memory bound reached during the import)');
  });

  it('lists the TLS sessions with their JA4 in a tooltip, never a button inside the row', async () => {
    const user = setupUser();
    const tls: MqTlsSessionInfo = {
      id: '51',
      flow_id: '51',
      ts_us: T0 + 3_000_000,
      client: endpoint('10.0.0.5'),
      client_ip: '10.0.0.5',
      client_port: 50_001,
      server: endpoint('10.0.0.1'),
      server_ip: '10.0.0.1',
      server_port: 1414,
      sni: 'app12e-svrconn.chl.mq.ibm.com',
      channel: 'APP1.SVRCONN',
      reason: 'port',
      offered_version: 772,
      version: 772,
      cipher_suite: 4865,
      cipher_name: 'TLS_AES_128_GCM_SHA256',
      cipher_weak: null,
      alpn_offered: [],
      alpn: null,
      ja3: null,
      ja3_hash: null,
      ja4: 't13d0812h2_8daaf6152771_02713d6af862',
      resumed: false,
      outcome: 'complete',
      alert: null,
      cert_status: 'encrypted',
      cert_count: 0,
      leaf_sha256: null,
      leaf_subject_cn: null,
      cert_issues: [],
    };
    vi.mocked(mqApi.listIbmMqTls).mockResolvedValue(page([tls]));
    vi.mocked(tlsApi.getTlsSession).mockRejectedValue(new Error('not loaded in this test'));
    window.location.hash = `#/sessions/${ID}/ibm-mq?tab=tls`;
    renderApp(`/sessions/${ID}/ibm-mq?tab=tls`);
    const list = await screen.findByRole('list', { name: 'TLS sessions of IBM MQ' });
    expect(within(list).getByText('APP1.SVRCONN')).toBeInTheDocument();
    expect(within(list).getByTitle('t13d0812h2_8daaf6152771_02713d6af862')).toBeInTheDocument();
    const row = within(list).getByRole('button', { expanded: false });
    expect(row.querySelector('button')).toBeNull();
    await user.click(row);
    expect(within(list).getByRole('button', { expanded: true })).toBeInTheDocument();
  });
});
