import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { listConversations, protocolName } from './connections';

const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  vi.stubGlobal('fetch', fetchMock);
  fetchMock.mockImplementation(() =>
    Promise.resolve(
      new Response(JSON.stringify({ items: [], next_cursor: null, total_estimate: 0 }), {
        headers: { 'Content-Type': 'application/json' },
      }),
    ),
  );
});

afterEach(() => {
  fetchMock.mockReset();
  vi.unstubAllGlobals();
});

const url = () => String(fetchMock.mock.calls[0]?.[0]);

it('lists the conversations by bytes without sort parameters', async () => {
  await listConversations('S1', { from: ' ', to: '' }, null);
  expect(url()).toBe('/api/v1/sessions/S1/connections?limit=100');
});

it('sends the protocol, the categories and the order', async () => {
  await listConversations('S1', { from: ' 10.0 ', protocol: 'mqtt_sn', categories: ['private', 'cgnat'], sort: 'first' }, 'c1');
  expect(url()).toBe(
    '/api/v1/sessions/S1/connections?limit=100&cursor=c1&from=10.0&protocol=mqtt_sn&category=private%2Ccgnat&sort=first_ts&order=asc',
  );
});

it('names the protocols for the filter', () => {
  expect(protocolName('ibm_mq')).toBe('IBM MQ');
  expect(protocolName('mqtt_sn')).toBe('MQTT-SN');
  expect(protocolName('dns')).toBe('DNS');
});
