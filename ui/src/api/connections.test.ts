import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { CONVERSATION_PROTOCOLS, listConversations, protocolName } from './connections';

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

it('offers every protocol label of the analyzers, in their order', () => {
  // `as_str` of `netsift_analyze_core::classify`: the labels stored with the conversations.
  const source = readFileSync(resolve(process.cwd(), '../crates/netsift-analyze-core/src/classify.rs'), 'utf8');
  const body = /fn as_str\(self\)[^{]*\{([\s\S]*?)\n {4}\}/.exec(source)?.[1] ?? '';
  const labels = [...body.matchAll(/=> "([a-z0-9_]+)"/g)].map((m) => m[1]);
  // A non-IP frame makes no conversation between two addresses.
  expect(labels.filter((l) => l !== 'non_ip')).toEqual([...CONVERSATION_PROTOCOLS]);
});
