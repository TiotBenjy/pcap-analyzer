import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { getDocumentStats, listDocuments } from './documents';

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

it('lists documents with the server-side filters', async () => {
  await listDocuments('S1', { category: 'archive', source: 'http', size: 'medium', mismatch: true, q: ' abc ', sort: 'size' }, { limit: 50 });
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
    `/api/v1/sessions/S1/objects?kind=document&limit=50&sort=size&order=desc&category=archive&source=http&min_size=${100 * 1024}&max_size=${1024 * 1024 - 1}&mismatch=true&q=abc`,
  );
});

it('leaves the unset filters out and applies the range', async () => {
  await listDocuments('S1', { mismatch: false, size: 'huge' }, {}, undefined, { fromUs: 1, toUs: 2 });
  expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
    `/api/v1/sessions/S1/objects?kind=document&sort=time&order=asc&min_size=${10 * 1024 * 1024}&from_us=1&to_us=2`,
  );
  await getDocumentStats('S1');
  expect(String(fetchMock.mock.calls[1]?.[0])).toBe('/api/v1/sessions/S1/objects/stats?kind=document');
});
