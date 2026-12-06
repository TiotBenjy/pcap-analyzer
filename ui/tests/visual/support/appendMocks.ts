import type { Page } from '@playwright/test';
import type { BrowseResponse } from '../../../src/api/types/BrowseResponse';
import type { ScanResponse } from '../../../src/api/types/ScanResponse';
import type { SessionSummary } from '../../../src/api/types/SessionSummary';

// `append-chunks`: the wizard that adds chunks to a session (ADR-040), refused because a chunk
// starts inside the session. The shots server is read-only: the server info, the sessions list,
// the folder browser, the scan and the append itself are mocked.

const SESSION_ID = '01JZZZZZZZZZZZZZZZZZZZZZZY';
export const APPEND_SESSION = 'office-ring-buffer';
const T0 = Date.UTC(2026, 10, 8, 12) * 1000;
const FOLDER = '/captures/office';
const CHUNK = 'ring_00046_20261110120000.pcapng';

export async function mockAppend(page: Page): Promise<void> {
  await page.route('**/api/v1/server-info', async (route) => {
    const res = await route.fetch();
    return route.fulfill({ response: res, json: { ...((await res.json()) as object), read_only: false } });
  });
  await page.route(
    (url) => url.pathname === '/api/v1/sessions',
    async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      const res = await route.fetch();
      const body = (await res.json()) as { items: SessionSummary[] };
      const ready: SessionSummary = {
        id: SESSION_ID,
        name: APPEND_SESSION,
        sources: [FOLDER],
        created_us: T0,
        state: 'ready',
        state_detail: null,
        first_ts_us: T0,
        last_ts_us: T0 + 2 * 86_400_000_000,
        source_bytes: 45 * 512 * 1024 * 1024,
        packets: 23_600_000,
        chunk_count: 45,
        anomaly_count: 0,
      };
      return route.fulfill({ response: res, json: { ...body, items: [ready, ...body.items] } });
    },
  );
  const listing: BrowseResponse = {
    path: FOLDER,
    parent: '/captures',
    roots: ['/captures'],
    entries: [
      { name: 'ring_00045_20261110110000.pcapng', is_dir: false, size: 512 * 1024 * 1024 },
      { name: CHUNK, is_dir: false, size: 512 * 1024 * 1024 },
    ],
  };
  await page.route('**/api/v1/fs/browse*', (route) => route.fulfill({ json: listing }));
  const scan: ScanResponse = {
    path: FOLDER,
    groups: [
      {
        id: 0,
        pattern: 'dumpcap',
        prefix: 'ring',
        file_count: 46,
        total_bytes: 46 * 512 * 1024 * 1024,
        first_ts_us: T0,
        last_ts_us: T0 + 2 * 86_400_000_000 - 3_600_000_000,
        anomalies: [],
      },
    ],
    skipped: [],
    truncated: false,
  };
  await page.route('**/api/v1/sessions/import/scan', (route) => route.fulfill({ json: scan }));
  await page.route(`**/api/v1/sessions/${SESSION_ID}/append`, (route) =>
    route.fulfill({
      status: 409,
      contentType: 'application/problem+json',
      json: {
        type: 'urn:netsift:problem:append-overlap',
        title: 'A chunk starts before the end of the session',
        status: 409,
        detail: CHUNK,
      },
    }),
  );
}
