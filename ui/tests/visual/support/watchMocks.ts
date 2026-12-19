import type { Page } from '@playwright/test';
import type { SessionSummary } from '../../../src/api/types/SessionSummary';
import type { WatchInfo } from '../../../src/api/types/WatchInfo';

// `captures-watch`: folder watches (ADR-041), one active, one finishing, one stopped on a refused
// chunk, one finished with a file left out (ADR-054) and one stopped by the user. The shots server
// is read-only and has no watch: the sessions list is mocked.

const T0 = Date.UTC(2026, 10, 8, 12) * 1000;
export const WATCHED_SESSION = 'branch-office-live-capture-of-the-uplink';
export const FAILED_WATCH_SESSION = 'dmz-tap';
export const FINISHED_WATCH_SESSION = 'lab-ring';
export const FINISHING_WATCH_SESSION = 'core-switch-span';
export const STOPPED_WATCH_SESSION = 'wifi-survey';

const ACTIVE: WatchInfo = {
  path: '/captures/branch-office/uplink-ring-buffer-with-a-rather-long-folder-name',
  active: true,
  interval_s: 60,
  settle_s: 0,
  started_us: T0,
  last_pass_us: T0 + 3_605_000_000,
  last_append_us: T0 + 3_540_000_000,
  appends: 12,
  chunks_added: 37,
  pending: 2,
  open_file: 'uplink_00052_20261108130000.pcapng',
  appending: false,
  finishing: false,
  error: null,
};

function summary(id: string, name: string, watch: WatchInfo): SessionSummary {
  return {
    id,
    name,
    sources: [watch.path],
    created_us: T0,
    state: 'ready',
    state_detail: null,
    first_ts_us: T0,
    last_ts_us: T0 + 3_600_000_000,
    source_bytes: 51 * 100 * 1024 * 1024,
    packets: 4_200_000,
    chunk_count: 51,
    anomaly_count: 0,
    watch,
  };
}

export async function mockWatches(page: Page): Promise<void> {
  await page.route(
    (url) => url.pathname === '/api/v1/sessions',
    async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      const res = await route.fetch();
      const body = (await res.json()) as { items: SessionSummary[] };
      const watched = [
        summary('01JZZZZZZZZZZZZZZZZZZZZZZW', WATCHED_SESSION, ACTIVE),
        summary('01JZZZZZZZZZZZZZZZZZZZZZZV', FAILED_WATCH_SESSION, {
          ...ACTIVE,
          path: '/captures/dmz',
          active: false,
          pending: 0,
          appends: 3,
          chunks_added: 3,
          open_file: null,
          error: { code: 'append-overlap', file: 'dmz_00009_20261108121500.pcapng' },
        }),
        summary('01JZZZZZZZZZZZZZZZZZZZZZZU', FINISHED_WATCH_SESSION, {
          ...ACTIVE,
          path: '/captures/lab/ring',
          active: false,
          finishing: true,
          pending: 1,
          appends: 8,
          chunks_added: 24,
          open_file: 'ring.pcap07',
        }),
        summary('01JZZZZZZZZZZZZZZZZZZZZZZT', FINISHING_WATCH_SESSION, {
          ...ACTIVE,
          path: '/captures/core/span',
          finishing: true,
          pending: 1,
          appends: 5,
          chunks_added: 9,
          open_file: 'span-1340.pcapng',
        }),
        summary('01JZZZZZZZZZZZZZZZZZZZZZZS', STOPPED_WATCH_SESSION, {
          ...ACTIVE,
          path: '/captures/wifi',
          active: false,
          pending: 0,
          appends: 2,
          chunks_added: 4,
          open_file: null,
        }),
      ];
      return route.fulfill({ response: res, json: { ...body, items: [...watched, ...body.items] } });
    },
  );
}
