import type { Page } from '@playwright/test';
import type { AnalysisStatus } from '../../../src/api/types/AnalysisStatus';
import type { ImportEvent } from '../../../src/api/types/ImportEvent';
import type { SessionSummary } from '../../../src/api/types/SessionSummary';

// P7.13 (ADR-069): the demo session shown as analyzed by an older version, a re-analysis that
// starts and ends, one refused because capture files are missing or changed, and a session of the
// list being re-analyzed. The shots server is read-only and its sessions are up to date: the server
// info, the session summaries, the re-analysis and its event stream are mocked.

export const OUTDATED: AnalysisStatus = {
  version: '0.4.0',
  modules: ['connections', 'ftp', 'openPorts'],
  features: ['starttls', 'tls_sessions'],
};
/** What a session analyzed long ago lacks: more than the banner names. */
export const OUTDATED_LONG: AnalysisStatus = {
  version: '0.2.0',
  modules: ['arp', 'connections', 'credentials', 'documents', 'ethernet', 'ftp', 'ibmMq', 'mqtt', 'openPorts', 'pictures', 'sip', 'smb'],
  features: ['starttls', 'tls_sessions', 'sip_auth_rtp'],
};
export const REANALYZING_SESSION = 'branch-office-tap';
const REANALYZING_ID = '01JZZZZZZZZZZZZZZZZZZZZZZX';
const T0 = Date.UTC(2026, 10, 8, 12) * 1000;

function sse(events: ImportEvent[]): string {
  return events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('');
}

interface OutdatedOptions {
  /** What the sessions lack. */
  status?: AnalysisStatus;
  /** The session opened is being re-analyzed. */
  reanalyzing?: boolean;
}

/** Writable server; the summaries of the sessions say what they lack (and one is re-analyzed). */
export async function mockOutdated(page: Page, options: OutdatedOptions = {}): Promise<void> {
  const status = options.status ?? OUTDATED;
  const extra = options.reanalyzing === true ? { reanalyzing: true } : {};
  await page.route('**/api/v1/server-info', async (route) => {
    const res = await route.fetch();
    return route.fulfill({ response: res, json: { ...((await res.json()) as object), read_only: false } });
  });
  await page.route(
    (url) => /^\/api\/v1\/sessions\/[0-9A-Z]{26}$/.test(url.pathname),
    async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      const res = await route.fetch();
      const body = (await res.json()) as SessionSummary;
      await route.fulfill({ response: res, json: { ...body, outdated: status, ...extra } });
    },
  );
  await page.route(
    (url) => url.pathname === '/api/v1/sessions',
    async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      const res = await route.fetch();
      const body = (await res.json()) as { items: SessionSummary[] };
      const running: SessionSummary = {
        id: REANALYZING_ID,
        name: REANALYZING_SESSION,
        sources: ['/captures/branch'],
        created_us: T0,
        state: 'ready',
        state_detail: null,
        first_ts_us: T0,
        last_ts_us: T0 + 6 * 3_600_000_000,
        source_bytes: 12 * 512 * 1024 * 1024,
        packets: 610_000,
        chunk_count: 12,
        anomaly_count: 0,
        reanalyzing: true,
      };
      const items = body.items.map((s) => ({ ...s, outdated: status, ...extra }));
      return route.fulfill({ response: res, json: { ...body, items: [running, ...items] } });
    },
  );
}

/** The re-analysis starts, and its event stream sends its progress and its end. */
export async function mockReanalysis(page: Page): Promise<void> {
  await mockOutdated(page);
  await page.route('**/api/v1/sessions/*/reanalyze', (route) => {
    const id = new URL(route.request().url()).pathname.split('/')[4] ?? '';
    return route.fulfill({ status: 202, json: { session_id: id } });
  });
  const events: ImportEvent[] = [
    {
      type: 'progress',
      bytes_done: 4 * 1024 * 1024,
      bytes_total: 4 * 1024 * 1024,
      chunk_index: 2,
      chunk_count: 3,
      chunk_name: 'capture_00003_20261108120000.pcapng',
      packets: 48_200,
      rate_bps: 64 * 1024 * 1024,
      eta_s: 0,
      phase: 'finishing',
      step: null,
      steps_done: 0,
      steps_total: 0,
      warnings_found: 0,
    },
    { type: 'done', state: 'ready', packets: 48_200, flows: 3_100, anomalies: 0, duration_s: 4 },
  ];
  await page.route('**/api/v1/sessions/*/events', (route) =>
    route.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream' }, body: sse(events) }),
  );
}

/** The re-analysis is refused: capture files of the session are missing or changed. */
export async function mockRefusedReanalysis(page: Page): Promise<void> {
  await mockOutdated(page);
  await page.route('**/api/v1/sessions/*/reanalyze', (route) =>
    route.fulfill({
      status: 409,
      contentType: 'application/problem+json',
      json: {
        type: 'urn:netsift:problem:reanalyze-sources',
        title: 'Capture files of the session are missing or changed since they were read',
        status: 409,
        chunks: [
          { chunk: 0, name: 'office-uplink_00001_20261108120000.pcapng', problem: 'modified' },
          { chunk: 7, name: 'office-uplink_00008_20261108130000.pcapng', problem: 'missing' },
          { chunk: 8, name: 'office-uplink_00009_20261108131500.pcapng', problem: 'missing' },
        ],
        total: 14,
      },
    }),
  );
}

/**
 * The re-analysis starts and stays in progress: its event stream sends one progress event and
 * stays open (a mocked route always ends its body, so `fetch` is replaced for this stream).
 */
export async function mockLiveReanalysis(page: Page): Promise<void> {
  await mockOutdated(page);
  await page.route('**/api/v1/sessions/*/reanalyze', (route) => {
    const id = new URL(route.request().url()).pathname.split('/')[4] ?? '';
    return route.fulfill({ status: 202, json: { session_id: id } });
  });
  const body = sse([
    {
      type: 'progress',
      bytes_done: 1_932_735_283,
      bytes_total: 4_294_967_296,
      chunk_index: 5,
      chunk_count: 12,
      chunk_name: 'office-uplink_00006_20261108125000.pcapng',
      packets: 2_480_000,
      rate_bps: 96 * 1024 * 1024,
      eta_s: 24,
      phase: 'reading',
      step: null,
      steps_done: 0,
      steps_total: 0,
      warnings_found: 0,
    },
  ]);
  await page.addInitScript((text: string) => {
    const original = window.fetch.bind(window);
    window.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (!/\/api\/v1\/sessions\/[^/]+\/events$/.test(new URL(url, window.location.href).pathname)) {
        return original(input, init);
      }
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(text));
        },
      });
      return Promise.resolve(new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } }));
    };
  }, body);
}
