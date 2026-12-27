import { screen, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as client from '../../api/client';
import * as api from '../../api/sessions';
import i18n from '../../i18n';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { anomaly, chunks, page, session } from '../../test/sessionFixtures';
import { anomalyDetail, anomalyLabel, anomalySummary } from './anomalies';
import { buildCoverage, coverageScale, MAX_LANES, type ScaleOptions, ticks } from './coverage';

vi.mock('../../api/sessions');
vi.mock('../../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof client>()),
  apiGet: vi.fn(),
}));

const m = vi.mocked(api);
const t = i18n.t.bind(i18n);

// 50 one-minute dumpcap chunks: number 13 missing (ring buffer), a 43 s gap after number 30.
const CHUNKS = chunks(50, [13], 30);
const ANOMALIES = [
  anomaly('missing_sequence', 12, { first: 13, last: 13 }),
  anomaly('time_gap', 29, { previous: 28, gap_us: 44_000_000, threshold_us: 5_000_000 }),
];

describe('buildCoverage', () => {
  it('places one segment per chunk, the gap and the missing number', () => {
    const c = buildCoverage(CHUNKS, ANOMALIES);
    expect(c).not.toBeNull();
    if (c === null) return;
    expect(c.segments).toHaveLength(49);
    expect(c.lanes).toBe(1);
    expect(c.overlaps).toEqual([]);
    expect(c.gaps).toHaveLength(1);
    expect(c.gaps[0]?.seconds).toBeCloseTo(44, 0);
    expect(c.missing).toHaveLength(1);
    // The missing file marker sits in the hole between chunk 11 (seq 12) and chunk 12 (seq 14).
    const before = CHUNKS[11]?.last_ts_us ?? 0;
    const after = CHUNKS[12]?.first_ts_us ?? 0;
    expect(c.missing[0]?.at).toBeGreaterThan(before);
    expect(c.missing[0]?.at).toBeLessThan(after);
  });

  it('stacks overlapping chunks on a second lane and highlights the overlap', () => {
    const [a, b] = chunks(2);
    if (a === undefined || b === undefined) throw new Error('fixture');
    const overlapping = { ...b, first_ts_us: (a.last_ts_us ?? 0) - 10_000_000 };
    const c = buildCoverage([a, overlapping], []);
    expect(c?.lanes).toBe(2);
    expect(c?.overlaps).toEqual([{ start: overlapping.first_ts_us, end: a.last_ts_us }]);
  });

  it('caps the lanes: further overlapping chunks share the last one', () => {
    const base = chunks(1)[0];
    if (base === undefined) throw new Error('fixture');
    const stacked = Array.from({ length: 12 }, (_, i) => ({ ...base, id: i }));
    const c = buildCoverage(stacked, []);
    expect(c?.lanes).toBe(MAX_LANES);
    expect(c?.crowded).toBe(true);
    expect(c?.segments.filter((s) => s.lane === MAX_LANES - 1)).toHaveLength(12 - MAX_LANES + 1);
  });

  it('keeps an aberrant timestamp from squashing the timeline', () => {
    const regular = chunks(20);
    const last = regular[19];
    if (last === undefined) throw new Error('fixture');
    const aberrant = { ...last, id: 99, first_ts_us: 0, last_ts_us: 1_000_000 }; // 1970
    const c = buildCoverage([...regular, aberrant], []);
    expect(c?.outliers).toBe(1);
    expect(c?.start).toBe(regular[0]?.first_ts_us);
    expect(c?.end).toBe(last.last_ts_us);
    expect(buildCoverage(regular, [])?.outliers).toBe(0);
  });

  it('returns null without timestamps', () => {
    expect(buildCoverage([{ ...(CHUNKS[0] as (typeof CHUNKS)[number]), first_ts_us: null }], [])).toBeNull();
  });

  it('puts ticks on round local times', () => {
    const t0 = Date.UTC(2026, 10, 8, 10, 3, 0) * 1000;
    const hour = 3_600_000_000;
    // 1 h over 800 px, 180 px apart: 15 min steps, on the quarter hours.
    const { values, step } = ticks(t0, t0 + hour, 800, 180, 0);
    expect(step).toBe(15 * 60_000_000);
    expect(values.map((v) => new Date(v / 1000).toISOString().slice(11, 16))).toEqual([
      '10:15',
      '10:30',
      '10:45',
      '11:00',
    ]);
    // Days align on local midnight (UTC+2: getTimezoneOffset() = -120).
    const day = ticks(t0, t0 + 10 * 24 * hour, 400, 180, -120);
    expect(day.step).toBe(7 * 24 * hour);
    expect(new Date(((day.values[0] ?? 0) + 2 * hour) / 1000).toISOString().slice(11, 16)).toBe('00:00');
  });
});

describe('coverageScale', () => {
  const OPTIONS: ScaleOptions = { available: 360, pad: 8, breakPx: 28, minChunkPx: 6, maxWidth: 40_000, tickSpacing: 180, tzOffsetMin: 0 };
  const HOUR = 3_600_000_000;

  it('shortens a long gap so that the chunks around it keep their width', () => {
    // 20 one-minute chunks, a 3 h stop after the 10th.
    const list = chunks(20, [], 10, 3 * HOUR);
    const c = buildCoverage(list, [anomaly('time_gap', 10, { previous: 9, gap_us: 3 * HOUR + 1_000_000 })]);
    if (c === null) throw new Error('coverage');
    const scale = coverageScale(c, OPTIONS);
    expect(scale.pieces.map((p) => p.broken)).toEqual([false, true, false]);
    const broken = scale.pieces[1];
    expect((broken?.x1 ?? 0) - (broken?.x0 ?? 0)).toBe(28);
    // The axis spans the drawing, in time order; the chunks share what the break leaves.
    expect(scale.width).toBe(360);
    expect(scale.x(c.start)).toBe(8);
    expect(scale.x(c.end)).toBeCloseTo(352, 6);
    const xs = c.segments.map((seg) => scale.x(seg.start));
    expect([...xs].sort((a, b) => a - b)).toEqual(xs);
    const first = c.segments[0];
    if (first === undefined) throw new Error('segment');
    expect(scale.x(first.end) - scale.x(first.start)).toBeGreaterThan(12);
    // No tick inside the shortened gap.
    for (const v of scale.ticks.values) expect(v <= (broken?.start ?? 0) || v >= (broken?.end ?? 0)).toBe(true);
  });

  it('keeps a short gap to scale', () => {
    const c = buildCoverage(CHUNKS, ANOMALIES);
    if (c === null) throw new Error('coverage');
    const scale = coverageScale(c, OPTIONS);
    expect(scale.pieces.every((p) => !p.broken)).toBe(true);
  });

  it('widens the drawing (scrolling in its container) rather than squeezing the chunks', () => {
    const c = buildCoverage(chunks(100), []);
    if (c === null) throw new Error('coverage');
    const scale = coverageScale(c, { ...OPTIONS, available: 300 });
    expect(scale.width).toBeGreaterThan(300);
    const seg = c.segments[0];
    if (seg === undefined) throw new Error('segment');
    expect(scale.x(seg.end) - scale.x(seg.start)).toBeGreaterThanOrEqual(5.9);
    // Ticks stay apart.
    const xs = scale.ticks.values.map(scale.x);
    for (let i = 1; i < xs.length; i++) expect((xs[i] ?? 0) - (xs[i - 1] ?? 0)).toBeGreaterThanOrEqual(90);
  });

  it('keeps chunks of no duration across a long gap at both ends of the axis', () => {
    // Two one-packet files an hour apart: nothing to draw to scale besides the gap.
    const [a, b] = chunks(2, [], 1, HOUR);
    if (a === undefined || b === undefined) throw new Error('fixture');
    const list = [
      { ...a, last_ts_us: a.first_ts_us },
      { ...b, last_ts_us: b.first_ts_us },
    ];
    const c = buildCoverage(list, [anomaly('time_gap', 1, { previous: 0, gap_us: HOUR + 60_000_000 })]);
    if (c === null) throw new Error('coverage');
    expect(c.gaps).toHaveLength(1);
    const scale = coverageScale(c, OPTIONS);
    expect(scale.pieces.every((p) => !p.broken)).toBe(true);
    expect(scale.x(c.start)).toBe(8);
    expect(scale.x(c.end)).toBeCloseTo(scale.width - 8, 6);
    expect(scale.ticks.values.length).toBeGreaterThan(1);
  });

  it('draws a session of one chunk across the whole axis', () => {
    const c = buildCoverage(chunks(1), []);
    if (c === null) throw new Error('coverage');
    const scale = coverageScale(c, OPTIONS);
    expect(scale.width).toBe(360);
    expect(scale.pieces).toHaveLength(1);
    expect(scale.x(c.start)).toBe(8);
    expect(scale.x(c.end)).toBeCloseTo(352, 6);
  });

  it('keeps a long gap to scale when another chunk runs through it', () => {
    // 20 one-minute chunks, a 3 h stop after the 10th, and a long chunk of another interface
    // that covers the stop.
    const list = chunks(20, [], 10, 3 * HOUR);
    const before = list[9];
    const after = list[10];
    if (before === undefined || after === undefined) throw new Error('fixture');
    const long = { ...before, id: 99, seq: 99, first_ts_us: before.first_ts_us, last_ts_us: (after.first_ts_us ?? 0) + 1_000_000 };
    const c = buildCoverage([...list, long], [anomaly('time_gap', 10, { previous: 9, gap_us: 3 * HOUR + 1_000_000 })]);
    if (c === null) throw new Error('coverage');
    expect(c.gaps).toHaveLength(1);
    expect(c.lanes).toBe(2);
    const scale = coverageScale(c, OPTIONS);
    expect(scale.pieces.every((p) => !p.broken)).toBe(true);
    expect(scale.x(c.end)).toBeCloseTo(scale.width - 8, 6);
  });

  it('caps the ticks by the width of the drawing, not by a fixed count', () => {
    // 600 one-minute chunks: the drawing is far wider than the container.
    const c = buildCoverage(chunks(600), []);
    if (c === null) throw new Error('coverage');
    const scale = coverageScale(c, { ...OPTIONS, tickSpacing: 20 });
    expect(scale.width).toBeGreaterThan(3000);
    expect(scale.ticks.values.length).toBeGreaterThan(100);
    // Ticks run to the end of the axis.
    const last = scale.ticks.values.at(-1) ?? 0;
    expect(scale.width - 8 - scale.x(last)).toBeLessThan(40);
  });

  it('outlines the hole of a missing file between its neighbours', () => {
    const c = buildCoverage(CHUNKS, ANOMALIES);
    const hole = c?.missing[0];
    expect(hole?.start).toBe(CHUNKS[11]?.last_ts_us);
    expect(hole?.end).toBe(CHUNKS[12]?.first_ts_us);
  });
});

describe('anomaly texts', () => {
  it('translates known codes and falls back for unknown ones', () => {
    for (const code of [
      'missing_sequence',
      'time_gap',
      'overlap',
      'duplicate',
      'truncated_tail',
      'timestamp_backwards',
      'linktype_change',
      'out_of_order',
      'analyzer_panicked',
    ]) {
      expect(anomalyLabel(t, { code, detail: {} })).not.toContain(code);
    }
    expect(anomalyLabel(t, { code: 'brand_new_code', detail: {} })).toBe('Other anomaly (brand_new_code)');
    expect(anomalyLabel(t, { code: 'missing_sequence', detail: { first: 4, last: 4 } })).toBe('1 missing file');
    expect(anomalyLabel(t, { code: 'missing_sequence', detail: { first: 4, last: 6 } })).toBe('3 missing files');
  });

  it('describes details and summarizes', () => {
    expect(anomalyDetail(t, anomaly('missing_sequence', 3, { first: 4, last: 6 }))).toBe('Numbers 4 to 6 absent from the series');
    expect(anomalyDetail(t, anomaly('time_gap', 3, { gap_us: 43e6 }))).toBe('43 s without packets');
    expect(anomalyDetail(t, anomaly('overlap', 3, { previous: 2, overlap_us: 2.5e6 }))).toBe(
      '2.5 s overlap with chunk 2',
    );
    expect(anomalyDetail(t, anomaly('analyzer_panicked', 3, { analyzer: 'dns', message: 'secret' }))).toBe(
      'Analyzer dns',
    );
    expect(anomalySummary(t, ANOMALIES)).toEqual(['1 missing file in the sequence', '1 time gap of 44 s']);
  });
});

// The view tests render every chunk as a table row and a timeline segment: a dozen chunks cover the
// same cases (missing number, time gap) as the 50 above at a fraction of the jsdom cost.
// 12 chunks: number 5 missing, a 43 s gap after number 8 (chunk ids skip the missing number).
const VIEW_CHUNKS = chunks(12, [5], 8);
const VIEW_ANOMALIES = [
  anomaly('missing_sequence', 4, { first: 5, last: 5 }),
  anomaly('time_gap', 7, { previous: 6, gap_us: 44_000_000, threshold_us: 5_000_000 }),
];

describe('Sources view', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    setViewportWide(true);
    vi.mocked(client.apiGet).mockResolvedValue({ version: 'test', read_only: true, can_browse: false, status: 'ok' });
    m.getSession.mockResolvedValue(session());
    m.listChunks.mockResolvedValue(page(VIEW_CHUNKS));
    m.listAnomalies.mockResolvedValue(page(VIEW_ANOMALIES));
  });

  it('shows the timeline with the gap and the missing file, the chunks and the anomalies', async () => {
    renderApp('/sessions/01JC0FFEE0000000000000000A/sources');
    expect(await screen.findByRole('heading', { level: 1, name: 'Sources' })).toBeInTheDocument();
    expect(await screen.findByText('office-uplink')).toBeInTheDocument();

    const timeline = await screen.findByRole('img', { name: 'Coverage timeline of 11 chunks' });
    expect(timeline).toHaveAccessibleDescription(/11 chunks from .* Time gaps: 1\. Overlaps: 0\. Missing files: 1\./);
    expect(within(timeline as unknown as HTMLElement).getAllByTestId('coverage-segment')).toHaveLength(11);
    const gap = within(timeline as unknown as HTMLElement).getByTestId('coverage-gap');
    expect(gap.querySelector('title')).toHaveTextContent('Time gap of 44 s');
    const missing = within(timeline as unknown as HTMLElement).getByTestId('coverage-missing');
    expect(missing.querySelector('title')).toHaveTextContent('Missing file: #5');

    expect(screen.getByTestId('anomaly-summary')).toHaveTextContent(
      '1 missing file in the sequence, 1 time gap of 44 s',
    );

    const chunkTable = screen.getByRole('table', { name: 'Chunks of the session' });
    expect(document.getElementById(timeline.getAttribute('aria-details') ?? 'missing')).toContainElement(chunkTable);
    expect(within(chunkTable).getAllByRole('row')).toHaveLength(12);
    // Middle truncation keeps the end of the name; the full path is the tooltip.
    const name = within(chunkTable).getByTitle('/captures/office/ring_00001_20261108.pcapng');
    expect(name).toHaveTextContent('ring_00001_20261108.pcapng');
    expect(name.lastElementChild).toHaveTextContent(/^\d{8}\.pcapng$/);
    // One-day session: time only, no date.
    expect(within(chunkTable).getAllByText(/^\d{2}:\d{2}:\d{2}$/).length).toBeGreaterThan(0);
    expect(within(chunkTable).getAllByRole('columnheader').map((h) => h.textContent)).toEqual([
      'Seq.',
      'File',
      'State',
      'Start',
      'End',
      'Duration',
      'Packets',
      'Size',
      'Format',
    ]);

    const anomalyTable = screen.getByRole('table', { name: 'Anomalies' });
    expect(within(anomalyTable).getByText('1 missing file')).toBeInTheDocument();
    expect(within(anomalyTable).getByText('Number 5 absent from the series')).toBeInTheDocument();
    expect(within(anomalyTable).getByText('Time gap')).toBeInTheDocument();
  });

  it('shows the codec detected from the content, not the one of the name', async () => {
    const [plain, zst, gz, unknown] = chunks(4);
    if (plain === undefined || zst === undefined || gz === undefined || unknown === undefined) throw new Error('fixture');
    m.listChunks.mockResolvedValue(
      page([
        plain,
        { ...zst, path: '/captures/office/ring_00002_20261108.pcapng', codec: 'zstd' },
        { ...gz, path: '/captures/office/ring_00003_20261108.pcapng.lz4', codec: 'gzip' },
        { ...unknown, format: 'unknown', codec: null },
      ]),
    );
    renderApp('/sessions/01JC0FFEE0000000000000000A/sources');
    const chunkTable = await screen.findByRole('table', { name: 'Chunks of the session' });
    const formats = within(chunkTable)
      .getAllByRole('row')
      .slice(1)
      .map((r) => {
        const cell = r.lastElementChild?.firstElementChild;
        return [cell?.textContent, cell?.getAttribute('title')];
      });
    expect(formats).toEqual([
      ['pcapng', 'Compression: None'],
      ['pcapng zstd', 'Compression: zstd'],
      ['pcapng gzip', 'Compression: gzip'],
      ['unknown', 'Compression: Unknown'],
    ]);
    await i18n.changeLanguage('fr');
    try {
      expect(await within(chunkTable).findByTitle(/^Compression\s: Aucune$/)).toBeInTheDocument();
      expect(within(chunkTable).getByTitle(/^Compression\s: Inconnue$/)).toBeInTheDocument();
    } finally {
      await i18n.changeLanguage('en');
    }
  });

  it('shows the empty states of a session without chunks', async () => {
    m.listChunks.mockResolvedValue(page([]));
    m.listAnomalies.mockResolvedValue(page([]));
    renderApp('/sessions/01JC0FFEE0000000000000000A/sources');
    expect(await screen.findAllByText('No chunk recorded')).toHaveLength(2);
    expect(screen.getByText('No anomaly: the chunks are continuous')).toBeInTheDocument();
  });

  it('shows error states with retry', async () => {
    m.listChunks.mockRejectedValue(new Error('boom'));
    renderApp('/sessions/01JC0FFEE0000000000000000A/sources');
    expect(await screen.findAllByText('Data could not be loaded')).toHaveLength(2);
  });

  it('shows the reason of a session the server cannot read, without reading its sources', async () => {
    m.getSession.mockResolvedValue(session({ problem: 'urn:netsift:problem:session-too-new' }));
    renderApp('/sessions/01JC0FFEE0000000000000000A/sources');
    expect(
      await screen.findByText('This session was created by a newer version of NetSift. Update the application to open it.'),
    ).toBeInTheDocument();
    expect(m.listChunks).not.toHaveBeenCalled();
    expect(m.listAnomalies).not.toHaveBeenCalled();
  });
});
