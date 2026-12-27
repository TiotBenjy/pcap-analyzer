import { act, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as client from '../../api/client';
import { ApiError } from '../../api/client';
import * as api from '../../api/sessions';
import type { ImportEvent } from '../../api/types/ImportEvent';
import type { SessionSummary } from '../../api/types/SessionSummary';
import { getImportState, resetImportTracker } from '../../app/importTracker';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';
import {
  bannerKey,
  hideBanner,
  isBannerHidden,
  MAX_HIDDEN,
  MAX_LISTED_MISSING,
  missingLabels,
  missingSummary,
  reanalyzeSources,
} from './reanalyze';

vi.mock('../../api/sessions');
vi.mock('../../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof client>()),
  apiGet: vi.fn(),
}));
vi.mock('../../components/Chart', () => ({ Chart: () => null }));

const m = vi.mocked(api);
const ID = '01JC0FFEE0000000000000000A';
const OUTDATED = { version: '0.4.0', modules: ['connections', 'openPorts'], features: ['starttls', 'next_thing'] };

function serverInfo(readOnly: boolean) {
  vi.mocked(client.apiGet).mockResolvedValue({ version: 'test', read_only: readOnly, can_browse: true, status: 'ok' });
}

/** Controllable event stream of the session. */
function mockStream() {
  const ctl: { emit: (e: ImportEvent) => void } = { emit: () => undefined };
  m.streamImportEvents.mockImplementation(
    (_id, onEvent) =>
      new Promise<void>(() => {
        ctl.emit = (e) => {
          act(() => {
            onEvent(e);
          });
        };
      }),
  );
  return ctl;
}

function openSession(summary: SessionSummary) {
  m.getSession.mockResolvedValue(summary);
  m.listSessions.mockResolvedValue(page([summary]));
  m.listChunks.mockResolvedValue(page([]));
  m.listAnomalies.mockResolvedValue(page([]));
  return renderApp(`/sessions/${ID}/sources`);
}

beforeEach(() => {
  vi.resetAllMocks();
  window.localStorage.clear();
  serverInfo(false);
  resetImportTracker();
  setViewportWide(true);
});

describe('re-analysis of an older session', () => {
  it('names what an older session lacks, nothing for a session up to date', async () => {
    const { unmount } = openSession(session({ outdated: OUTDATED }));
    const banner = await screen.findByTestId('reanalyze-banner');
    expect(banner).toHaveTextContent('Analyzed by NetSift 0.4.0: some analyses are missing');
    expect(banner).toHaveTextContent('Missing analyses: Connections, Open Ports, STARTTLS, Other analyses');
    expect(within(banner).getByRole('button', { name: 'Re-analyze' })).toBeEnabled();
    unmount();

    openSession(session());
    await screen.findByRole('heading', { name: 'Sources' });
    expect(screen.queryByTestId('reanalyze-banner')).not.toBeInTheDocument();
    expect(screen.queryByTestId('reanalyze-running')).not.toBeInTheDocument();
  });

  it('hides the banner for the session until what it lacks changes', async () => {
    const user = setupUser();
    const { unmount } = openSession(session({ outdated: OUTDATED }));
    const banner = await screen.findByTestId('reanalyze-banner');
    await user.click(within(banner).getByRole('button', { name: 'Hide this message for this session' }));
    expect(screen.queryByTestId('reanalyze-banner')).not.toBeInTheDocument();
    unmount();

    // Still hidden at the next opening, the mark of the list kept.
    openSession(session({ outdated: OUTDATED }));
    await screen.findByRole('heading', { name: 'Sources' });
    expect(screen.queryByTestId('reanalyze-banner')).not.toBeInTheDocument();
    expect(isBannerHidden(bannerKey(ID, OUTDATED))).toBe(true);
    expect(isBannerHidden(bannerKey(ID, { ...OUTDATED, features: [] }))).toBe(false);
  });

  it('confirms, starts and follows the re-analysis in the progress dialog', async () => {
    const user = setupUser();
    const stream = mockStream();
    m.reanalyzeSession.mockResolvedValue({ session_id: ID });
    m.cancelImport.mockResolvedValue(undefined);
    openSession(session({ outdated: OUTDATED }));
    await user.click(await screen.findByRole('button', { name: 'Re-analyze' }));
    const confirm = await screen.findByRole('dialog', { name: 'Re-analyze the session' });
    expect(confirm).toHaveTextContent('Every capture file of office-uplink is read again');
    expect(confirm).toHaveTextContent('a cancellation or a failure leaves it unchanged');
    m.getSession.mockResolvedValue(session({ outdated: OUTDATED, reanalyzing: true }));
    await user.click(within(confirm).getByRole('button', { name: 'Re-analyze' }));

    expect(m.reanalyzeSession).toHaveBeenCalledWith(ID);
    const progress = await screen.findByRole('dialog', { name: 'Re-analysis of the session' });
    expect(progress).toHaveTextContent('The session stays available; its analysis is replaced once it ends.');
    expect(getImportState().current?.kind).toBe('reanalyze');
    // Cancellable during the end-of-import steps too.
    stream.emit({
      type: 'progress',
      bytes_done: 100,
      bytes_total: 100,
      chunk_index: 0,
      chunk_count: 1,
      chunk_name: 'dns.pcap',
      packets: 10,
      rate_bps: 0,
      eta_s: null,
      phase: 'finalizing',
      step: 'dns',
      steps_done: 1,
      steps_total: 4,
      warnings_found: 0,
    });
    expect(within(progress).queryByRole('button', { name: 'Cancel import' })).not.toBeInTheDocument();
    await user.click(within(progress).getByRole('button', { name: 'Cancel re-analysis' }));
    expect(m.cancelImport).toHaveBeenCalledWith(ID);
    await waitFor(() => {
      expect(screen.getByTestId('import-indicator')).toHaveTextContent('Cancelling the re-analysis');
    });
    expect(within(progress).getByRole('button', { name: 'Cancelling the re-analysis' })).toBeDisabled();
    stream.emit({ type: 'failed', message: 're-analysis cancelled', cancelled: true });
    expect(within(progress).getByRole('status')).toHaveTextContent('Re-analysis cancelled: the session is unchanged.');
    expect(screen.getByTestId('import-indicator')).toHaveTextContent('Re-analysis cancelled');
    // The banner shows the re-analysis running while the session says so.
    await user.click(within(progress).getAllByRole('button', { name: 'Close' }).at(-1) as HTMLElement);
    expect(await screen.findByTestId('reanalyze-running')).toHaveTextContent('Re-analysis in progress');
  });

  it('lists the capture files missing or changed when the server refuses', async () => {
    const user = setupUser();
    m.reanalyzeSession.mockRejectedValue(
      new ApiError(409, 'urn:netsift:problem:reanalyze-sources', 'Capture files changed', null, {
        chunks: [
          { chunk: 0, name: 'ring_00001.pcapng', problem: 'missing' },
          { chunk: 3, name: 'ring_00004.pcapng', problem: 'modified' },
        ],
        total: 5,
      }),
    );
    openSession(session({ outdated: OUTDATED }));
    await user.click(await screen.findByRole('button', { name: 'Re-analyze' }));
    const confirm = await screen.findByRole('dialog', { name: 'Re-analyze the session' });
    await user.click(within(confirm).getByRole('button', { name: 'Re-analyze' }));
    const refusal = await screen.findByRole('dialog', { name: 'Files missing or changed' });
    expect(refusal).toHaveTextContent('5 capture files of the session are missing or changed');
    const items = within(within(refusal).getByRole('list')).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('ring_00001.pcapngMissing');
    expect(items[1]).toHaveTextContent('ring_00004.pcapngChanged');
    expect(refusal).toHaveTextContent('and 3 other files');
    expect(getImportState().current).toBeNull();
  });

  it('explains the other refusals and errors in the confirmation', async () => {
    const user = setupUser();
    m.reanalyzeSession.mockRejectedValueOnce(new ApiError(409, 'urn:netsift:problem:reanalyze-busy', 'busy'));
    openSession(session({ outdated: OUTDATED }));
    await user.click(await screen.findByRole('button', { name: 'Re-analyze' }));
    const confirm = await screen.findByRole('dialog', { name: 'Re-analyze the session' });
    await user.click(within(confirm).getByRole('button', { name: 'Re-analyze' }));
    expect(await within(confirm).findByRole('alert')).toHaveTextContent(
      'An import, an addition of chunks, a re-analysis, a report or a PCAP export of this session is running.',
    );
    expect(within(confirm).getByRole('button', { name: 'Re-analyze' })).toBeDisabled();
  });

  it('is unavailable on a read-only server or while a folder is watched', async () => {
    serverInfo(true);
    const { unmount } = openSession(session({ outdated: OUTDATED }));
    const banner = await screen.findByTestId('reanalyze-banner');
    await waitFor(() => {
      expect(within(banner).getByRole('button', { name: 'Re-analyze' })).toBeDisabled();
    });
    expect(within(banner).getByRole('button', { name: 'Re-analyze' })).toHaveAttribute(
      'title',
      'Not available: the server is read-only',
    );
    unmount();
    serverInfo(false);
    const watch = {
      path: '/captures/office',
      active: true,
      interval_s: 60,
      settle_s: 0,
      started_us: 0,
      last_pass_us: null,
      last_append_us: null,
      appends: 0,
      chunks_added: 0,
      pending: 0,
      open_file: null,
      appending: false,
      finishing: false,
      error: null,
    };
    openSession(session({ outdated: OUTDATED, watch }));
    const watched = await screen.findByTestId('reanalyze-banner');
    expect(within(watched).getByRole('button', { name: 'Re-analyze' })).toBeDisabled();
  });

  it('reopens the progress of a re-analysis started elsewhere', async () => {
    const user = setupUser();
    mockStream();
    openSession(session({ outdated: OUTDATED, reanalyzing: true }));
    const running = await screen.findByTestId('reanalyze-running');
    await user.click(within(running).getByRole('button', { name: 'Show progress' }));
    expect(await screen.findByRole('dialog', { name: 'Re-analysis of the session' })).toBeInTheDocument();
    expect(m.streamImportEvents).toHaveBeenCalledWith(ID, expect.any(Function), expect.any(AbortSignal));
  });

  it('marks older and re-analyzed sessions in the sessions list', async () => {
    m.listSessions.mockResolvedValue(
      page([
        session({ outdated: OUTDATED }),
        session({ id: 'S2', name: 'dmz-tap', reanalyzing: true }),
        session({ id: 'S3', name: 'lab' }),
      ]),
    );
    renderApp('/captures');
    const table = await screen.findByRole('table', { name: 'Sessions' });
    expect(within(table).getByRole('img', { name: 'Analyzed by an older version: some analyses are missing' })).toBeInTheDocument();
    expect(within(table).getByRole('img', { name: 'Re-analysis in progress' })).toBeInTheDocument();
    expect(within(table).getAllByRole('img', { name: /analys/ })).toHaveLength(2);
    // The session re-analyzed says so in its state, and takes neither chunks nor a deletion.
    const row = within(table).getByRole('row', { name: /dmz-tap/ });
    expect(within(row).getByText('Re-analysis')).toBeInTheDocument();
    expect(within(row).getByRole('button', { name: 'Delete dmz-tap' })).toBeDisabled();
    expect(within(row).getByRole('button', { name: 'Add chunks to dmz-tap' })).toBeDisabled();
  });
});

describe('re-analysis helpers', () => {
  it('keeps a bounded list of hidden banners', () => {
    for (let i = 0; i <= MAX_HIDDEN; i++) hideBanner(`k${i}`);
    expect(isBannerHidden('k0')).toBe(false);
    expect(isBannerHidden(`k${MAX_HIDDEN}`)).toBe(true);
    window.localStorage.setItem('netsift.reanalyze.hidden', '{not json');
    expect(isBannerHidden('k1')).toBe(false);
  });

  it('reads only the chunks of a sources refusal', () => {
    expect(reanalyzeSources(new Error('x'))).toBeNull();
    expect(reanalyzeSources(new ApiError(409, 'urn:netsift:problem:reanalyze-busy', 'busy'))).toBeNull();
    expect(
      reanalyzeSources(
        new ApiError(409, 'urn:netsift:problem:reanalyze-sources', 'x', null, { chunks: [{ name: 'a.pcap' }, 3, null] }),
      ),
    ).toEqual({ chunks: [{ name: 'a.pcap' }], total: 1 });
  });

  it('counts the missing analyses past the first ones', () => {
    const t = ((key: string, o?: { n: number }) => (o === undefined ? key : `${key}:${o.n}`)) as never;
    const features = Array.from({ length: 15 }, (_, i) => `f${i}`);
    const modules = features.map((f) => `m${f}`);
    const summary = missingSummary(t, { version: null, modules, features: [] });
    expect(summary.text.split(', ')).toHaveLength(MAX_LISTED_MISSING);
    expect(summary.text.endsWith(' views.reanalyze.missingMore:9')).toBe(true);
    expect(summary.full.split(', ')).toHaveLength(15);
    const short = missingSummary(t, { version: null, modules: ['a', 'b'], features: [] });
    expect(short).toEqual({ text: 'a, b', full: 'a, b' });
  });

  it('names unknown modules and features without dropping them', () => {
    const t = ((key: string) => key) as never;
    expect(missingLabels(t, { version: null, modules: ['future'], features: ['x', 'y'] })).toEqual([
      'future',
      'views.reanalyze.features.other',
    ]);
  });
});
