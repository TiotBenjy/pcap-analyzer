import { act, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as client from '../../../api/client';
import { ApiError } from '../../../api/client';
import * as api from '../../../api/sessions';
import type { BrowseResponse } from '../../../api/types/BrowseResponse';
import type { ImportEvent } from '../../../api/types/ImportEvent';
import { resetImportTracker } from '../../../app/importTracker';
import { renderApp, setViewportWide } from '../../../test/renderApp';
import { page, session, twoGroupScan } from '../../../test/sessionFixtures';
import { setupUser } from '../../../test/user';
import { setNativePicker } from './pickers';

vi.mock('../../../api/sessions');
vi.mock('../../../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof client>()),
  apiGet: vi.fn(),
}));

const m = vi.mocked(api);

const ROOT: BrowseResponse = {
  path: '/captures',
  parent: null,
  roots: ['/captures'],
  entries: [
    { name: 'office', is_dir: true, size: 0 },
    { name: 'single.pcap', is_dir: false, size: 2048 },
  ],
};
const OFFICE: BrowseResponse = {
  path: '/captures/office',
  parent: '/captures',
  roots: ['/captures'],
  entries: [{ name: 'ring_00001_20261108.pcapng', is_dir: false, size: 1048576 }],
};

/** Controllable import event stream. */
function mockStream() {
  const ctl: { emit: (e: ImportEvent) => void; end: () => void } = { emit: () => undefined, end: () => undefined };
  m.streamImportEvents.mockImplementation(
    (_id, onEvent) =>
      new Promise<void>((resolve) => {
        ctl.emit = (e) => {
          act(() => {
            onEvent(e);
          });
        };
        ctl.end = resolve;
      }),
  );
  return ctl;
}

const progress = (done: number): Extract<ImportEvent, { type: 'progress' }> => ({
  type: 'progress',
  bytes_done: done,
  bytes_total: 100,
  chunk_index: 24,
  chunk_count: 49,
  chunk_name: 'ring_00025_20261108.pcapng',
  packets: 5000,
  rate_bps: 80 * 1024 * 1024,
  eta_s: 30,
  phase: 'reading',
  step: null,
  steps_done: 0,
  steps_total: 0,
  warnings_found: 0,
});

async function startTwoGroupImport() {
  const user = setupUser();
  const app = renderApp('/captures');
  await user.click((await screen.findAllByRole('button', { name: 'Import folder' }))[0] as HTMLElement);

  // Step 1: in-app folder browser (web mode).
  let dialog = await screen.findByRole('dialog', { name: 'Import a folder' });
  expect(dialog).toHaveAccessibleDescription('Step 1 of 3: Select');
  await user.click(await within(dialog).findByRole('button', { name: /office/ }));
  await within(dialog).findByText('ring_00001_20261108.pcapng');
  expect(m.browse).toHaveBeenLastCalledWith('/captures/office', expect.anything());
  await user.click(within(dialog).getByRole('button', { name: 'Select this folder' }));

  // Step 2: two groups, the first preselected; the API accepts one group or all groups merged.
  dialog = await screen.findByRole('dialog', { name: 'Import a folder' });
  expect(dialog).toHaveAccessibleDescription('Step 2 of 3: Review');
  expect(m.scanImport).toHaveBeenCalledWith({ path: '/captures/office', recursive: false }, expect.anything());
  const groups = await within(dialog).findAllByTestId('scan-group');
  expect(groups).toHaveLength(2);
  expect(within(dialog).getByText('dumpcap ring buffer')).toBeInTheDocument();
  expect(within(dialog).getByText('tcpdump -C')).toBeInTheDocument();
  expect(within(dialog).getByText('1 expected anomaly')).toBeInTheDocument();
  expect(within(dialog).getByText('1 file ignored')).toBeInTheDocument();
  // The scan only knows when the last file starts: the period is not shown as exact.
  expect(within(dialog).getAllByText(/^From 2026-11-08/)).toHaveLength(2);
  expect(within(dialog).getAllByText(/^Last file starts at/)).toHaveLength(2);
  const radios = within(dialog).getAllByRole('radio');
  expect(radios).toHaveLength(3);
  const [first, second] = radios;
  expect(first).toBeChecked();
  expect(within(dialog).queryByText(/read as one session/)).not.toBeInTheDocument();
  await user.click(second as HTMLElement);
  expect(second).toBeChecked();
  expect(first).not.toBeChecked();
  await user.click(within(dialog).getByRole('radio', { name: 'All groups, merged' }));
  expect(within(dialog).getByText(/read as one session/)).toBeInTheDocument();
  expect(within(dialog).getByLabelText('Session name')).toHaveValue('office');

  await user.click(within(dialog).getByRole('button', { name: 'Start import' }));
  expect(m.startImport).toHaveBeenCalledWith({
    path: '/captures/office',
    group_ids: [0, 1],
    name: 'office',
    recursive: false,
  });
  return { user, ...app };
}

beforeEach(() => {
  vi.resetAllMocks();
  setViewportWide(true);
  resetImportTracker();
  setNativePicker(undefined);
  vi.mocked(client.apiGet).mockResolvedValue({ version: 'test', read_only: false, can_browse: true, status: 'ok' });
  m.listSessions.mockResolvedValue(page([]));
  m.getSession.mockResolvedValue(session({ id: 'S1', name: 'office' }));
  m.browse.mockImplementation((path) => Promise.resolve(path === '/captures/office' ? OFFICE : ROOT));
  m.scanImport.mockResolvedValue(twoGroupScan());
  m.startImport.mockResolvedValue({ session_id: 'S1' });
  m.cancelImport.mockResolvedValue(undefined);
});

describe('Import wizard', () => {
  it('scans, merges two groups, follows the progress and opens the session', async () => {
    const stream = mockStream();
    const { user, router } = await startTwoGroupImport();

    // Step 3: progress.
    const dialog = await screen.findByRole('dialog', { name: 'Import progress' });
    expect(m.streamImportEvents).toHaveBeenCalledWith('S1', expect.any(Function), expect.any(AbortSignal));
    expect(within(dialog).getByText('Waiting for the first progress event')).toBeInTheDocument();

    stream.emit(progress(50));
    expect(within(dialog).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '50');
    expect(within(dialog).getByText('Chunk 25 of 49')).toBeInTheDocument();
    expect(within(dialog).getByText('80.0 MiB/s')).toBeInTheDocument();
    expect(within(dialog).getByText('30 s')).toBeInTheDocument();
    expect(within(dialog).getByText('ring_00025_20261108.pcapng')).toHaveAttribute('title');

    stream.emit({ type: 'warning', id: null, code: 'missing_sequence', chunk: 12, ts_us: null, detail: { first: 13, last: 13 }, reason: null });
    expect(within(dialog).getByText('1 missing file')).toBeInTheDocument();

    // Identical warnings share one line with their count and largest backward step.
    for (const step of [800, 1_234, 300]) {
      stream.emit({
        type: 'warning',
        id: null,
        code: 'timestamp_backwards',
        chunk: 6,
        ts_us: 1_000,
        detail: { offset: 1, previous_us: 1_000 + step, ts_us: 1_000 },
        reason: null,
      });
    }
    const warnings = within(dialog).getByRole('region', { name: 'Warnings' });
    const items = within(warnings).getAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(items[1]).toHaveTextContent(/^Timestamps going backwards \(Chunk 6\) ×3: Goes back up to 1\.2\sms$/);
    // The backend lists a bounded number of warnings but counts them all.
    stream.emit({ ...progress(50), warnings_found: 40 });
    expect(within(warnings).getByRole('heading')).toHaveTextContent('Warnings (40)');
    expect(within(warnings).getByText(/^36 more warnings not shown/)).toHaveTextContent(
      '36 more warnings not shown (full list in Sources)',
    );

    // Closing the wizard keeps the import running; the header indicator reopens it.
    await user.click(within(dialog).getByRole('button', { name: 'Continue in background' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    const indicator = screen.getByTestId('import-indicator');
    expect(indicator).toHaveTextContent('Import 50%');
    await user.click(indicator);
    const reopened = await screen.findByRole('dialog', { name: 'Import progress' });
    // Reopening shows the same live import: no second subscription to the event stream.
    expect(m.streamImportEvents).toHaveBeenCalledTimes(1);
    expect(within(reopened).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '50');
    expect(within(reopened).getByRole('button', { name: 'Cancel import' })).toBeEnabled();

    // End-of-import steps: the bar follows the steps, the label names the one running.
    stream.emit({ ...progress(100), phase: 'finalizing', eta_s: null, step: 'dns', steps_done: 2, steps_total: 8, warnings_found: 40 });
    expect(within(reopened).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '25');
    expect(within(reopened).getByText('Finalizing: pairing DNS answers')).toBeInTheDocument();
    expect(within(reopened).getByText('Step 3 of 8')).toBeInTheDocument();
    // Reading is over: neither the last read throughput nor an "unknown" estimate is shown.
    expect(within(reopened).queryByText('Throughput')).not.toBeInTheDocument();
    expect(within(reopened).queryByText('Remaining')).not.toBeInTheDocument();
    expect(within(reopened).queryByText('ring_00025_20261108.pcapng')).not.toBeInTheDocument();
    expect(screen.getByTestId('import-indicator')).toHaveTextContent('Finalizing 3/8');
    // Below 640 px, beside the range chip: the step only, the full text on hover.
    setViewportWide(false);
    stream.emit({ ...progress(100), phase: 'finalizing', eta_s: null, step: 'dns', steps_done: 2, steps_total: 8, warnings_found: 40 });
    expect(screen.getByTestId('import-indicator')).toHaveTextContent(/^3\/8$/);
    expect(screen.getByTestId('import-indicator')).toHaveAttribute('title', 'Show the import progress: Finalizing 3/8');
    setViewportWide(true);
    stream.emit({ ...progress(100), phase: 'finalizing', eta_s: null, step: 'dns', steps_done: 2, steps_total: 8, warnings_found: 40 });
    // The step label keeps its full text when cut; cancelling is over once reading is.
    expect(within(reopened).getByText('Finalizing: pairing DNS answers')).toHaveAttribute(
      'title',
      'Finalizing: pairing DNS answers',
    );
    const cancel = within(reopened).getByRole('button', { name: 'Cancel import' });
    expect(cancel).toBeDisabled();
    expect(cancel).toHaveAttribute('title', 'Reading is over: the import can no longer be cancelled');
    // A step unknown to this build gets the generic label.
    stream.emit({ ...progress(100), phase: 'finalizing', eta_s: null, step: 'future', steps_done: 7, steps_total: 8, warnings_found: 40 });
    expect(within(reopened).getByText('Finalizing the session')).toBeInTheDocument();
    expect(within(reopened).getByText('Step 8 of 8')).toBeInTheDocument();
    // The thumbnails, last step of the backend, have their own label.
    stream.emit({ ...progress(100), phase: 'finalizing', eta_s: null, step: 'thumbnails', steps_done: 7, steps_total: 8, warnings_found: 40 });
    expect(within(reopened).getByText('Finalizing: image thumbnails')).toBeInTheDocument();

    stream.emit({ type: 'done', state: 'ready', packets: 9000, flows: 120, anomalies: 1, duration_s: 12 });
    stream.end();
    expect(await within(reopened).findByText('Import finished')).toBeInTheDocument();
    expect(within(reopened).getByRole('progressbar')).toHaveAttribute('aria-valuenow', '100');
    // Finished: no estimate left, the packets only in the outcome, the full list one click away.
    expect(within(reopened).queryByText('Remaining')).not.toBeInTheDocument();
    expect(within(reopened).getAllByText('Packets')).toHaveLength(1);
    expect(within(reopened).getByRole('link', { name: 'full list in Sources' })).toHaveAttribute(
      'href',
      expect.stringContaining('/sessions/S1/sources'),
    );
    await user.click(within(reopened).getByRole('button', { name: 'Open session' }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/sessions/S1/overview');
    });
    expect(screen.queryByTestId('import-indicator')).not.toBeInTheDocument();
  });

  it('opens the Sources view from the warnings of a finished import', async () => {
    const stream = mockStream();
    const { user, router } = await startTwoGroupImport();
    const dialog = await screen.findByRole('dialog', { name: 'Import progress' });
    stream.emit({ ...progress(100), warnings_found: 12 });
    stream.emit({ type: 'warning', id: null, code: 'time_gap', chunk: 3, ts_us: null, detail: { gap_us: 6e6 }, reason: null });
    // Running: the full list is not there yet.
    expect(within(dialog).getByText(/^11 more warnings not shown/)).toHaveTextContent(
      '11 more warnings not shown (full list in Sources)',
    );
    expect(within(dialog).queryByRole('link', { name: 'full list in Sources' })).not.toBeInTheDocument();
    stream.emit({ type: 'done', state: 'ready', packets: 9000, flows: 120, anomalies: 12, duration_s: 12 });
    stream.end();
    await user.click(await within(dialog).findByRole('link', { name: 'full list in Sources' }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/sessions/S1/sources');
    });
    expect(screen.queryByRole('dialog', { name: 'Import progress' })).not.toBeInTheDocument();
  });

  it('cancels a running import, which ends as an incomplete session', async () => {
    const stream = mockStream();
    const { user } = await startTwoGroupImport();
    const dialog = await screen.findByRole('dialog', { name: 'Import progress' });
    stream.emit(progress(50));

    await user.click(within(dialog).getByRole('button', { name: 'Cancel import' }));
    expect(m.cancelImport).toHaveBeenCalledWith('S1');
    expect(within(dialog).getByRole('button', { name: 'Cancelling' })).toBeDisabled();

    stream.emit({ type: 'done', state: 'incomplete', packets: 4000, flows: 50, anomalies: 0, duration_s: 6 });
    expect(await within(dialog).findByText('Import stopped: the session is incomplete')).toBeInTheDocument();
    expect(within(dialog).getByText('Incomplete')).toBeInTheDocument();
  });

  it('shows a lost connection distinctly and reconnects', async () => {
    const stream = mockStream();
    const { user } = await startTwoGroupImport();
    let dialog = await screen.findByRole('dialog', { name: 'Import progress' });
    stream.emit(progress(50));
    await user.click(within(dialog).getByRole('button', { name: 'Continue in background' }));

    // The stream ends without a final event while the wizard is hidden.
    await act(async () => {
      stream.end();
      await Promise.resolve();
    });
    const indicator = await screen.findByTestId('import-indicator');
    expect(indicator).toHaveTextContent('Connection lost');
    await user.click(indicator);
    dialog = await screen.findByRole('dialog', { name: 'Import progress' });
    expect(within(dialog).getByText('Connection lost')).toBeInTheDocument();
    expect(within(dialog).queryByText('Import failed')).not.toBeInTheDocument();

    mockStream();
    await user.click(within(dialog).getByRole('button', { name: 'Reconnect' }));
    expect(m.streamImportEvents).toHaveBeenCalledTimes(2);
    expect(m.streamImportEvents).toHaveBeenLastCalledWith('S1', expect.any(Function), expect.any(AbortSignal));
    expect(await within(dialog).findByRole('button', { name: 'Cancel import' })).toBeEnabled();
  });

  it('still closes with Escape after navigating into a folder (focused entry removed)', async () => {
    const user = setupUser();
    renderApp('/captures');
    await user.click((await screen.findAllByRole('button', { name: 'Import folder' }))[0] as HTMLElement);
    const dialog = await screen.findByRole('dialog', { name: 'Import a folder' });
    await user.click(await within(dialog).findByRole('button', { name: /office/ }));
    await within(dialog).findByText('ring_00001_20261108.pcapng');
    // Focus fell back to <body>: Tab brings it back inside the dialog.
    await user.tab();
    expect(dialog.contains(document.activeElement)).toBe(true);
    (document.activeElement as HTMLElement).blur();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('reports a failed import', async () => {
    const stream = mockStream();
    await startTwoGroupImport();
    const dialog = await screen.findByRole('dialog', { name: 'Import progress' });
    stream.emit({ type: 'failed', message: 'disk full' });
    expect(await within(dialog).findByText('Import failed')).toBeInTheDocument();
    // The raw backend message is not shown (technical, English only).
    expect(within(dialog).queryByText('disk full')).not.toBeInTheDocument();
    expect(within(dialog).getByText('Details in the application log.')).toBeInTheDocument();
  });

  it('explains a refused start when too many imports run', async () => {
    m.startImport.mockRejectedValue(
      new ApiError(409, 'urn:netsift:problem:too-many-imports', 'Too many imports running; wait for one to end'),
    );
    const user = setupUser();
    renderApp('/captures');
    await user.click((await screen.findAllByRole('button', { name: 'Import folder' }))[0] as HTMLElement);
    const dialog = await screen.findByRole('dialog', { name: 'Import a folder' });
    await within(dialog).findByText('office');
    await user.click(within(dialog).getByRole('button', { name: 'Select this folder' }));
    await screen.findByText('Step 2 of 3: Review');
    const review = screen.getByRole('dialog', { name: 'Import a folder' });
    const startButton = await within(review).findByRole('button', { name: 'Start import' });
    await waitFor(() => {
      expect(startButton).toBeEnabled();
    });
    await user.click(startButton);
    const alert = await within(review).findByRole('alert');
    expect(alert).toHaveTextContent(
      'Import could not start: Too many imports running; wait for one of them to finish.',
    );
    expect(screen.getByRole('dialog', { name: 'Import a folder' })).toBeInTheDocument();
  });

  it('explains a path outside the allowed roots', async () => {
    m.scanImport.mockRejectedValue(
      new ApiError(403, 'urn:netsift:problem:forbidden', 'path outside the allowed roots'),
    );
    const user = setupUser();
    renderApp('/captures');
    await user.click((await screen.findAllByRole('button', { name: 'Import folder' }))[0] as HTMLElement);
    const dialog = await screen.findByRole('dialog', { name: 'Import a folder' });
    await within(dialog).findByText('office');
    await user.click(within(dialog).getByRole('button', { name: 'Select this folder' }));
    expect(
      await screen.findByText('Scan failed: This path is outside the folders the server is allowed to read'),
    ).toBeInTheDocument();
  });

  it('closes with Escape and returns to the sessions list', async () => {
    const user = setupUser();
    renderApp('/captures');
    await user.click((await screen.findAllByRole('button', { name: 'Import file' }))[0] as HTMLElement);
    const dialog = await screen.findByRole('dialog', { name: 'Import a file' });
    // File mode: a file must be chosen before going on.
    const select = within(dialog).getByRole('button', { name: 'Select file' });
    expect(select).toBeDisabled();
    await user.click(await within(dialog).findByRole('button', { name: /single\.pcap/ }));
    expect(select).toBeEnabled();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('uses the native picker when the platform provides one (desktop extension point)', async () => {
    const picker = vi.fn(() => Promise.resolve('/home/user/caps'));
    setNativePicker(picker);
    const user = setupUser();
    renderApp('/captures');
    await user.click((await screen.findAllByRole('button', { name: 'Import folder' }))[0] as HTMLElement);
    await user.click(await screen.findByRole('button', { name: 'Choose a folder' }));
    expect(picker).toHaveBeenCalledWith('folder');
    await screen.findByText('Step 2 of 3: Review');
    expect(m.scanImport).toHaveBeenCalledWith({ path: '/home/user/caps', recursive: false }, expect.anything());
    expect(m.browse).not.toHaveBeenCalled();
  });

  it('adds chunks to a finished session and explains a refusal', async () => {
    mockStream();
    m.listSessions.mockResolvedValue(
      page([session({ id: 'S9', name: 'office-uplink' }), session({ id: 'S8', name: 'busy', state: 'importing' })]),
    );
    m.appendChunks.mockRejectedValueOnce(
      new ApiError(409, 'urn:netsift:problem:append-overlap', 'ring_00001_20261108.pcapng'),
    );
    m.appendChunks.mockResolvedValueOnce({ session_id: 'S9' });
    const user = setupUser();
    renderApp('/captures');
    await user.click(await screen.findByRole('button', { name: 'Add chunks to office-uplink' }));
    // A session being imported takes no chunks.
    expect(screen.queryByRole('button', { name: 'Add chunks to busy' })).not.toBeInTheDocument();

    // Step 1: a folder by default, a file on demand.
    let dialog = await screen.findByRole('dialog', { name: 'Add chunks to office-uplink' });
    expect(within(dialog).getByRole('radio', { name: 'Folder' })).toBeChecked();
    await user.click(within(dialog).getByRole('radio', { name: 'File' }));
    expect(within(dialog).getByRole('button', { name: 'Select file' })).toBeDisabled();
    await user.click(within(dialog).getByRole('radio', { name: 'Folder' }));
    await user.click(await within(dialog).findByRole('button', { name: /office/ }));
    await within(dialog).findByText('ring_00001_20261108.pcapng');
    await user.click(within(dialog).getByRole('button', { name: 'Select this folder' }));

    // Step 2: no session name, the rule of the junction.
    dialog = await screen.findByRole('dialog', { name: 'Add chunks to office-uplink' });
    expect(dialog).toHaveAccessibleDescription('Step 2 of 3: Review');
    await within(dialog).findAllByTestId('scan-group');
    expect(within(dialog).queryByLabelText('Session name')).not.toBeInTheDocument();
    expect(within(dialog).getByText(/already in the session are skipped/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Add chunks' }));
    expect(
      await within(dialog).findByText('ring_00001_20261108.pcapng starts before the end of the session.'),
    ).toBeInTheDocument();
    expect(m.appendChunks).toHaveBeenCalledWith('S9', { path: '/captures/office', group_ids: [0], recursive: false });

    // Accepted: the progress of the session is followed like an import.
    await user.click(within(dialog).getByRole('button', { name: 'Add chunks' }));
    await screen.findByRole('dialog', { name: 'Import progress' });
    expect(m.streamImportEvents).toHaveBeenCalledWith('S9', expect.any(Function), expect.any(AbortSignal));
    expect(m.startImport).not.toHaveBeenCalled();
  });
  it('watches the folder of a session or of a new import (ADR-041)', async () => {
    const one = twoGroupScan();
    m.scanImport.mockResolvedValue({ ...one, groups: one.groups.slice(0, 1) });
    m.listSessions.mockResolvedValue(page([session({ id: 'S9', name: 'office-uplink' })]));
    m.startWatch.mockRejectedValueOnce(new ApiError(409, 'urn:netsift:problem:conflict', 'already watched'));
    const user = setupUser();
    renderApp('/captures');

    // From the session: the watch adds the chunks itself, no import progress.
    await user.click(await screen.findByRole('button', { name: 'Add chunks to office-uplink' }));
    let dialog = await screen.findByRole('dialog', { name: 'Add chunks to office-uplink' });
    await user.click(await within(dialog).findByRole('button', { name: /office/ }));
    await within(dialog).findByText('ring_00001_20261108.pcapng');
    await user.click(within(dialog).getByRole('button', { name: 'Select this folder' }));
    dialog = await screen.findByRole('dialog', { name: 'Add chunks to office-uplink' });
    await within(dialog).findAllByTestId('scan-group');
    await user.click(within(dialog).getByRole('checkbox', { name: /Watch the folder/ }));
    expect(within(dialog).getByText(/newest file is read once/)).toBeInTheDocument();
    await user.selectOptions(within(dialog).getByLabelText('Add new chunks at most'), '300');
    await user.click(within(dialog).getByRole('button', { name: 'Start watching' }));
    expect(await within(dialog).findByText(/The watch could not start/)).toBeInTheDocument();
    m.startWatch.mockResolvedValueOnce({
      path: '/captures/office',
      active: true,
      interval_s: 300,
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
    });
    await user.click(within(dialog).getByRole('button', { name: 'Start watching' }));
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(m.startWatch).toHaveBeenLastCalledWith('S9', { path: '/captures/office', interval_s: 300, settle_s: null });
    expect(m.appendChunks).not.toHaveBeenCalled();

    // A new import that starts a watch: no group ids, the watch settings.
    mockStream();
    await user.click((await screen.findAllByRole('button', { name: 'Import folder' }))[0] as HTMLElement);
    dialog = await screen.findByRole('dialog', { name: 'Import a folder' });
    await user.click(await within(dialog).findByRole('button', { name: /office/ }));
    await within(dialog).findByText('ring_00001_20261108.pcapng');
    await user.click(within(dialog).getByRole('button', { name: 'Select this folder' }));
    dialog = await screen.findByRole('dialog', { name: 'Import a folder' });
    await within(dialog).findAllByTestId('scan-group');
    await user.click(within(dialog).getByRole('checkbox', { name: /Watch the folder/ }));
    expect(within(dialog).getByText(/Closed chunks are imported now/)).toBeInTheDocument();
    // Subfolders cannot be watched.
    await user.click(within(dialog).getByRole('checkbox', { name: 'Include subfolders' }));
    expect(within(dialog).queryByRole('checkbox', { name: /Watch the folder/ })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('checkbox', { name: 'Include subfolders' }));
    await within(dialog).findAllByTestId('scan-group');
    await user.click(within(dialog).getByRole('button', { name: 'Start watching' }));
    await screen.findByRole('dialog', { name: 'Import progress' });
    expect(m.startImport).toHaveBeenCalledWith({
      path: '/captures/office',
      group_ids: [],
      name: 'office',
      recursive: false,
      watch: { interval_s: 60, settle_s: null },
    });
  });
});
