import { screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as client from '../../api/client';
import { ApiError } from '../../api/client';
import * as api from '../../api/sessions';
import { resetImportTracker } from '../../app/importTracker';
import { getLastSessionId, rememberSession } from '../../app/session';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof client>()),
  apiGet: vi.fn(),
}));
// Some navigations end on the Overview: its charts would import ECharts (about 2 s) mid-test.
vi.mock('../../components/Chart', () => ({ Chart: () => null }));

const m = vi.mocked(api);
let user: ReturnType<typeof setupUser>;

beforeEach(() => {
  vi.resetAllMocks();
  user = setupUser();
  vi.mocked(client.apiGet).mockResolvedValue({ version: 'test', read_only: false, can_browse: true, status: 'ok' });
  resetImportTracker();
  setViewportWide(true);
});
afterEach(() => {
  setViewportWide(false);
});

describe('Captures view', () => {
  it('lists the sessions in a table with state, sizes and anomalies', async () => {
    m.listSessions.mockResolvedValue(
      page([session(), session({ id: 'S2', name: 'dmz-tap', state: 'incomplete', anomaly_count: 0 })]),
    );
    renderApp('/captures');
    const table = await screen.findByRole('table', { name: 'Sessions' });
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(within(table).getByText('office-uplink')).toHaveAttribute('title', 'office-uplink');
    expect(within(table).getByText('Ready')).toBeInTheDocument();
    expect(within(table).getByText('Incomplete')).toBeInTheDocument();
    expect(within(table).getAllByText('50.0 MiB')).toHaveLength(2);
    expect(within(table).getAllByText('123,456')).toHaveLength(2);
    expect(screen.getByRole('button', { name: 'Import folder' })).toBeEnabled();
  });

  it('shows the folder watches with their state and stops them', async () => {
    const watch = {
      path: '/captures/office',
      active: true,
      interval_s: 60,
      settle_s: 0,
      started_us: 1_700_000_000_000_000,
      last_pass_us: 1_700_000_100_000_000,
      last_append_us: null,
      appends: 1,
      chunks_added: 3,
      pending: 2,
      open_file: 'ring_00012_20261110120000.pcapng',
      appending: false,
      finishing: false,
      error: null,
    };
    m.listSessions.mockResolvedValue(
      page([
        session({ watch }),
        session({
          id: 'S2',
          name: 'dmz-tap',
          watch: { ...watch, path: '/captures/dmz', active: false, error: { code: 'append-overlap', file: 'dmz_9.pcap' } },
        }),
      ]),
    );
    m.stopWatch.mockResolvedValue(undefined);
    renderApp('/captures');
    const panel = await screen.findByRole('list', { name: 'Folder watches' });
    const rows = within(panel).getAllByTestId('watch-row');
    expect(rows).toHaveLength(2);
    const [active, failed] = rows as [HTMLElement, HTMLElement];
    expect(within(active).getByText('Watching')).toBeInTheDocument();
    expect(within(active).getByText('/captures/office')).toBeInTheDocument();
    expect(within(active).getByText('3 chunks added')).toBeInTheDocument();
    expect(within(active).getByText('2 new files waiting')).toBeInTheDocument();
    expect(within(active).getByTitle('ring_00012_20261110120000.pcapng')).toBeInTheDocument();
    expect(within(failed).getByText('Stopped on an error')).toBeInTheDocument();
    expect(within(failed).getByRole('status')).toHaveTextContent('dmz_9.pcap starts before the end of the session.');
    // The table marks the watched session.
    const table = screen.getByRole('table', { name: 'Sessions' });
    expect(within(table).getAllByRole('img', { name: 'Folder watch active' })).toHaveLength(1);

    await user.click(within(active).getByRole('button', { name: 'Stop watching the folder of office-uplink' }));
    await waitFor(() => {
      expect(m.stopWatch).toHaveBeenCalledWith('01JC0FFEE0000000000000000A');
    });
    expect(within(failed).getByRole('button', { name: 'Dismiss the stopped watch of dmz-tap' })).toBeEnabled();
  });

  it('finishes a folder watch and shows when it is finished', async () => {
    const watch = {
      path: '/captures/office',
      active: true,
      interval_s: 60,
      settle_s: 0,
      started_us: 1_700_000_000_000_000,
      last_pass_us: 1_700_000_100_000_000,
      last_append_us: null,
      appends: 1,
      chunks_added: 3,
      pending: 0,
      open_file: 'ring.pcap2',
      appending: false,
      finishing: false,
      error: null,
    };
    m.listSessions.mockResolvedValue(
      page([
        session({ watch }),
        session({ id: 'S2', name: 'dmz-tap', watch: { ...watch, finishing: true } }),
        session({ id: 'S3', name: 'lab', watch: { ...watch, active: false, finishing: true, pending: 1 } }),
      ]),
    );
    m.finishWatch.mockResolvedValue({ ...watch, finishing: true });
    renderApp('/captures');
    const panel = await screen.findByRole('list', { name: 'Folder watches' });
    const [active, finishing, finished] = within(panel).getAllByTestId('watch-row') as [HTMLElement, HTMLElement, HTMLElement];
    // Finishing: the last chunks are added, it can still be stopped, not finished twice.
    expect(within(finishing).getByText('Finishing')).toBeInTheDocument();
    expect(within(finishing).getByText('Adding the last chunks once they stop changing, waiting at most 1 min for files that still change.')).toBeInTheDocument();
    expect(within(finishing).queryByRole('button', { name: /^Finish the watch/ })).not.toBeInTheDocument();
    expect(within(finishing).getByRole('button', { name: 'Stop watching the folder of dmz-tap' })).toBeEnabled();
    // Finished: what was left out, and dismissed like a stopped watch.
    expect(within(finished).getByText('Finished')).toBeInTheDocument();
    expect(within(finished).getByText('1 file still changing, not added')).toBeInTheDocument();
    expect(within(finished).getByRole('button', { name: 'Dismiss the stopped watch of lab' })).toBeEnabled();
    expect(within(finished).queryByRole('button', { name: /^Finish the watch/ })).not.toBeInTheDocument();

    await user.click(
      within(active).getByRole('button', { name: 'Finish the watch of office-uplink: add the last chunks, then stop' }),
    );
    await waitFor(() => {
      expect(m.finishWatch).toHaveBeenCalledWith('01JC0FFEE0000000000000000A');
    });
    expect(m.stopWatch).not.toHaveBeenCalled();
  });

  it('marks a session the server cannot read', async () => {
    m.listSessions.mockResolvedValue(page([session({ packets: 0, problem: 'urn:netsift:problem:session-too-new' })]));
    renderApp('/captures');
    const table = await screen.findByRole('table', { name: 'Sessions' });
    expect(within(table).getByText('Unreadable')).toHaveAttribute(
      'title',
      'This session was created by a newer version of NetSift. Update the application to open it.',
    );
    expect(within(table).queryByText('Ready')).not.toBeInTheDocument();
  });

  const endless = (params: { limit?: number; cursor?: string | null } | undefined) =>
    Promise.resolve({
      items: Array.from({ length: params?.limit ?? 1000 }, (_, i) => session({ id: `S${params?.cursor ?? ''}-${i}` })),
      next_cursor: `${params?.cursor ?? ''}x`,
      total_estimate: 9000,
    });

  it('warns when the list stops at its limit', async () => {
    m.listSessions.mockImplementation(endless);
    renderApp('/captures');
    expect(
      await screen.findByText('Only the 5,000 most recent sessions are listed. Delete older sessions to see the others.'),
    ).toBeInTheDocument();
    expect(m.listSessions).toHaveBeenCalledTimes(5);
  });

  it('does not suggest deleting sessions on a read-only server', async () => {
    vi.mocked(client.apiGet).mockResolvedValue({ version: 'test', read_only: true, can_browse: true, status: 'ok' });
    m.listSessions.mockImplementation(endless);
    renderApp('/captures');
    await screen.findByTestId('read-only-note');
    expect(await screen.findByText('Only the 5,000 most recent sessions are listed.')).toBeInTheDocument();
    expect(screen.queryByText(/Delete older sessions/)).not.toBeInTheDocument();
  });

  it('offers no chunk adding for a session the server cannot read', async () => {
    m.listSessions.mockResolvedValue(
      page([
        session({ id: 'A', name: 'readable' }),
        session({ id: 'B', name: 'newer', problem: 'urn:netsift:problem:session-too-new' }),
      ]),
    );
    renderApp('/captures');
    expect(await screen.findByRole('button', { name: 'Add chunks to readable' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add chunks to newer' })).not.toBeInTheDocument();
  });

  it('shows no truncation note for a complete list', async () => {
    m.listSessions.mockResolvedValue(page([session()]));
    renderApp('/captures');
    await screen.findByRole('table', { name: 'Sessions' });
    expect(screen.queryByText(/most recent sessions are listed/)).not.toBeInTheDocument();
  });

  it('shows no watch panel without watches', async () => {
    m.listSessions.mockResolvedValue(page([session()]));
    renderApp('/captures');
    await screen.findByRole('table', { name: 'Sessions' });
    expect(screen.queryByRole('list', { name: 'Folder watches' })).not.toBeInTheDocument();
  });

  it('switches to stacked cards below 768 px', async () => {
    setViewportWide(false);
    m.listSessions.mockResolvedValue(page([session()]));
    renderApp('/captures');
    const list = await screen.findByRole('list', { name: 'Sessions' });
    expect(within(list).getByRole('button', { name: 'office-uplink' })).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('shows an explicit empty state with the import actions', async () => {
    m.listSessions.mockResolvedValue(page([]));
    renderApp('/captures');
    expect(await screen.findByText('No capture imported')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Import folder' })).toHaveLength(2);
  });

  it('shows an error state with retry', async () => {
    m.listSessions.mockRejectedValueOnce(new Error('boom')).mockResolvedValue(page([session()]));
    renderApp('/captures');
    expect(await screen.findByText('Sessions could not be loaded')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('table', { name: 'Sessions' })).toBeInTheDocument();
  });

  it('opens the session overview when a row is clicked', async () => {
    m.listSessions.mockResolvedValue(page([session()]));
    m.getSession.mockResolvedValue(session());
    const { router } = renderApp('/captures');
    await user.click(await screen.findByText('office-uplink'));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe('/sessions/01JC0FFEE0000000000000000A/overview');
    });
  });

  it('renames a session from its dialog', async () => {
    const s = session();
    m.listSessions.mockResolvedValue(page([s]));
    m.renameSession.mockResolvedValue({ ...s, name: 'hq-uplink' });
    const { router } = renderApp('/captures');
    await user.click(await screen.findByRole('button', { name: 'Rename office-uplink' }));
    const dialog = screen.getByRole('dialog', { name: 'Rename session' });
    const input = within(dialog).getByLabelText('Name');
    expect(input).toHaveFocus();
    await user.clear(input);
    await user.type(input, 'hq-uplink{Enter}');
    expect(m.renameSession).toHaveBeenCalledWith(s.id, 'hq-uplink');
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });
    expect(screen.getByText('hq-uplink')).toBeInTheDocument();
    // The action does not trigger the row navigation.
    expect(router.state.location.pathname).toBe('/captures');
  });

  it('deletes a session only after confirmation', async () => {
    const s = session();
    rememberSession(s.id);
    m.listSessions.mockResolvedValue(page([s]));
    m.deleteSession.mockResolvedValue(undefined);
    renderApp('/captures');

    // Escape cancels, focus starts on Cancel.
    await user.click(await screen.findByRole('button', { name: 'Delete office-uplink' }));
    const dialog = screen.getByRole('dialog', { name: 'Delete session' });
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus();
    expect(dialog).toHaveTextContent('source capture files are not modified');
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(m.deleteSession).not.toHaveBeenCalled();

    await user.click(screen.getByRole('button', { name: 'Delete office-uplink' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
    expect(m.deleteSession).toHaveBeenCalledWith(s.id);
    await waitFor(() => {
      expect(screen.queryByText('office-uplink')).not.toBeInTheDocument();
    });
    expect(getLastSessionId()).toBeNull();
  });

  it('reconnects to an importing session whose progress stream was lost', async () => {
    const s = session({ state: 'importing' });
    m.listSessions.mockResolvedValue(page([s]));
    m.streamImportEvents.mockResolvedValue(undefined); // ends without a final event: lost
    renderApp('/captures');
    const action = await screen.findByRole('button', { name: 'Show the import progress of office-uplink' });
    expect(screen.queryByRole('button', { name: 'Delete office-uplink' })).not.toBeInTheDocument();
    await user.click(action);
    const dialog = await screen.findByRole('dialog', { name: 'Import progress' });
    expect(await within(dialog).findByText('Connection lost')).toBeInTheDocument();
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('button', { name: 'Show the import progress of office-uplink' }));
    await waitFor(() => {
      expect(m.streamImportEvents).toHaveBeenCalledTimes(2);
    });
  });

  it('shows translated errors with the raw message as a detail', async () => {
    const s = session();
    m.listSessions.mockResolvedValue(page([s]));
    m.renameSession.mockRejectedValue(new ApiError(409, 'urn:netsift:problem:conflict', 'import running'));
    renderApp('/captures');
    await user.click(await screen.findByRole('button', { name: 'Rename office-uplink' }));
    await user.type(screen.getByRole('textbox', { name: 'Name' }), 'x{Enter}');
    const alert = await within(screen.getByRole('dialog')).findByRole('alert');
    expect(alert).toHaveTextContent('Rename failed: Conflict with an operation in progress');
    expect(alert).toHaveTextContent('import running');
  });

  it('keeps focus inside a dialog with Tab', async () => {
    m.listSessions.mockResolvedValue(page([session()]));
    renderApp('/captures');
    await user.click(await screen.findByRole('button', { name: 'Delete office-uplink' }));
    const dialog = screen.getByRole('dialog');
    for (let i = 0; i < 5; i++) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.tab({ shift: true });
    expect(dialog.contains(document.activeElement)).toBe(true);
  });
});
