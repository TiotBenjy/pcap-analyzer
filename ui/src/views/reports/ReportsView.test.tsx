import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../api/client';
import * as exportsApi from '../../api/exports';
import * as queries from '../../api/queries';
import * as reportsApi from '../../api/reports';
import * as api from '../../api/sessions';
import type { ReportJob } from '../../api/types/ReportJob';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';

vi.mock('../../api/sessions');
vi.mock('../../api/reports', async (importOriginal) => ({
  ...(await importOriginal<typeof reportsApi>()),
  startReport: vi.fn(),
  listReports: vi.fn(),
  cancelReport: vi.fn(),
}));
vi.mock('../../api/exports', async (importOriginal) => ({
  ...(await importOriginal<typeof exportsApi>()),
  openExportFolder: vi.fn(),
  deliversByFolder: vi.fn(),
}));
vi.mock('../../api/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof queries>()),
  useServerInfo: vi.fn(),
}));

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;

function job(over: Partial<ReportJob> = {}): ReportJob {
  return {
    id: '01JC0FFEE0000000000000JOB1',
    session_id: ID,
    kind: 'technical',
    lang: 'fr',
    format: 'html',
    sections: [],
    from_us: null,
    to_us: null,
    show_credentials: false,
    state: 'done',
    file_name: 'netsift-01jc0ffe-technical-fr-00000job1.html',
    folder: '/data/exports',
    path: '/data/exports/netsift-01jc0ffe-technical-fr-00000job1.html',
    steps_done: 12,
    steps_total: 12,
    findings: 3,
    bytes_written: 52_000,
    error: null,
    created_at_us: T0,
    ...over,
  };
}

function serverInfo(readOnly: boolean) {
  vi.mocked(queries.useServerInfo).mockReturnValue({ data: { read_only: readOnly } } as ReturnType<typeof queries.useServerInfo>);
}

beforeEach(() => {
  vi.clearAllMocks();
  setViewportWide(true);
  serverInfo(false);
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  vi.mocked(reportsApi.listReports).mockResolvedValue([]);
  vi.mocked(reportsApi.startReport).mockResolvedValue(job({ state: 'running', steps_done: 0, steps_total: 0 }));
  vi.mocked(exportsApi.deliversByFolder).mockReturnValue(false);
  vi.mocked(exportsApi.openExportFolder).mockResolvedValue(undefined);
});

describe('Reports view', () => {
  it('shows the reason of a session the server cannot read instead of the form', async () => {
    vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready', problem: 'urn:netsift:problem:session-too-new' }));
    renderApp(`/sessions/${ID}/reports`);
    expect(
      await screen.findByText('This session was created by a newer version of NetSift. Update the application to open it.'),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Generate' })).not.toBeInTheDocument();
    expect(reportsApi.listReports).not.toHaveBeenCalled();
  });

  it('generates the summary with its defaults, secrets hidden', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/reports`);
    expect(await screen.findByText('No report yet')).toBeInTheDocument();
    expect(screen.getByRole('radio', { name: 'Summary' })).toBeChecked();
    expect(screen.getByRole('radio', { name: 'English' })).toBeChecked();
    expect(screen.getByRole('radio', { name: 'HTML' })).toBeChecked();
    expect(screen.getByRole('switch', { name: 'Show credentials' })).toHaveAttribute('aria-checked', 'false');
    expect(screen.queryByText('Sections')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    await waitFor(() => {
      expect(reportsApi.startReport).toHaveBeenCalledWith(ID, { kind: 'summary', lang: 'en', format: 'html', show_credentials: false });
    });
  });

  it('sends the sections, the language and the credentials option of a technical report', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/reports`);
    await screen.findByText('No report yet');
    await user.click(screen.getByText('Technical'));
    await user.click(screen.getByText('French'));
    await user.click(screen.getByRole('checkbox', { name: 'Appendix' }));
    await user.click(screen.getByRole('switch', { name: 'Show credentials' }));
    expect(screen.getByRole('note')).toHaveTextContent('passwords and hashes in clear');
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    await waitFor(() => {
      expect(reportsApi.startReport).toHaveBeenCalledWith(ID, {
        kind: 'technical',
        lang: 'fr',
        format: 'html',
        show_credentials: true,
        sections: ['findings', 'sources', 'traffic', 'web', 'files', 'messaging', 'local', 'indicators', 'credentials'],
      });
    });

    // No section: nothing to write.
    await user.click(screen.getByRole('button', { name: 'None' }));
    expect(screen.getByRole('alert')).toHaveTextContent('At least one section is needed.');
    expect(screen.getByRole('button', { name: 'Generate' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'All' }));
    expect(screen.getByRole('button', { name: 'Generate' })).toBeEnabled();
  });

  it('writes a PDF when the format is chosen', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/reports`);
    await screen.findByText('No report yet');
    expect(screen.getByText('A single self-contained file, read in a web browser.')).toBeInTheDocument();
    await user.click(screen.getByText('PDF', { exact: true }));
    expect(screen.getByRole('radio', { name: 'PDF' })).toBeChecked();
    expect(screen.getByText('A4 pages with page numbers, to print or send.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    await waitFor(() => {
      expect(reportsApi.startReport).toHaveBeenCalledWith(ID, expect.objectContaining({ kind: 'summary', format: 'pdf' }));
    });
  });

  it('uses the active time range unless the whole session is chosen', async () => {
    const user = setupUser();
    const range = { fromUs: T0 + 60_000_000, toUs: T0 + 120_000_000 };
    renderApp(`/sessions/${ID}/reports?from_us=${range.fromUs}&to_us=${range.toUs}`);
    await screen.findByText('No report yet');
    expect(screen.getByRole('radio', { name: 'Time range' })).toBeChecked();
    // The hint gives the period, without repeating the choice of the scope control.
    expect(screen.getAllByText(/^Period: /)).toHaveLength(1);
    expect(screen.queryByText(/^(Whole session|Time range): /)).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    await waitFor(() => {
      expect(reportsApi.startReport).toHaveBeenLastCalledWith(ID, expect.objectContaining({ from_us: range.fromUs, to_us: range.toUs }));
    });
    await user.click(screen.getByText('Whole session', { exact: true }));
    expect(screen.getAllByText(/^Period: /)).toHaveLength(1);
    expect(screen.getAllByText('Whole session', { exact: true })).toHaveLength(1);
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    await waitFor(() => {
      expect(reportsApi.startReport).toHaveBeenCalledTimes(2);
    });
    expect(vi.mocked(reportsApi.startReport).mock.lastCall?.[1]).not.toHaveProperty('from_us');
  });

  it('lists the reports: progress, cancel, download in the browser', async () => {
    const user = setupUser();
    vi.mocked(reportsApi.listReports).mockResolvedValue([
      job({ id: '01JC0FFEE0000000000000JOB2', kind: 'summary', lang: 'en', state: 'running', steps_done: 3, steps_total: 9, findings: null, path: null }),
      job({
        show_credentials: true,
        from_us: T0,
        to_us: T0 + 1,
        format: 'pdf',
        file_name: 'netsift-01jc0ffe-technical-fr-00000job1.pdf',
      }),
    ]);
    vi.mocked(reportsApi.cancelReport).mockResolvedValue(job({ state: 'cancelled' }));
    renderApp(`/sessions/${ID}/reports`);
    const list = await screen.findByRole('list', { name: 'Reports of the session' });
    expect(within(list).getByText('Summary in English')).toBeInTheDocument();
    expect(within(list).getByText('Technical report in French')).toBeInTheDocument();
    expect(within(list).getByText('Writing, step 3 of 9')).toBeInTheDocument();
    expect(within(list).getByText('Credentials shown')).toBeInTheDocument();
    expect(within(list).getByText('Time range')).toBeInTheDocument();
    expect(within(list).getByText('PDF')).toBeInTheDocument();
    expect(within(list).getByText('HTML')).toBeInTheDocument();
    expect(within(list).getByText(/^3 findings/)).toBeInTheDocument();
    const download = within(list).getByRole('link', { name: 'Download' });
    expect(download).toHaveAttribute('href', '/api/v1/reports/01JC0FFEE0000000000000JOB1/file');
    // Never rendered in the application.
    expect(document.querySelector('iframe, object, embed')).toBeNull();
    await user.click(within(list).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => {
      expect(reportsApi.cancelReport).toHaveBeenCalledWith('01JC0FFEE0000000000000JOB2');
    });
  });

  it('opens the file and its folder with the system on the desktop', async () => {
    const user = setupUser();
    vi.mocked(exportsApi.deliversByFolder).mockReturnValue(true);
    vi.mocked(reportsApi.listReports).mockResolvedValue([job()]);
    renderApp(`/sessions/${ID}/reports`);
    await user.click(await screen.findByRole('button', { name: 'Open report' }));
    expect(exportsApi.openExportFolder).toHaveBeenCalledWith(job().path);
    await user.click(screen.getByRole('button', { name: 'Open folder' }));
    expect(exportsApi.openExportFolder).toHaveBeenLastCalledWith('/data/exports');
    expect(screen.queryByRole('link', { name: 'Download' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Copy File' })).toBeInTheDocument();
  });

  it('explains a failure, a busy server and a read-only server', async () => {
    const user = setupUser();
    vi.mocked(reportsApi.listReports).mockResolvedValue([
      job({ state: 'failed', error: { type: 'urn:netsift:problem:internal', title: 'Internal error', status: 500, detail: null } }),
    ]);
    vi.mocked(reportsApi.startReport).mockRejectedValue(new ApiError(409, reportsApi.TOO_MANY_REPORTS, 'Too many reports running'));
    renderApp(`/sessions/${ID}/reports`);
    expect(await screen.findByText('Failed: the report could not be written.')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Generate' }));
    expect(await screen.findByText('Two reports are already being written; wait for one of them to finish.')).toBeInTheDocument();
  });

  it('says when the list cannot be loaded', async () => {
    vi.mocked(reportsApi.listReports).mockRejectedValue(new ApiError(500, 'urn:netsift:problem:internal', 'Internal error'));
    renderApp(`/sessions/${ID}/reports`);
    expect(await screen.findByText('The reports could not be loaded')).toBeInTheDocument();
  });

  it('cannot write on a read-only server', async () => {
    serverInfo(true);
    renderApp(`/sessions/${ID}/reports`);
    const button = await screen.findByRole('button', { name: 'Generate' });
    expect(button).toBeDisabled();
    expect(screen.getAllByText('The server is read-only: reports cannot be written.').length).toBeGreaterThan(0);
  });
});
