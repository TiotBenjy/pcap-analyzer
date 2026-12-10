import '../../i18n';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../api/client';
import * as exportFilesApi from '../../api/exportFiles';
import * as exportsApi from '../../api/exports';
import * as queries from '../../api/queries';
import type { ExportFileList } from '../../api/types/ExportFileList';
import type { ServerInfo } from '../../api/types/ServerInfo';
import i18n from '../../i18n';
import { formatTimestamp } from '../../lib/format';
import { setupUser } from '../../test/user';
import { ExportFilesCard } from './ExportFilesCard';

vi.mock('../../api/exportFiles', async (importOriginal) => ({
  ...(await importOriginal<typeof exportFilesApi>()),
  listExportFiles: vi.fn(),
  deleteExportFile: vi.fn(),
}));
vi.mock('../../api/exports', async (importOriginal) => ({
  ...(await importOriginal<typeof exportsApi>()),
  openExportFolder: vi.fn(),
  deliversByFolder: vi.fn(),
}));
vi.mock('../../api/queries', () => ({ useServerInfo: vi.fn() }));

const PCAP = 'netsift-01jc0ffe-session-k2m3n4p5.pcapng';
const PDF = 'netsift-01jc0ffe-technical-fr-v1w2x3y4.pdf';
const MODIFIED = new Date(2026, 10, 8, 14, 3, 12).getTime() * 1000;

const LIST: ExportFileList = {
  folder: '/data/exports',
  files: [
    { name: PDF, kind: 'report_pdf', size: 2048, modified_at_us: MODIFIED },
    { name: PCAP, kind: 'pcap', size: 1_500_000, modified_at_us: null },
  ],
  total: 2,
};

function serverInfo(readOnly: boolean) {
  vi.mocked(queries.useServerInfo).mockReturnValue({
    data: { read_only: readOnly } as ServerInfo,
  } as ReturnType<typeof queries.useServerInfo>);
}

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ExportFilesCard />
    </QueryClientProvider>,
  );
}

/** The list (cards: jsdom matches no media query, so the narrow layout is drawn). */
async function table() {
  return screen.findByRole('list', { name: 'Exported files' });
}

describe('ExportFilesCard', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
    vi.mocked(exportFilesApi.listExportFiles).mockResolvedValue(LIST);
    vi.mocked(exportFilesApi.deleteExportFile).mockResolvedValue(undefined);
    vi.mocked(exportsApi.deliversByFolder).mockReturnValue(false);
    vi.mocked(exportsApi.openExportFolder).mockResolvedValue(undefined);
    serverInfo(false);
  });
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('lists the files with their type, size and date, and downloads them in web mode', async () => {
    renderCard();
    const rows = within(await table()).getAllByRole('listitem');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('PDF report');
    expect(rows[0]).toHaveTextContent('2.0 KiB');
    expect(rows[0]).toHaveTextContent(formatTimestamp(MODIFIED));
    expect(rows[1]).toHaveTextContent('PCAP');
    const download = within(rows[0] as HTMLElement).getByRole('link', { name: `Download ${PDF}` });
    expect(download).toHaveAttribute('href', `/api/v1/export-files/${PDF}`);
    expect(download).toHaveAttribute('download', PDF);
    expect(screen.queryByRole('button', { name: 'Open folder' })).toBeNull();
  });

  it('opens the folder in the desktop app instead of downloading', async () => {
    vi.mocked(exportsApi.deliversByFolder).mockReturnValue(true);
    const user = setupUser();
    renderCard();
    await table();
    expect(screen.queryByRole('link', { name: `Download ${PDF}` })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Open folder' }));
    expect(exportsApi.openExportFolder).toHaveBeenCalledWith('/data/exports');
  });

  it('deletes a file after a confirmation, Cancel focused first', async () => {
    const user = setupUser();
    renderCard();
    await table();
    await user.click(screen.getByRole('button', { name: `Delete ${PCAP}` }));
    const dialog = screen.getByRole('dialog', { name: 'Delete the file' });
    expect(dialog).toHaveTextContent(`${PCAP} will be deleted from the exports folder.`);
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus();
    expect(exportFilesApi.deleteExportFile).not.toHaveBeenCalled();

    vi.mocked(exportFilesApi.listExportFiles).mockResolvedValue({ ...LIST, files: LIST.files.slice(0, 1), total: 1 });
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    expect(exportFilesApi.deleteExportFile).toHaveBeenCalledWith(PCAP);
    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull();
    });
    await waitFor(() => {
      expect(screen.queryByText(PCAP)).toBeNull();
    });
  });

  it('cancelling the confirmation deletes nothing', async () => {
    const user = setupUser();
    renderCard();
    await table();
    await user.click(screen.getByRole('button', { name: `Delete ${PDF}` }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(exportFilesApi.deleteExportFile).not.toHaveBeenCalled();
  });

  it('explains a refused deletion', async () => {
    const user = setupUser();
    renderCard();
    await table();
    for (const [error, text] of [
      [
        new ApiError(409, exportFilesApi.EXPORT_FILE_BUSY, 'The file is being written'),
        'The file is still being written. Try again once the export or the report is finished.',
      ],
      [
        new ApiError(409, exportFilesApi.EXPORT_FILE_LOCKED, 'The file cannot be deleted'),
        'The file could not be deleted: it may be open in another application.',
      ],
      [new ApiError(404, 'urn:netsift:problem:not-found', 'resource not found'), 'The file no longer exists.'],
    ] as const) {
      vi.mocked(exportFilesApi.deleteExportFile).mockRejectedValueOnce(error);
      await user.click(screen.getByRole('button', { name: `Delete ${PDF}` }));
      const dialog = screen.getByRole('dialog');
      await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
      expect(await within(dialog).findByRole('alert')).toHaveTextContent(text);
      await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    }
  });

  it('disables deletion on a read-only server, with the reason', async () => {
    serverInfo(true);
    renderCard();
    await table();
    const del = screen.getByRole('button', { name: `Delete ${PDF}` });
    expect(del).toBeDisabled();
    expect(del).toHaveAttribute('title', 'Not available: the server is read-only');
  });

  it('shows an empty folder, a long folder and a failed listing', async () => {
    vi.mocked(exportFilesApi.listExportFiles).mockResolvedValue({ folder: '/data/exports', files: [], total: 0 });
    renderCard();
    expect(await screen.findByText('No exported file')).toBeInTheDocument();
    cleanup();

    vi.mocked(exportFilesApi.listExportFiles).mockResolvedValue({ ...LIST, total: 1500 });
    renderCard();
    expect(await screen.findByTestId('export-files-truncated')).toHaveTextContent(
      'The 2 most recent of 1,500 files are listed.',
    );
    cleanup();

    vi.mocked(exportFilesApi.listExportFiles).mockRejectedValue(new ApiError(0, 'network', 'Backend unreachable'));
    renderCard();
    expect(await screen.findByText('The exported files could not be listed')).toBeInTheDocument();
  });

  it('is translated in French', async () => {
    await i18n.changeLanguage('fr');
    renderCard();
    expect(await screen.findByRole('list', { name: 'Fichiers exportés' })).toBeInTheDocument();
    expect(screen.getByText('Rapport PDF')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: `Supprimer ${PCAP}` })).toBeEnabled();
  });

  it('follows a change of language after the list is drawn', async () => {
    renderCard();
    expect(within(await table()).getByText('PDF report')).toBeInTheDocument();
    await act(async () => {
      await i18n.changeLanguage('fr');
    });
    const list = await screen.findByRole('list', { name: 'Fichiers exportés' });
    expect(within(list).getByText('Rapport PDF')).toBeInTheDocument();
    expect(within(list).queryByText('PDF report')).toBeNull();
  });
});
