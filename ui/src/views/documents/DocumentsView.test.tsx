import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as documentsApi from '../../api/documents';
import * as objectsApi from '../../api/objects';
import * as api from '../../api/sessions';
import type { Endpoint } from '../../api/types/Endpoint';
import type { ObjectItem } from '../../api/types/ObjectItem';
import type { ObjectStats } from '../../api/types/ObjectStats';
import { renderApp, setViewportWide } from '../../test/renderApp';
import { page, session } from '../../test/sessionFixtures';
import { setupUser } from '../../test/user';
import { displayName, formatLabel } from './format';

vi.mock('../../api/sessions');
vi.mock('../../api/documents', async (importOriginal) => {
  const actual = await importOriginal<typeof documentsApi>();
  return { ...actual, getDocumentStats: vi.fn(), listDocuments: vi.fn() };
});
vi.mock('../../api/objects', async (importOriginal) => {
  const actual = await importOriginal<typeof objectsApi>();
  return { ...actual, fetchRendition: vi.fn(), downloadObject: vi.fn() };
});

const ID = '01JC0FFEE0000000000000000A';
const T0 = Date.UTC(2026, 10, 8, 10, 0, 0) * 1000;
const SHA = 'cd'.repeat(32);

function endpoint(ip: string): Endpoint {
  return { ip, names: [], category: 'private', country: null };
}

function stats(overrides: Partial<ObjectStats> = {}): ObjectStats {
  return {
    count: 3,
    bytes: 40_960,
    occurrences: 4,
    types: [],
    hosts: [{ host: 'intranet.example.test', count: 2 }],
    categories: [
      { value: 'document', count: 2 },
      { value: 'executable', count: 1 },
    ],
    formats: [
      { value: 'pdf', count: 1 },
      { value: 'docx', count: 1 },
      { value: 'exe', count: 1 },
    ],
    sources: [
      { value: 'http', count: 2 },
      { value: 'ftp', count: 1 },
    ],
    mismatches: 1,
    ...overrides,
  };
}

function item(overrides: Partial<ObjectItem> = {}): ObjectItem {
  return {
    sha256: SHA,
    size: 20_480,
    mime: 'application/pdf',
    declared_type: 'application/pdf',
    width: null,
    height: null,
    thumb: 'none',
    occurrences: 2,
    first_ts_us: T0,
    last_ts_us: T0 + 5_000_000,
    flow_id: '12',
    client: endpoint('192.168.1.91'),
    server: endpoint('198.51.100.91'),
    server_port: 80,
    host: 'intranet.example.test',
    uri: '/docs/annual-report-2026.pdf',
    source: 'http',
    share: null,
    format: 'pdf',
    category: 'document',
    mismatch: false,
    url: 'http://intranet.example.test/docs/annual-report-2026.pdf',
    file_name: 'annual-report-2026-cdcdcdcdcdcd.pdf',
    ...overrides,
  };
}

const MISLEADING = item({
  sha256: 'ef'.repeat(32),
  mime: 'application/vnd.microsoft.portable-executable',
  uri: '/mail/invoice.pdf',
  url: 'http://downloads.example.test/mail/invoice.pdf',
  format: 'exe',
  category: 'executable',
  mismatch: true,
  file_name: 'invoice-efefefefefef.exe.bin',
});

beforeEach(() => {
  setViewportWide(true);
  vi.mocked(api.getSession).mockResolvedValue(session({ state: 'ready' }));
  vi.mocked(documentsApi.getDocumentStats).mockResolvedValue(stats());
  vi.mocked(documentsApi.listDocuments).mockResolvedValue(
    page([item(), MISLEADING, item({ sha256: '12'.repeat(32), source: 'ftp', uri: 'shared/contract.docx', url: null, format: 'docx' })]),
  );
  vi.mocked(objectsApi.downloadObject).mockResolvedValue(undefined);
});

describe('Documents view', () => {
  it('shows the figures and the files with their format, origin and flag', async () => {
    renderApp(`/sessions/${ID}/documents`);
    const summary = await screen.findByTestId('documents-summary');
    expect(await within(summary).findByText('3 formats')).toBeInTheDocument();
    expect(within(summary).getByText('Misleading names')).toBeInTheDocument();
    const list = await screen.findByRole('list', { name: 'Extracted documents' });
    expect(within(list).getAllByText('PDF').length).toBeGreaterThan(0);
    expect(within(list).getAllByText('EXE').length).toBeGreaterThan(0);
    expect(within(list).getByText('Misleading name')).toBeInTheDocument();
    expect(within(list).getAllByText('ftp').length).toBe(1);
  });

  it('expands a file: details, digest and download, never a rendering', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/documents`);
    const list = await screen.findByRole('list', { name: 'Extracted documents' });
    const rows = within(list).getAllByRole('button', { expanded: false });
    await user.click(rows[1] as HTMLElement);
    expect(await screen.findByRole('note')).toHaveTextContent('read as EXE');
    expect(screen.getByText('http://downloads.example.test/mail/invoice.pdf')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /invoice/ })).toBeNull();
    expect(screen.getByText(MISLEADING.sha256)).toBeInTheDocument();
    expect(list.querySelector('img, iframe, object, embed')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Download' }));
    expect(objectsApi.downloadObject).toHaveBeenCalledWith(ID, expect.objectContaining({ sha256: MISLEADING.sha256, file_name: MISLEADING.file_name }));
    expect(objectsApi.fetchRendition).not.toHaveBeenCalled();
  });

  it('shows the share and the path of a file read over SMB', async () => {
    const smb = item({
      sha256: '34'.repeat(32),
      source: 'smb',
      share: '\\\\FILESRV02\\projects\u202E',
      uri: '\\\\FILESRV02\\projects\\reports\\q3-board\u2066.pdf',
      url: null,
      host: null,
    });
    vi.mocked(documentsApi.listDocuments).mockResolvedValue(page([smb]));
    const user = setupUser();
    renderApp(`/sessions/${ID}/documents`);
    const list = await screen.findByRole('list', { name: 'Extracted documents' });
    await user.click(within(list).getAllByRole('button', { expanded: false })[0] as HTMLElement);
    expect(await screen.findByText('Share')).toBeInTheDocument();
    expect(screen.getByText('\\\\FILESRV02\\projects')).toBeInTheDocument();
    expect(screen.getByText('SMB path')).toBeInTheDocument();
    expect(screen.getByText('\\\\FILESRV02\\projects\\reports\\q3-board.pdf')).toBeInTheDocument();
    // The override and the isolate are shown as marks, never left in the page.
    expect(screen.getByRole('img', { name: 'Bidirectional control character U+202E' })).toBeInTheDocument();
    expect(screen.getAllByRole('img', { name: 'Bidirectional control character U+2066' }).length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toMatch(/[\u202e\u2066]/);
  });

  it('sends the filters to the server', async () => {
    const user = setupUser();
    renderApp(`/sessions/${ID}/documents`);
    await screen.findByRole('list', { name: 'Extracted documents' });
    await user.selectOptions(screen.getByLabelText('Category'), 'executable');
    await waitFor(() => {
      expect(documentsApi.listDocuments).toHaveBeenLastCalledWith(ID, expect.objectContaining({ category: 'executable' }), expect.anything(), expect.anything(), null);
    });
    await user.selectOptions(screen.getByLabelText('Protocol'), 'ftp');
    await user.selectOptions(screen.getByLabelText('Size'), 'large');
    await user.click(screen.getByRole('switch', { name: /Misleading names/ }));
    await waitFor(() => {
      expect(documentsApi.listDocuments).toHaveBeenLastCalledWith(
        ID,
        expect.objectContaining({ category: 'executable', source: 'ftp', size: 'large', mismatch: true }),
        expect.anything(),
        expect.anything(),
        null,
      );
    });
    await user.click(screen.getByRole('radio', { name: 'Largest first' }));
    await waitFor(() => {
      expect(documentsApi.listDocuments).toHaveBeenLastCalledWith(ID, expect.objectContaining({ sort: 'size' }), expect.anything(), expect.anything(), null);
    });
    await user.click(screen.getByRole('button', { name: 'Clear filters' }));
    await waitFor(() => {
      expect(documentsApi.listDocuments).toHaveBeenLastCalledWith(ID, { sort: 'size' }, expect.anything(), expect.anything(), null);
    });
  });

  it('applies the time range to the list and its figures', async () => {
    const range = { fromUs: T0, toUs: T0 + 59_999_999 };
    renderApp(`/sessions/${ID}/documents?from_us=${range.fromUs}&to_us=${range.toUs}`);
    await waitFor(() => {
      expect(documentsApi.getDocumentStats).toHaveBeenCalledWith(ID, expect.anything(), range);
    });
    expect(documentsApi.listDocuments).toHaveBeenCalledWith(ID, expect.anything(), expect.anything(), expect.anything(), range);
  });

  it('shows the empty state without documents', async () => {
    vi.mocked(documentsApi.getDocumentStats).mockResolvedValue(stats({ count: 0, bytes: 0, occurrences: 0, categories: [], formats: [], sources: [], mismatches: 0 }));
    vi.mocked(documentsApi.listDocuments).mockResolvedValue(page([]));
    renderApp(`/sessions/${ID}/documents`);
    expect(await screen.findByText('No document extracted')).toBeInTheDocument();
  });
});

describe('Documents helpers', () => {
  it('names and labels files', () => {
    expect(displayName({ uri: '/a/b/report.pdf?x=1#y' })).toBe('report.pdf');
    expect(displayName({ uri: 'shared\\contract.doc' })).toBe('contract.doc');
    // A right-to-left override hiding the real extension stays in the value: CaptureText marks it.
    expect(displayName({ uri: '/invoice\u202Efdp.exe' })).toBe('invoice\u202Efdp.exe');
    expect(displayName({ uri: '/' })).toBeNull();
    expect(displayName({ uri: null })).toBeNull();
    expect(formatLabel('docx')).toBe('DOCX');
  });
});
