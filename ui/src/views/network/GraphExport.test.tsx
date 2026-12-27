import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';
import * as graphApi from '../../api/graphImages';
import * as queries from '../../api/queries';
import '../../i18n';
import { setupUser } from '../../test/user';
import { GraphExport } from './GraphExport';
import type { GraphScene } from './graphImage';

vi.mock('../../api/graphImages', () => ({ saveGraphImage: vi.fn() }));
vi.mock('../../api/queries', async (importOriginal) => ({
  ...(await importOriginal<typeof queries>()),
  useServerInfo: vi.fn(),
}));

const scene: GraphScene = {
  width: 100,
  height: 80,
  background: '#ffffff',
  ring: '#27272a',
  label: { color: '#27272a', halo: '#ffffff', font: 'sans-serif', size: 12, weight: '500' },
  edges: [],
  nodes: [{ x: 50, y: 40, r: 6, color: '#2563eb', highlighted: false }],
  labels: [{ x: 60, y: 44, text: 'host-a' }],
  title: 'Graph',
};

function renderExport(readOnly: boolean, getScene: () => GraphScene | null = () => scene) {
  vi.mocked(queries.useServerInfo).mockReturnValue({ data: { read_only: readOnly } } as ReturnType<typeof queries.useServerInfo>);
  const client = new QueryClient();
  return render(
    <QueryClientProvider client={client}>
      <GraphExport sessionId="01JC0FFEE0000000000000000A" scene={getScene} />
    </QueryClientProvider>,
  );
}

describe('GraphExport', () => {
  it('sends the SVG of the scene and offers the file once saved', async () => {
    const user = setupUser();
    vi.mocked(graphApi.saveGraphImage).mockResolvedValue({
      file_name: 'netsift-01jc0ffe-graph-abcdefgh.svg',
      folder: '/data/exports',
      size: 512,
    });
    renderExport(false);
    expect(screen.getByRole('group', { name: 'Export image' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'SVG' }));
    expect(await screen.findByText('Image saved')).toBeInTheDocument();
    const [session, format, image] = vi.mocked(graphApi.saveGraphImage).mock.calls[0] ?? [];
    expect(session).toBe('01JC0FFEE0000000000000000A');
    expect(format).toBe('svg');
    expect(image?.type).toBe('image/svg+xml');
    expect(await image?.text()).toContain('<text x="60" y="44">host-a</text>');
    // Web build: the file downloads from the exported files.
    const link = screen.getByRole('link', { name: 'Download' });
    expect(link).toHaveAttribute('href', '/api/v1/export-files/netsift-01jc0ffe-graph-abcdefgh.svg');
    expect(link).toHaveAttribute('download', 'netsift-01jc0ffe-graph-abcdefgh.svg');
  });

  it('says why a read-only server offers no export', () => {
    renderExport(true);
    expect(screen.getByRole('button', { name: 'PNG' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'SVG' })).toBeDisabled();
    expect(screen.getByText('Not available: the server is read-only')).toBeInTheDocument();
  });

  it('reports a refused image', async () => {
    const user = setupUser();
    vi.mocked(graphApi.saveGraphImage).mockRejectedValue(new Error('boom'));
    renderExport(false);
    await user.click(screen.getByRole('button', { name: 'SVG' }));
    expect(await screen.findByText(/The image could not be saved/)).toBeInTheDocument();
  });
});
