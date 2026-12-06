import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as api from '../api/sessions';
import { ImportHost } from './ImportHost';
import { resetImportTracker, trackImport } from './importTracker';

vi.mock('../api/sessions');
const m = vi.mocked(api);

beforeEach(() => {
  vi.resetAllMocks();
  resetImportTracker();
});

describe('ImportHost', () => {
  it('invalidates every query of a session whose import or append ends', async () => {
    const qc = new QueryClient();
    qc.setQueryData(['sessions', 'list'], []);
    qc.setQueryData(['dns', 'S9', 'stats'], {});
    qc.setQueryData(['http', { session: 'S9' }], {});
    qc.setQueryData(['dns', 'S1', 'stats'], {});
    render(
      <QueryClientProvider client={qc}>
        <ImportHost />
      </QueryClientProvider>,
    );
    m.streamImportEvents.mockImplementation((_id, onEvent) => {
      onEvent({ type: 'done', state: 'ready', packets: 1, flows: 1, anomalies: 0, duration_s: 1 });
      return Promise.resolve();
    });
    await act(async () => {
      trackImport('S9', 'office');
      await Promise.resolve();
    });
    const invalidated = (key: unknown[]) => qc.getQueryState(key)?.isInvalidated;
    expect(invalidated(['sessions', 'list'])).toBe(true);
    expect(invalidated(['dns', 'S9', 'stats'])).toBe(true);
    expect(invalidated(['http', { session: 'S9' }])).toBe(true);
    expect(invalidated(['dns', 'S1', 'stats'])).toBe(false);
  });
});
