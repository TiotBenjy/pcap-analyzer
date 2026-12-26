import type { Page } from '@playwright/test';
import type { SessionSummary } from '../../../src/api/types/SessionSummary';

// P7.2: sessions that cannot be read (created by a newer NetSift), a list cut at the limit of the
// Captures tab, a module not analyzed in a migrated session and a request refused with a detail.
// The shots server serves the demo session as it is: these states are mocked.

export const TOO_NEW = 'urn:netsift:problem:session-too-new';

/** The detail of the session reports a problem: every session view shows it instead of its data. */
export async function mockUnreadableSession(page: Page): Promise<void> {
  await page.route(
    (url) => /^\/api\/v1\/sessions\/[0-9A-Z]{26}$/.test(url.pathname),
    async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      const res = await route.fetch();
      const body = (await res.json()) as SessionSummary;
      await route.fulfill({ response: res, json: { ...body, problem: TOO_NEW } });
    },
  );
}

/**
 * The sessions list: the first session unreadable, and more pages announced than Captures loads
 * (an empty page with a cursor ends the list as truncated).
 */
export async function mockUnreadableList(page: Page): Promise<void> {
  await page.route(
    (url) => url.pathname === '/api/v1/sessions',
    async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      if (new URL(route.request().url()).searchParams.has('cursor')) {
        return route.fulfill({ json: { items: [], next_cursor: 'more', total_estimate: null } });
      }
      const res = await route.fetch();
      const body = (await res.json()) as { items: SessionSummary[] };
      const items = body.items.map((s, i) => (i === 0 ? { ...s, problem: TOO_NEW } : s));
      await route.fulfill({ response: res, json: { ...body, items, next_cursor: 'more' } });
    },
  );
}

/** The statistics of a session view say its tables were added after the import. */
export async function mockNotAnalyzed(page: Page, stats: 'connections' | 'credentials' | 'open-ports'): Promise<void> {
  await page.route(
    (url) => url.pathname.endsWith(`/${stats}/stats`),
    async (route) => {
      const res = await route.fetch();
      const body = (await res.json()) as Record<string, unknown>;
      await route.fulfill({ response: res, json: { ...body, analyzed: false } });
    },
  );
}

/** The list of a session view answers 400 with a detail (as for a malformed cursor). */
export async function mockRefusedList(page: Page, list: string): Promise<void> {
  await page.route(
    (url) => url.pathname.endsWith(`/${list}`),
    (route) =>
      route.fulfill({
        status: 400,
        contentType: 'application/problem+json',
        json: { type: 'urn:netsift:problem:bad-request', title: 'Bad request', status: 400, detail: 'cursor: not a cursor of this list' },
      }),
  );
}
