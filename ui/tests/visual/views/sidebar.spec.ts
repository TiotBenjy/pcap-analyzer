import { expect, type Page } from '@playwright/test';
import { defineShots, sessionView } from '../support/shots';

// P7.7: the sidebar counts come from the module counters of the overview. The demo counts are
// small and never 0 for most views: a large count and views at 0 are mocked.

/** `/summary` with a seven-digit DNS count and HTTP, TLS and SMB at 0. */
async function mockCounts(page: Page): Promise<void> {
  await page.route(
    (url) => /^\/api\/v1\/sessions\/[0-9A-Z]{26}\/summary$/.test(url.pathname),
    async (route) => {
      const res = await route.fetch();
      const body = (await res.json()) as { modules: { id: string; count: number }[] };
      const counts: Record<string, number> = { dns: 1_234_567, http: 0, tls: 0, smb: 0 };
      const modules = body.modules.map((m) => (m.id in counts ? { ...m, count: counts[m.id] ?? m.count } : m));
      await route.fulfill({ response: res, json: { ...body, modules } });
    },
  );
}

defineShots({
  'sidebar-counts': {
    path: sessionView('sources'),
    mock: mockCounts,
    check: async ({ page, D, width }) => {
      // Below 1024 px the sidebar is a drawer: open it.
      if (width < 1024) await page.getByRole('button', { name: D.nav.openMenu }).click();
      const nav = page.getByRole('navigation', { name: D.app.name }).last();
      await expect(nav.getByRole('link', { name: D.nav.items.dns })).toContainText(/1[,\u202f\u00a0 ]?234[,\u202f\u00a0 ]?567/);
      await expect(nav.getByRole('link', { name: D.nav.items.http, exact: true })).toContainText('0');
    },
  },
});
