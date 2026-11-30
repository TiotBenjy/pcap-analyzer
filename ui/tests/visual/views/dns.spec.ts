import { expect } from '@playwright/test';
import { defineShots, pattern, rangedPath, scrollMain, sessionView } from '../support/shots';

defineShots({
  dns: {
    path: sessionView('dns'),
    check: async ({ page, D }) => {
      await expect(page.getByRole('list', { name: D.views.dns.charts.resultsLabel })).toBeVisible();
      const pairs = page.getByRole('table', { name: D.views.dns.table.label });
      await expect(pairs.or(page.getByRole('list', { name: D.views.dns.table.label }))).toBeVisible();
      // The first pair expanded: its queries are laid out and checked too.
      await page.getByRole('button', { name: pattern(D.views.dns.table.expand) }).first().click();
      await expect(
        page
          .getByRole('table', { name: pattern(D.views.dns.messages.label) })
          .or(page.getByRole('list', { name: pattern(D.views.dns.messages.label) })),
      ).toBeVisible();
      await page.waitForLoadState('networkidle');
      // Clicking scrolled the main column: back to the top for the capture.
      await scrollMain(page);
    },
  },
  'dns-range': { path: async (page) => rangedPath(page, 'dns') },
});
