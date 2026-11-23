import { expect } from '@playwright/test';
import { defineShots, pattern, rangedPath, sessionView } from '../support/shots';

defineShots({
  tls: {
    path: sessionView('tls'),
    check: async ({ page, D }) => {
      await expect(page.getByTestId('tls-summary')).toBeVisible();
      await expect(page.getByRole('img', { name: pattern(D.views.tls.charts.versionsLabel) })).toBeVisible();
      await expect(page.getByRole('table', { name: D.views.tls.table.label }).or(page.getByRole('list', { name: D.views.tls.table.label }))).toBeVisible();
      await expect(page.getByRole('list', { name: D.views.tls.charts.suitesLabel })).toBeVisible();
    },
  },
  'tls-range': { path: async (page) => rangedPath(page, 'tls') },
});
