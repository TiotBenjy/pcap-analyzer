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
  // DTLS over UDP (P7.8): the DTLS 1.2 sessions only, the first one expanded.
  'tls-dtls': {
    path: sessionView('tls'),
    check: async ({ page, D, width }) => {
      await expect(page.getByTestId('tls-summary')).toBeVisible();
      // Segmented from 768 px, a native list below.
      if (width >= 768) await page.getByRole('radio', { name: 'DTLS 1.2' }).check({ force: true });
      else await page.getByTestId('tls-version-select').selectOption({ label: 'DTLS 1.2' });
      const list = page.getByRole('table', { name: D.views.tls.table.label }).or(page.getByRole('list', { name: D.views.tls.table.label }));
      await expect(list.getByText('sensor.example.test').first()).toBeVisible();
      await expect(list.getByText('gw.example.test')).toHaveCount(0);
    },
  },
});
