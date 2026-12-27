import { expect } from '@playwright/test';
import { mockOutdated, mockReanalysis, mockRefusedReanalysis, REANALYZING_SESSION } from '../support/reanalyzeMocks';
import { defineShots, demoSessionId, filled, NO_SESSION, pattern, sessionView } from '../support/shots';

// Re-analysis of a session analyzed by an older version (P7.13, ADR-069).

defineShots({
  reanalyze: {
    // Banner of a session view: version, what is missing, the action.
    path: sessionView('overview'),
    mock: mockOutdated,
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      const banner = page.getByTestId('reanalyze-banner');
      await expect(banner.getByText(filled(D.views.reanalyze.banner, { version: '0.4.0' }))).toBeVisible();
      await expect(banner.getByText(pattern(D.views.reanalyze.missing))).toBeVisible();
      await expect(banner.getByRole('button', { name: D.views.reanalyze.action, exact: true })).toBeEnabled();
    },
  },
  'reanalyze-list': {
    // Sessions list: an older session marked, another one being re-analyzed.
    path: '/captures',
    mock: mockOutdated,
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      await expect(page.getByRole('img', { name: D.views.reanalyze.mark }).first()).toBeVisible();
      await expect(page.getByRole('img', { name: D.views.reanalyze.markRunning })).toBeVisible();
      await expect(page.getByText(REANALYZING_SESSION, { exact: true })).toBeVisible();
    },
  },
  'reanalyze-progress': {
    // Confirmed, started, then followed to its end in the progress dialog.
    path: sessionView('overview'),
    mock: mockReanalysis,
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      await page.getByTestId('reanalyze-banner').getByRole('button', { name: D.views.reanalyze.action, exact: true }).click();
      const confirm = page.getByRole('dialog', { name: D.views.reanalyze.confirm.title });
      await expect(confirm.getByText(D.views.reanalyze.confirm.keep, { exact: true })).toBeVisible();
      await confirm.getByRole('button', { name: D.views.reanalyze.confirm.start, exact: true }).click();
      const dialog = page.getByRole('dialog', { name: pattern(D.views.reanalyze.progressTitle) });
      await expect(dialog.getByText(D.views.reanalyze.done, { exact: true })).toBeVisible();
      await expect(dialog.getByText(D.views.reanalyze.progressDescription, { exact: true })).toBeVisible();
    },
  },
  'reanalyze-refused': {
    // Refused before anything starts: capture files missing or changed, by name.
    path: sessionView('overview'),
    mock: mockRefusedReanalysis,
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      await page.getByTestId('reanalyze-banner').getByRole('button', { name: D.views.reanalyze.action, exact: true }).click();
      await page
        .getByRole('dialog', { name: D.views.reanalyze.confirm.title })
        .getByRole('button', { name: D.views.reanalyze.confirm.start, exact: true })
        .click();
      const dialog = page.getByRole('dialog', { name: D.views.reanalyze.sources.title });
      await expect(dialog.getByRole('listitem')).toHaveCount(3);
      await expect(dialog.getByText(D.views.reanalyze.sources.missing, { exact: true }).first()).toBeVisible();
    },
  },
});
