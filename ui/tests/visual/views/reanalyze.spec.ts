import { expect } from '@playwright/test';
import {
  mockLiveReanalysis,
  mockOutdated,
  mockReanalysis,
  mockRefusedReanalysis,
  OUTDATED_LONG,
  REANALYZING_SESSION,
} from '../support/reanalyzeMocks';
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
  'reanalyze-long': {
    // Many analyses missing (a session of an early version): the first ones, then a count.
    path: sessionView('overview'),
    mock: async (page) => mockOutdated(page, { status: OUTDATED_LONG }),
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      const banner = page.getByTestId('reanalyze-banner');
      await expect(banner.getByText(filled(D.views.reanalyze.banner, { version: '0.2.0' }))).toBeVisible();
      await expect(banner.getByText(pattern(D.views.reanalyze.missingMore_other, { anywhere: true }))).toBeVisible();
    },
  },
  'reanalyze-running': {
    // The session opened is being re-analyzed (started in another window or before a reload).
    path: sessionView('overview'),
    mock: async (page) => mockOutdated(page, { reanalyzing: true }),
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      const banner = page.getByTestId('reanalyze-running');
      await expect(banner.getByText(D.views.reanalyze.running, { exact: true })).toBeVisible();
      await expect(banner.getByRole('button', { name: D.views.reanalyze.showProgress, exact: true })).toBeVisible();
    },
  },
  'reanalyze-confirm': {
    // Confirmation before the re-analysis starts.
    path: sessionView('overview'),
    mock: mockOutdated,
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      await page.getByTestId('reanalyze-banner').getByRole('button', { name: D.views.reanalyze.action, exact: true }).click();
      const confirm = page.getByRole('dialog', { name: D.views.reanalyze.confirm.title });
      await expect(confirm.getByText(D.views.reanalyze.confirm.keep, { exact: true })).toBeVisible();
      await expect(confirm.getByRole('button', { name: D.views.reanalyze.confirm.start, exact: true })).toBeEnabled();
    },
  },
  'reanalyze-live': {
    // Started and in progress: chunk, percentage, rate and estimate; the session stays readable.
    path: sessionView('overview'),
    mock: mockLiveReanalysis,
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      await page.getByTestId('reanalyze-banner').getByRole('button', { name: D.views.reanalyze.action, exact: true }).click();
      await page
        .getByRole('dialog', { name: D.views.reanalyze.confirm.title })
        .getByRole('button', { name: D.views.reanalyze.confirm.start, exact: true })
        .click();
      const dialog = page.getByRole('dialog', { name: D.views.reanalyze.progressTitle });
      await expect(dialog.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '45');
      await expect(dialog.getByRole('button', { name: D.views.reanalyze.cancel, exact: true })).toBeEnabled();
      await expect(dialog.getByText(D.views.import.noWarnings, { exact: true })).toBeVisible();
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
      await expect(page.getByText(D.views.reanalyze.state, { exact: true })).toBeVisible();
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
      const dialog = page.getByRole('dialog', { name: D.views.reanalyze.progressTitle });
      await expect(dialog.getByText(D.views.reanalyze.done, { exact: true })).toBeVisible();
      // Already on the session: nothing to open.
      await expect(dialog.getByRole('button', { name: D.views.import.open, exact: true })).toHaveCount(0);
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
