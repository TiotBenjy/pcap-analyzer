import { expect } from '@playwright/test';
import { mockImportProgress } from '../support/anomalyMocks';
import { APPEND_SESSION, mockAppend } from '../support/appendMocks';
import { expectGeoipNotice, mockGeoipNotice } from '../support/geoip';
import { mockUnreadableList } from '../support/sessionProblemMocks';
import { defineShots, demoSessionId, filled, NO_SESSION, pattern } from '../support/shots';
import { mockWatches, WATCHED_SESSION } from '../support/watchMocks';

defineShots({
  captures: {
    path: '/captures',
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      await expect(
        page.getByRole('table', { name: D.views.captures.tableLabel }).or(page.getByRole('list', { name: D.views.captures.tableLabel })),
      ).toBeVisible();
    },
    beforeCapture: async ({ page, D, width }) => {
      if (width >= 1280 && (await demoSessionId(page)) !== NO_SESSION) {
        await expect(page.getByRole('columnheader', { name: D.views.captures.col.actions })).toBeInViewport({ ratio: 1 });
      }
    },
  },
  'captures-unreadable': {
    // P7.2: a session created by a newer NetSift, and more sessions than the tab loads.
    path: '/captures',
    mock: mockUnreadableList,
    check: async ({ page, D }) => {
      if ((await demoSessionId(page)) === NO_SESSION) return;
      await expect(page.getByText(D.views.captures.state.unreadable, { exact: true }).first()).toBeVisible();
      await expect(page.getByRole('status').filter({ hasText: pattern(D.views.captures.truncated) })).toBeVisible();
    },
  },
  'captures-geoip-missing': {
    path: '/captures',
    mock: async (page) => mockGeoipNotice(page, 'missing'),
    check: async (ctx) => expectGeoipNotice(ctx, 'missing'),
  },
  'import-progress': {
    path: '/captures',
    mock: mockImportProgress,
    check: async ({ page, D }) => {
      // Grouped warnings of a finished import, reopened from the importing row (mocked stream).
      await page.getByRole('button', { name: filled(D.views.captures.progress, { name: 'office-ring-buffer' }) }).click();
      const dialog = page.getByRole('dialog', { name: D.views.import.titleProgress });
      await expect(dialog.getByText(D.views.import.done, { exact: true })).toBeVisible();
      // Six continuity groups and a skipped record whose reason is translated from its code (ADR-068).
      const warnings = dialog.getByRole('region', { name: D.views.import.warnings });
      await expect(warnings.getByRole('listitem')).toHaveCount(7);
      const reason = D.anomalies.reasons.block_bad_length.replace('{{len}}', '7').replace('{{block_type}}', '0x00000006');
      await expect(warnings.getByText(pattern(reason, { anywhere: true })).first()).toBeVisible();
    },
  },
  'captures-watch': {
    path: '/captures',
    mock: mockWatches,
    check: async ({ page, D }) => {
      // Folder watches: active, finishing, stopped on a refused chunk, finished, stopped.
      const panel = page.getByRole('list', { name: D.views.captures.watch.title });
      await expect(panel.getByTestId('watch-row')).toHaveCount(5);
      for (const state of ['active', 'finishing', 'finished', 'stopped'] as const) {
        await expect(panel.getByText(D.views.captures.watch.state[state], { exact: true })).toBeVisible();
      }
      await expect(panel.getByText(D.views.captures.watch.finishingNote, { exact: true })).toBeVisible();
      await expect(panel.getByRole('button', { name: filled(D.views.captures.watch.finish, { name: WATCHED_SESSION }) })).toBeVisible();
      await expect(panel.getByRole('status')).toBeVisible();
    },
  },
  'watch-folder': {
    path: '/captures',
    mock: mockAppend,
    check: async ({ page, D }) => {
      // Watch the folder of a ready session: option checked in the review step.
      await page.getByRole('button', { name: filled(D.views.captures.addChunks, { name: APPEND_SESSION }) }).click();
      const dialog = page.getByRole('dialog', { name: filled(D.views.import.titleAppend, { name: APPEND_SESSION }) });
      await dialog.getByRole('button', { name: D.views.import.selectFolder }).click();
      await expect(dialog.getByTestId('scan-group')).toHaveCount(1);
      await dialog.getByRole('checkbox', { name: D.views.import.watch }).check();
      await expect(dialog.getByRole('button', { name: D.views.import.startWatch, exact: true })).toBeVisible();
    },
  },
  'append-chunks': {
    path: '/captures',
    mock: mockAppend,
    check: async ({ page, D }) => {
      // Add chunks to a ready session: folder chosen, scan reviewed, append refused (overlap).
      await page.getByRole('button', { name: filled(D.views.captures.addChunks, { name: APPEND_SESSION }) }).click();
      const dialog = page.getByRole('dialog', { name: filled(D.views.import.titleAppend, { name: APPEND_SESSION }) });
      await dialog.getByRole('button', { name: D.views.import.selectFolder }).click();
      await expect(dialog.getByTestId('scan-group')).toHaveCount(1);
      await dialog.getByRole('button', { name: D.views.import.startAppend, exact: true }).click();
      await expect(dialog.getByRole('alert')).toBeVisible();
    },
  },
});
