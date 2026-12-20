import { expect } from '@playwright/test';
import { mockBackwardAnomalies } from '../support/anomalyMocks';
import { mockUnreadableSession } from '../support/sessionProblemMocks';
import { defineShots, pattern, sessionView } from '../support/shots';

defineShots({
  sources: {
    path: sessionView('sources'),
    check: async ({ page, D }) => {
      await expect(page.getByRole('img', { name: pattern(D.views.sources.coverageLabel_other) })).toBeVisible();
      await expect(page.getByRole('table', { name: D.views.sources.chunksLabel }).or(page.getByRole('list', { name: D.views.sources.chunksLabel }))).toBeVisible();
    },
    beforeCapture: async ({ page, D, width }) => {
      await expect(page.getByRole('heading', { name: D.views.sources.anomalies })).toBeInViewport();
      // From 1280 px, every chunk column fits: no hidden internal horizontal scroll.
      if (width >= 1280) {
        await expect(page.getByRole('columnheader', { name: D.views.sources.col.format })).toBeInViewport({ ratio: 1 });
      }
    },
  },
  'sources-too-new': {
    // A session created by a newer NetSift: its reason, no source read.
    path: sessionView('sources'),
    mock: mockUnreadableSession,
    check: async ({ page, D }) => {
      await expect(page.getByText(D.errors.sessionTooNew, { exact: true })).toBeVisible();
    },
  },
  'sources-backwards': {
    path: sessionView('sources'),
    mock: mockBackwardAnomalies,
    check: async ({ page, D }) => {
      await expect(page.getByTestId('anomaly-summary')).toContainText(pattern(D.views.sources.summaryBackwards_other, { anywhere: true }));
    },
  },
});
