import { expect } from '@playwright/test';
import { mockNotAnalyzed, mockRefusedList, mockUnreadableSession } from '../support/sessionProblemMocks';
import { defineShots, filled, pattern, rangedPath, sessionView, type ShotContext } from '../support/shots';

async function connectionsData({ page, D, width }: ShotContext): Promise<void> {
  await expect(page.getByRole('table', { name: D.views.connections.table.label }).or(page.getByRole('list', { name: D.views.connections.table.label }))).toBeVisible();
  await expect(page
      .getByRole('list', { name: filled(D.views.connections.countries.listLabel, { title: D.views.connections.countries.sources }) })
      .or(page.getByText(D.views.connections.countries.noCountry).first())).toBeVisible();
  // Chord diagram from 768 px, ranked pairs below.
  await expect(
    width >= 768
      ? page.getByRole('img', { name: pattern(D.views.connections.chord.chartLabel) })
      : page.getByRole('list', { name: D.views.connections.chord.listLabel }),
  ).toBeVisible();
}

defineShots({
  connections: { path: sessionView('connections'), check: connectionsData },
  'connections-flows': {
    path: sessionView('connections'),
    check: async ({ page, D }) => {
      // Flows of the largest conversation, each with its Save PCAP action.
      await page.getByRole('button', { name: pattern(D.views.exportPcap.flows.actionLabel) }).first().click();
      const dialog = page.getByRole('dialog', { name: D.views.exportPcap.flows.title });
      await expect(dialog.getByRole('list', { name: D.views.exportPcap.flows.listLabel })).toBeVisible();
      await page.waitForLoadState('networkidle');
    },
  },
  'connections-not-analyzed': {
    // A session imported before the connections tables (ADR-013): not analyzed, not empty.
    path: sessionView('connections'),
    mock: (page) => mockNotAnalyzed(page, 'connections'),
    check: async ({ page, D }) => {
      await expect(page.getByText(D.views.connections.notAnalyzedTitle, { exact: true })).toBeVisible();
    },
  },
  'connections-error': {
    // A refused request: the translated reason and the detail of the problem.
    path: sessionView('connections'),
    mock: (page) => mockRefusedList(page, 'connections'),
    check: async ({ page, D }) => {
      await expect(page.getByText(D.errors.badRequest, { exact: true })).toBeVisible();
      // The English detail, under "Technical details", opened for the capture.
      await page.getByText(D.errors.technicalDetails, { exact: true }).click();
      await expect(page.getByText('cursor: not a cursor of this list', { exact: true })).toBeVisible();
    },
  },
  'connections-too-new': {
    // A session created by a newer NetSift: the message instead of the view, no data request.
    path: sessionView('connections'),
    mock: mockUnreadableSession,
    check: async ({ page, D }) => {
      await expect(page.getByText(D.errors.sessionTooNew, { exact: true })).toBeVisible();
    },
  },
  'connections-range': {
    path: async (page) => rangedPath(page, 'connections'),
    check: async (ctx) => {
      await connectionsData(ctx);
      // Volumes of the flows active in the range, each counted in full: said under the title.
      await expect(ctx.page.getByText(ctx.D.timeRange.wholeFlows)).toBeVisible();
    },
  },
});
