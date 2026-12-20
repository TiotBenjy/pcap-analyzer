import { expect } from '@playwright/test';
import { mockNotAnalyzed } from '../support/sessionProblemMocks';
import { defineShots, rangedPath, sessionView, type ShotContext } from '../support/shots';

async function openPortsData({ page, D }: ShotContext): Promise<void> {
  await expect(page.getByRole('list', { name: D.views.openPorts.chart.label })).toBeVisible();
  await expect(
    page
      .getByRole('table', { name: D.views.openPorts.table.label })
      .or(page.getByRole('list', { name: D.views.openPorts.table.label })),
  ).toBeVisible();
}

defineShots({
  'open-ports': { path: sessionView('open-ports'), check: openPortsData },
  'open-ports-range': { path: async (page) => rangedPath(page, 'open-ports'), check: openPortsData },
  'open-ports-not-analyzed': {
    // A session imported before the open ports tables (ADR-013): not analyzed, not empty.
    path: sessionView('open-ports'),
    mock: (page) => mockNotAnalyzed(page, 'open-ports'),
    check: async ({ page, D }) => {
      await expect(page.getByText(D.views.openPorts.notAnalyzedTitle, { exact: true })).toBeVisible();
    },
  },
});
