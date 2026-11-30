import { expect } from '@playwright/test';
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
});
