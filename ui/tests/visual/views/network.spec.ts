import { expect } from '@playwright/test';
import { defineShots, filled, pattern, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

async function networkData({ page, D, width }: ShotContext): Promise<void> {
  await expect(page.getByTestId('network-summary')).toBeVisible();
  if (width >= 768) {
    // sigma (WebGL) draws the graph once the layout worker answered; without WebGL the
    // links are listed, which the capture must make obvious.
    const canvas = page.getByTestId('network-canvas');
    await expect(canvas.or(page.getByText(pattern(D.views.network.graph.noWebgl.split(/\s*:/)[0] ?? '')))).toBeVisible();
    if ((await canvas.count()) > 0) await expect(canvas).toHaveAttribute('data-ready', 'true');
  } else {
    await expect(page.getByRole('list', { name: D.views.network.graph.listLabel })).toBeVisible();
  }
}

defineShots({
  network: { path: sessionView('network'), check: networkData },
  'network-detail': {
    path: sessionView('network'),
    check: async (ctx) => {
      const { page, D } = ctx;
      await networkData(ctx);
      // The file server found by the search: its detail panel and server role badges.
      await page.getByRole('searchbox').fill('FILESRV01');
      const panel = page.getByRole('complementary', { name: D.views.network.panel.title });
      await expect(panel.getByText(filled(D.views.network.panel.role, { role: 'SMB' }))).toBeVisible();
      await expect(panel.getByRole('list', { name: D.views.network.panel.neighbors })).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page);
    },
  },
  'network-countries': {
    path: sessionView('network'),
    check: async (ctx) => {
      // Public hosts folded into one node per country (Public color, flags in the list).
      // The radio is visually hidden in its label: click the label.
      await ctx.page.locator('label').filter({ has: ctx.page.getByRole('radio', { name: ctx.D.views.network.graph.countries }) }).click();
      await expect(ctx.page.getByRole('radio', { name: ctx.D.views.network.graph.countries })).toBeChecked();
      await ctx.page.waitForLoadState('networkidle');
      await networkData(ctx);
    },
  },
  'network-range': {
    path: async (page) => rangedPath(page, 'network'),
    check: async (ctx) => {
      // Volumes of the flows active in the range, each counted in full: said under the title.
      await expect(ctx.page.getByText(ctx.D.timeRange.wholeFlows)).toBeVisible();
      await networkData(ctx);
    },
  },
});
