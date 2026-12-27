import { expect, type Page } from '@playwright/test';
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

/**
 * A writable server (the shots server is read-only) that accepts the graph image: the export
 * controls are enabled and the saved file is offered for download.
 */
async function mockWritable(page: Page): Promise<void> {
  await page.route('**/api/v1/server-info', async (route) => {
    const res = await route.fetch();
    const body = (await res.json()) as Record<string, unknown>;
    await route.fulfill({ response: res, json: { ...body, read_only: false } });
  });
}

async function mockGraphExport(page: Page): Promise<void> {
  await mockWritable(page);
  await page.route(/\/api\/v1\/sessions\/[^/]+\/exports\/graph/, (route) =>
    route.fulfill({ status: 201, json: { file_name: 'netsift-01jzzzzz-graph-k2m3n4p5.png', folder: '/data/exports', size: 182_304 } }),
  );
}

/** A writable server whose exports folder refuses the image (disk full). */
async function mockGraphExportFailure(page: Page): Promise<void> {
  await mockWritable(page);
  await page.route(/\/api\/v1\/sessions\/[^/]+\/exports\/graph/, (route) =>
    route.fulfill({
      status: 500,
      contentType: 'application/problem+json',
      body: JSON.stringify({ type: 'about:blank', title: 'Internal error', status: 500 }),
    }),
  );
}

/** The export controls of a drawn graph, or null below 768 px and without WebGL. */
async function exportGroup({ page, D, width }: ShotContext) {
  if (width < 768 || (await page.getByTestId('network-canvas').count()) === 0) return null;
  return page.getByRole('group', { name: D.views.network.export.label });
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
  'network-export': {
    // The graph saved as a PNG drawn by the application (ADR-068), then offered for download.
    path: sessionView('network'),
    mock: mockGraphExport,
    check: async (ctx) => {
      const { page, D, width } = ctx;
      await networkData(ctx);
      if (width < 768 || (await page.getByTestId('network-canvas').count()) === 0) return;
      const sent = page.waitForRequest(/\/exports\/graph\?format=png/);
      await page.getByRole('group', { name: D.views.network.export.label }).getByRole('button', { name: D.views.network.export.png }).click();
      const body = (await sent).postDataBuffer();
      expect(body?.subarray(0, 8).toString('hex')).toBe('89504e470d0a1a0a');
      await expect(page.getByText(D.views.network.export.saved, { exact: true })).toBeVisible();
      await expect(page.getByRole('link', { name: D.views.network.export.download })).toBeVisible();
    },
  },
  'network-export-read-only': {
    // The shots server is read-only: the export is offered, disabled, with its reason.
    path: sessionView('network'),
    check: async (ctx) => {
      await networkData(ctx);
      const group = await exportGroup(ctx);
      if (group === null) return;
      await expect(group.getByRole('button', { name: ctx.D.views.network.export.png })).toBeDisabled();
      await expect(ctx.page.getByText(ctx.D.views.network.export.readOnly, { exact: true })).toBeVisible();
    },
  },
  'network-export-error': {
    // The server refuses the image: the failure is said, nothing is offered.
    path: sessionView('network'),
    mock: mockGraphExportFailure,
    check: async (ctx) => {
      await networkData(ctx);
      const group = await exportGroup(ctx);
      if (group === null) return;
      await group.getByRole('button', { name: ctx.D.views.network.export.svg }).click();
      await expect(ctx.page.getByText(pattern(ctx.D.views.network.export.failed))).toBeVisible();
      await expect(ctx.page.getByRole('link', { name: ctx.D.views.network.export.download })).toHaveCount(0);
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
