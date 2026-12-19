import { expect } from '@playwright/test';
import { defineShots, emptyRangePath, rangedPath, sessionView, type ShotContext } from '../support/shots';

/** The sub-tab control and the table (or cards below 768 px) of the active sub-tab. */
function table(ctx: ShotContext, label: string) {
  const { page } = ctx;
  return page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }));
}

async function accessPoints(ctx: ShotContext): Promise<void> {
  const { page, D } = ctx;
  await expect(page.getByTestId('wifi-tabs')).toBeVisible();
  await expect(table(ctx, D.views.wifi.accessPoints.label)).toBeVisible();
}

defineShots({
  wifi: { path: sessionView('wifi'), check: accessPoints },
  'wifi-broadcast': {
    path: sessionView('wifi', 'tab=broadcast'),
    check: async (ctx) => {
      await expect(ctx.page.getByTestId('wifi-tabs')).toBeVisible();
      await expect(table(ctx, ctx.D.views.wifi.broadcast.label)).toBeVisible();
    },
  },
  'wifi-client-links': {
    path: sessionView('wifi', 'tab=client-links'),
    check: async (ctx) => {
      await expect(ctx.page.getByTestId('wifi-tabs')).toBeVisible();
      await expect(table(ctx, ctx.D.views.wifi.clientLinks.label)).toBeVisible();
    },
  },
  'wifi-probe-requests': {
    path: sessionView('wifi', 'tab=probe-requests'),
    check: async (ctx) => {
      await expect(ctx.page.getByTestId('wifi-tabs')).toBeVisible();
      await expect(table(ctx, ctx.D.views.wifi.probeRequests.label)).toBeVisible();
    },
  },
  'wifi-range': { path: async (page) => rangedPath(page, 'wifi'), check: accessPoints },
  'wifi-range-empty': {
    path: async (page) => emptyRangePath(page, 'wifi'),
    check: async ({ page, D }) => {
      await expect(page.getByTestId('time-range-chip')).toBeVisible();
      await expect(page.getByText(D.timeRange.emptyText).first()).toBeVisible();
    },
  },
});
