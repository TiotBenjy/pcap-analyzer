import { expect } from '@playwright/test';
import { defineShots, emptyRangePath, rangedPath, sessionView, settled, type ShotContext } from '../support/shots';

/** The demo session has cache refreshes and poisoning over its whole period. */
async function arpData({ page, D }: ShotContext): Promise<void> {
  await expect(page.getByTestId('arp-summary')).toBeVisible();
  const messages = D.views.arp.messages.label;
  await expect(page.getByRole('table', { name: messages }).or(page.getByRole('list', { name: messages }))).toBeVisible();
  await expect(page.getByTestId('arp-conflict').first()).toBeVisible();
}

defineShots({
  arp: { path: sessionView('arp'), check: arpData },
  'arp-confirm': {
    path: sessionView('arp'),
    check: async (ctx) => {
      const { page, D } = ctx;
      await arpData(ctx);
      // The help unfolded, then the messages of the first conflicting address.
      await page.getByText(D.views.arp.confirm.title, { exact: true }).click();
      await expect(page.getByText(D.views.arp.confirm.steps.owner)).toBeVisible();
      await page.getByRole('button', { name: D.views.arp.conflicts.showMessages }).first().click();
      await expect(page.getByTestId('arp-message-filters').getByRole('button', { name: D.views.arp.filters.clearAddress })).toBeVisible();
      await page.waitForLoadState('networkidle');
      await settled(page);
    },
  },
  'arp-range': { path: async (page) => rangedPath(page, 'arp'), check: arpData },
  'arp-range-empty': {
    path: async (page) => emptyRangePath(page, 'arp'),
    check: async ({ page, D }) => {
      await expect(page.getByTestId('time-range-chip')).toBeVisible();
      await expect(page.getByText(D.timeRange.emptyText).first()).toBeVisible();
    },
  },
});
