import { expect } from '@playwright/test';
import { defineShots, expectWholeSessionNote, filled, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

async function ssdpData({ page, D }: ShotContext) {
  await expect(page.getByTestId('ssdp-summary')).toBeVisible();
  await expect(page.getByRole('list', { name: D.views.ssdp.devices.label })).toBeVisible();
  const messages = page.getByRole('list', { name: D.views.ssdp.messages.label });
  await expect(messages).toBeVisible();
  return messages;
}

defineShots({
  ssdp: { path: sessionView('ssdp'), check: ssdpData },
  'ssdp-filter': {
    path: sessionView('ssdp'),
    check: async (ctx) => {
      const { page, D } = ctx;
      const messages = await ssdpData(ctx);
      // The printer as sender: its filter chip, then NOTIFY alive / byebye and response badges.
      await page.getByRole('button', { name: filled(D.views.ssdp.rank.filterSender, { address: '192.168.1.50' }) }).click();
      await expect(page.getByText(filled(D.views.ssdp.messages.senderChip, { address: '192.168.1.50' }))).toBeVisible();
      await expect(messages.getByText(`${D.views.ssdp.messages.badge.notify} byebye`).first()).toBeVisible();
      await expect(messages.getByText(filled(D.views.ssdp.messages.badge.response, { status: '200' })).first()).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page);
    },
  },
  'ssdp-range': {
    path: async (page) => rangedPath(page, 'ssdp'),
    check: async (ctx) => {
      await ssdpData(ctx);
      // Folded device counters: "whole session" under the column title, or in each card below md.
      await expectWholeSessionNote(ctx);
    },
  },
  'ssdp-raw': {
    path: sessionView('ssdp'),
    check: async (ctx) => {
      const { page, D } = ctx;
      const messages = await ssdpData(ctx);
      // The first device and the first message expanded: raw text in a mono block, copy actions.
      await page.getByRole('list', { name: D.views.ssdp.devices.label }).getByRole('button', { expanded: false }).first().click();
      await messages.getByRole('button', { expanded: false }).first().click();
      await expect(page.getByTestId('ssdp-raw')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page);
    },
  },
});
