import { expect } from '@playwright/test';
import { defineShots, rangedPath, sessionView, type ShotContext } from '../support/shots';

/** Vendors of the link-layer showcase, its VLANs and the address list. */
async function ethernetData({ page, D }: ShotContext): Promise<void> {
  await expect(page.getByRole('list', { name: D.views.ethernet.vendors.label })).toBeVisible();
  await expect(page.getByRole('table', { name: D.views.ethernet.vlans.label }).or(page.getByRole('list', { name: D.views.ethernet.vlans.label }))).toBeVisible();
  await expect(page.getByRole('table', { name: D.views.ethernet.macs.label }).or(page.getByRole('list', { name: D.views.ethernet.macs.label }))).toBeVisible();
}

defineShots({
  ethernet: { path: sessionView('ethernet'), check: ethernetData },
  'ethernet-range': { path: async (page) => rangedPath(page, 'ethernet'), check: ethernetData },
});
