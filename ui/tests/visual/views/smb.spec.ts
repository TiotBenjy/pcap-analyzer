import { expect } from '@playwright/test';
import { defineShots, rangedPath, sessionView } from '../support/shots';

defineShots({
  smb: { path: sessionView('smb') },
  'smb-auth': { path: sessionView('smb', 'tab=auth') },
  'smb-auth-range': {
    path: async (page) => rangedPath(page, 'smb', 'tab=auth'),
    check: async ({ page, D }) => {
      // The NTLM sessions of the busiest fifth of the demo (table, or list on narrow screens).
      const auth = page.getByRole('table', { name: D.views.smb.auth.label }).or(page.getByRole('list', { name: D.views.smb.auth.label }));
      await expect(auth).toBeVisible();
      await expect(auth.locator('tbody tr, li').first()).toBeVisible();
      await expect(page.getByRole('button', { name: D.timeRange.clear }).first()).toBeVisible();
    },
  },
  'smb-range': { path: async (page) => rangedPath(page, 'smb') },
});
