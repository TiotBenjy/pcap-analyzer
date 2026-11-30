import { expect } from '@playwright/test';
import { defineShots, rangedPath, sessionView } from '../support/shots';

defineShots({
  smb: { path: sessionView('smb') },
  'smb-auth': { path: sessionView('smb', 'tab=auth') },
  'smb-auth-range': {
    path: async (page) => rangedPath(page, 'smb', 'tab=auth'),
    check: async ({ page, D }) => {
      // No NTLM session in the busiest fifth of the demo: the empty state of a range.
      await expect(page.getByText(D.timeRange.emptyText).first()).toBeVisible();
      await expect(page.getByRole('button', { name: D.timeRange.clear }).last()).toBeVisible();
    },
  },
  'smb-range': { path: async (page) => rangedPath(page, 'smb') },
});
