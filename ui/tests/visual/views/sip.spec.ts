import { expect } from '@playwright/test';
import { defineShots, expectWholeSessionNote, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

async function sipData({ page, D, view }: ShotContext) {
  await expect(page.getByTestId('sip-summary')).toBeVisible();
  // The scanner sweep happens once, at the start of the capture: not in every range.
  if (view !== 'sip-range') await expect(page.getByRole('list', { name: D.views.sip.scanners.label })).toBeVisible();
  const dialogs = page.getByRole('list', { name: D.views.sip.dialogs.label });
  await expect(dialogs).toBeVisible();
  await expect(page.getByRole('list', { name: D.views.sip.messages.label })).toBeVisible();
  return dialogs;
}

defineShots({
  sip: { path: sessionView('sip'), check: sipData },
  'sip-range': {
    path: async (page) => rangedPath(page, 'sip'),
    check: async (ctx) => {
      await sipData(ctx);
      // Folded dialog counters: "whole session" under the column title, or in each row below xl.
      await expectWholeSessionNote(ctx);
    },
  },
  'sip-call': {
    path: sessionView('sip'),
    check: async (ctx) => {
      const { page, D } = ctx;
      const dialogs = await sipData(ctx);
      // The first call expanded (the complete call of the showcase): steps, user agents and
      // RTP streams with their flows; then the first message and its raw text.
      await dialogs.getByRole('button', { expanded: false }).nth(0).click();
      await expect(page.getByTestId('sip-media').first()).toBeVisible();
      const messages = page.getByRole('list', { name: D.views.sip.messages.label });
      await messages.getByRole('button', { expanded: false }).first().click();
      await expect(page.getByTestId('sip-raw')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page);
    },
  },
  'sip-pending': {
    // P7.7: a session served before its step `sip` ran (read-only server, failed step): the
    // dialog counters and list say "pending" instead of "none".
    path: sessionView('sip'),
    mock: async (page) => {
      await page.route(
        (url) => url.pathname.endsWith('/sip/stats'),
        async (route) => {
          const res = await route.fetch();
          const body = (await res.json()) as Record<string, unknown>;
          await route.fulfill({
            response: res,
            json: { ...body, dialogs: 0, dialogs_pending: true, calls: 0, call_states: [], registrations: 0, call_duration_us: 0 },
          });
        },
      );
    },
    check: async ({ page, D }) => {
      await expect(page.getByText(D.views.sip.dialogs.pendingTitle, { exact: true })).toBeVisible();
      await expect(page.getByRole('list', { name: D.views.sip.messages.label })).toBeVisible();
    },
  },
});
