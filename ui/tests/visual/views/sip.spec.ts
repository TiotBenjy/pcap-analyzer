import { expect } from '@playwright/test';
import { DEMO_SECRETS } from '../support/demoSecrets';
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

/** Shows the dialogs of `type` whose Call-ID contains `callId`, the first one expanded. */
async function expandDialog(ctx: ShotContext, type: 'call' | 'register', callId: string) {
  const { page, D } = ctx;
  const dialogs = await sipData(ctx);
  const types = D.views.sip.dialogs.types;
  const label = type === 'call' ? types.call : types.register;
  // Segmented control from 640 px, a select below.
  const radio = page.getByRole('radio', { name: label, exact: true });
  // The input is visually hidden under its label: checked directly.
  if (await radio.isVisible()) await radio.check({ force: true });
  else await page.getByLabel(D.views.sip.dialogs.typeLabel, { exact: true }).selectOption(type);
  await page.getByPlaceholder(D.views.sip.dialogs.search, { exact: true }).fill(callId);
  await expect(dialogs.getByRole('button', { expanded: false })).toHaveCount(1);
  await dialogs.getByRole('button', { expanded: false }).first().click();
  return dialogs;
}

defineShots(
  {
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
    'sip-bearer': {
      // P7.11: a registration over WebSocket authenticated by a Keycloak token: scheme, provider,
      // unverified claims, Bearer challenge and the exchanges with the provider (never the token).
      path: sessionView('sip'),
      check: async (ctx) => {
        const { page } = ctx;
        await expandDialog(ctx, 'register', 'ws-reg-dave');
        await expect(page.getByTestId('sip-claims')).toBeVisible();
        await expect(page.getByTestId('sip-provider-links')).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
    'sip-bearer-error': {
      // P7.11: an opaque token refused (`invalid_token` and its description), the TLS session with
      // the provider (server name only), then the REGISTER that carried the token: its raw text
      // says `Bearer <masked>`.
      path: sessionView('sip'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await expandDialog(ctx, 'register', 'ws-reg-opaque');
        await expect(page.getByText('invalid_token', { exact: true })).toBeVisible();
        await expect(page.getByTestId('sip-provider-links')).toBeVisible();
        await page.getByRole('button', { name: D.views.sip.dialogs.showMessages, exact: true }).click();
        const messages = page.getByRole('list', { name: D.views.sip.messages.label });
        await expect(messages.getByRole('button', { expanded: false })).toHaveCount(4);
        await messages.getByRole('button', { expanded: false }).nth(2).click();
        await expect(page.getByTestId('sip-raw')).toContainText('Bearer <masked>');
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
    'sip-rtp-shared': {
      // P7.11: two calls on one RTP flow, each with its exact packets.
      path: sessionView('sip'),
      check: async (ctx) => {
        const { page } = ctx;
        await expandDialog(ctx, 'call', 'shared-rtp-1');
        await expect(page.getByTestId('sip-media-shared').first()).toBeVisible();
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
  },
  // The bearer tokens and the Keycloak password of the showcase never show (P7.11).
  { secrets: DEMO_SECRETS },
);
