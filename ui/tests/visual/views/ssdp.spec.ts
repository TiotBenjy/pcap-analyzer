import { expect, type Page } from '@playwright/test';
import { defineShots, expectWholeSessionNote, filled, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

async function ssdpData({ page, D }: ShotContext) {
  await expect(page.getByTestId('ssdp-summary')).toBeVisible();
  await expect(page.getByRole('list', { name: D.views.ssdp.devices.label })).toBeVisible();
  const messages = page.getByRole('list', { name: D.views.ssdp.messages.label });
  await expect(messages).toBeVisible();
  return messages;
}

/** A page of a list route, as far as the mock needs it. */
interface Items {
  items: Record<string, unknown>[];
}

/**
 * Invisible characters in the first device and message of the demo (a right-to-left override, a
 * zero-width space, controls), as a hostile capture would carry them: shown as marks (ADR-048).
 */
async function mockInvisible(page: Page): Promise<void> {
  const patch = async (path: RegExp, edit: (item: Record<string, unknown>) => void) =>
    page.route(
      (url) => path.test(url.pathname),
      async (route) => {
        const res = await route.fetch();
        const body = (await res.json()) as Items;
        const first = body.items[0];
        if (first !== undefined) edit(first);
        return route.fulfill({ response: res, json: body });
      },
    );
  await patch(/^\/api\/v1\/sessions\/[^/]+\/ssdp\/devices$/, (d) => {
    d.server = `Linux/5.10\u200b UPnP/1.0 Gate\u202eway/2.1`;
  });
  await patch(/^\/api\/v1\/sessions\/[^/]+\/ssdp\/messages$/, (m) => {
    m.target = 'upnp:\u202erootdevice';
    m.raw = `NOTIFY * HTTP/1.1\r\nNT: upnp:\u202erootdevice\r\nSERVER: Linux\u0000/5.10 ${'\u200b'.repeat(12)}UPnP\u0007/1.0\r\nUSN: uuid:\u2066device\u2069::upnp:rootdevice\r\n\r\n`;
  });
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
  'ssdp-invisible': {
    path: sessionView('ssdp'),
    mock: mockInvisible,
    check: async (ctx) => {
      const { page, D } = ctx;
      const messages = await ssdpData(ctx);
      // Marks in the device list, the message row and the raw text; never the characters themselves.
      await messages.getByRole('button', { expanded: false }).first().click();
      const raw = page.getByTestId('ssdp-raw');
      await expect(raw.locator('[data-invisible="U+202E"]')).toBeVisible();
      await expect(raw.locator('[data-invisible="U+200B"]')).toHaveText(/U\+200B/);
      await expect(page.locator('#main')).not.toContainText('\u202e');
      await page.getByRole('list', { name: D.views.ssdp.devices.label }).getByRole('button', { expanded: false }).first().click();
      await page.waitForLoadState('networkidle');
      await scrollMain(page);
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
