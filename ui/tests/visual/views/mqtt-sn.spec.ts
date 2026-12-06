import { expect, type Page } from '@playwright/test';
import { defineShots, expectWholeSessionNote, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

/** MQTT-SN sessions not followed during the import (bounds never reached by the demo). */
async function mockUnfollowed(page: Page): Promise<void> {
  await page.route(
    (url) => /^\/api\/v1\/sessions\/[^/]+\/mqtt\/sn\/stats$/.test(url.pathname),
    async (route) => {
      const res = await route.fetch();
      return route.fulfill({ response: res, json: { ...((await res.json()) as object), unfollowed: 37 } });
    },
  );
}

async function subTab({ page }: ShotContext): Promise<void> {
  await expect(page.getByTestId('mqtt-summary')).toBeVisible();
  await expect(page.getByTestId('mqtt-sn-summary')).toBeVisible();
}

async function sessions(ctx: ShotContext) {
  await subTab(ctx);
  const list = ctx.page.getByRole('list', { name: ctx.D.views.mqtt.sn.sessions.label });
  await expect(list).toBeVisible();
  return list;
}

defineShots({
  'mqtt-sn': {
    path: sessionView('mqtt', 'tab=sn'),
    mock: mockUnfollowed,
    check: async (ctx) => {
      await sessions(ctx);
      await expect(ctx.page.getByTestId('mqtt-sn-noauth')).toBeVisible();
      await expect(ctx.page.getByTestId('mqtt-sn-unfollowed')).toBeVisible();
    },
  },
  'mqtt-sn-session': {
    path: sessionView('mqtt', 'tab=sn&sn=sessions'),
    check: async (ctx) => {
      const { page, D } = ctx;
      const list = await sessions(ctx);
      // The sleeping sensor of the demo (first session of its client id) unfolded: connection,
      // will, sleep cycle across the pause, registered topics, subscription, transcript.
      await page.getByPlaceholder(D.views.mqtt.sn.sessions.search).fill('sensor-node-17');
      // The list filtered (debounced search): the actuator of the showcase is gone.
      await expect(list.getByText('valve-03')).toHaveCount(0);
      await expect(list.getByRole('button', { expanded: false }).first()).toBeVisible();
      await list.getByRole('button', { expanded: false }).first().click();
      await expect(page.getByTestId('mqtt-sn-transcript')).toBeVisible();
      await expect(page.getByTestId('mqtt-sn-cycles')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await list.getByRole('button', { expanded: true }).first().evaluate((el) => {
        el.scrollIntoView({ block: 'start' });
      });
    },
  },
  'mqtt-sn-gateways': {
    path: sessionView('mqtt', 'tab=sn&sn=gateways'),
    check: async (ctx) => {
      const { page, D } = ctx;
      await subTab(ctx);
      const label = D.views.mqtt.sn.gateways.label;
      await expect(page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }))).toBeVisible();
      // The discovery unfolded under the table.
      await page.getByTestId('mqtt-sn-discovery-toggle').click();
      await expect(page.getByTestId('mqtt-sn-discovery')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page, 'bottom');
    },
  },
  'mqtt-sn-clients': {
    path: sessionView('mqtt', 'tab=sn&sn=clients'),
    check: async (ctx) => {
      const { page, D } = ctx;
      await subTab(ctx);
      const label = D.views.mqtt.sn.clients.label;
      await expect(page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }))).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page, 'bottom');
    },
  },
  'mqtt-sn-topics': {
    path: sessionView('mqtt', 'tab=sn&sn=topics'),
    check: async (ctx) => {
      const { page, D } = ctx;
      await subTab(ctx);
      const label = D.views.mqtt.sn.topics.label;
      await expect(page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }))).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page, 'bottom');
    },
  },
  'mqtt-sn-messages': {
    path: sessionView('mqtt', 'tab=sn&sn=messages'),
    check: async (ctx) => {
      const { page, D } = ctx;
      await subTab(ctx);
      // The message of the long client id and topic unfolded on its payload.
      const messages = page.getByRole('list', { name: D.views.mqtt.sn.messages.label });
      await expect(messages).toBeVisible();
      await page.getByPlaceholder(D.views.mqtt.sn.messages.search).fill('greenhouse');
      await expect(messages.getByText('valve-03')).toHaveCount(0);
      await messages.getByRole('button', { expanded: false }).first().click();
      await expect(page.getByTestId('mqtt-payload')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page, 'bottom');
    },
  },
  'mqtt-sn-range': {
    path: async (page) => rangedPath(page, 'mqtt', 'tab=sn'),
    check: async (ctx) => {
      await sessions(ctx);
      await expectWholeSessionNote(ctx);
    },
  },
});
