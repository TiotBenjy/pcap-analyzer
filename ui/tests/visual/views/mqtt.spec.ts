import { expect, type Page } from '@playwright/test';
import {
  defineShots,
  emptyRangePath,
  expectWholeSessionNote,
  filled,
  rangedPath,
  scrollMain,
  sessionView,
  type ShotContext,
} from '../support/shots';

/** Passwords of the MQTT connections of the demo (fake fixture values), never shown in clear text. */
const MQTT_SECRETS = [
  'sensor-fixture',
  'plc-fixture',
  'dash-fixture',
  'admin-fixture',
  'admin-guess1-fixture',
  'admin-guess2-fixture',
  'admin-guess3-fixture',
  'admin-guess4-fixture',
  'admin-guess5-fixture',
  'admin-guess6-fixture',
  'web-fixture',
  'mobile-fixture',
  // Tokens sent as the user name (P7.1), their password, and the secrets of the WebSocket query
  // and of the user name of the custom authorizer session.
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0aGVybW8tNyJ9.W8vK2mQ7pX4nR9tB3cZ6hJ1dF5gS0aE',
  '8sYtq8IG2BJjK5oGPVyp',
  'thermo-demo-pass',
  'ws-sig-5e7a91',
  'ws-token-c4d2',
  'user-sig-7f3b',
  'user-token-1a9c',
];

/** MQTT connections not followed during the import (bounds never reached by the demo). */
async function mockUnfollowed(page: Page): Promise<void> {
  await page.route(
    (url) => /^\/api\/v1\/sessions\/[^/]+\/mqtt\/stats$/.test(url.pathname),
    async (route) => {
      const res = await route.fetch();
      return route.fulfill({ response: res, json: { ...((await res.json()) as object), unfollowed: 1240 } });
    },
  );
}

async function summary({ page }: ShotContext): Promise<void> {
  await expect(page.getByTestId('mqtt-summary')).toBeVisible();
}

async function connections(ctx: ShotContext) {
  await summary(ctx);
  const list = ctx.page.getByRole('list', { name: ctx.D.views.mqtt.connections.label });
  await expect(list).toBeVisible();
  return list;
}

async function brokersOrClients(ctx: ShotContext): Promise<void> {
  const { page, D, view } = ctx;
  await summary(ctx);
  const label = view === 'mqtt-clients' ? D.views.mqtt.clients.label : D.views.mqtt.brokers.label;
  await expect(page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }))).toBeVisible();
  await scrollMain(page, 'bottom');
}

defineShots(
  {
    mqtt: {
      path: sessionView('mqtt'),
      mock: mockUnfollowed,
      check: async (ctx) => {
        await connections(ctx);
        await expect(ctx.page.getByTestId('mqtt-signals')).toBeVisible();
        await expect(ctx.page.getByTestId('mqtt-unfollowed')).toBeVisible();
      },
    },
    'mqtt-brokers': { path: sessionView('mqtt', 'tab=brokers'), check: brokersOrClients },
    'mqtt-clients': { path: sessionView('mqtt', 'tab=clients'), check: brokersOrClients },
    'mqtt-connection': {
      path: sessionView('mqtt'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const list = await connections(ctx);
        // The first connection expanded (the sensor of the showcase): CONNECT with its will
        // message and masked password, CONNACK, end, subscription, transcript; then a PUBLISH
        // of the transcript unfolded on its payload.
        await list.getByRole('button', { expanded: false }).first().click();
        const transcript = page.getByTestId('mqtt-transcript');
        await expect(transcript).toBeVisible();
        await expect(page.getByRole('button', { name: filled(D.secret.show, { label: D.views.mqtt.detail.password }) }).first()).toBeVisible();
        await transcript.getByRole('button', { expanded: false }).nth(1).click();
        await expect(transcript.getByTestId('mqtt-payload')).toBeVisible();
        await page.waitForLoadState('networkidle');
        // The unfolded row from its top: CONNECT, CONNACK, end and the masked password.
        await list.getByRole('button', { expanded: true }).first().evaluate((el) => {
          el.scrollIntoView({ block: 'start' });
        });
      },
    },
    'mqtt-token': {
      path: sessionView('mqtt'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const list = await connections(ctx);
        // A device whose user name is an access token (P7.1): badge in the list, the token masked
        // in the detail.
        await page.getByPlaceholder(D.views.mqtt.connections.search).fill('thermo-7');
        await expect(list.getByText(D.views.mqtt.connections.badge.token, { exact: true })).toHaveCount(1);
        await list.getByRole('button', { expanded: false }).first().click();
        await expect(
          page.getByRole('button', { name: filled(D.secret.show, { label: D.views.mqtt.detail.usernameToken }) }).first(),
        ).toBeVisible();
        await page.waitForLoadState('networkidle');
        await list.getByRole('button', { expanded: true }).first().evaluate((el) => {
          el.scrollIntoView({ block: 'start' });
        });
      },
    },
    'mqtt-hex': {
      path: sessionView('mqtt', 'tab=messages'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await summary(ctx);
        // The binary message of the legacy gateway unfolded: hexadecimal dump only.
        const messages = page.getByRole('list', { name: D.views.mqtt.messages.label });
        await page.getByPlaceholder(D.views.mqtt.messages.search).fill('legacy-gw');
        await expect(messages.getByText('plant/', { exact: false })).toHaveCount(0);
        await messages.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByTestId('mqtt-payload')).toBeVisible();
        await page.waitForLoadState('networkidle');
        await messages.getByRole('button', { expanded: true }).first().evaluate((el) => {
          el.scrollIntoView({ block: 'start' });
        });
      },
    },
    'mqtt-messages': {
      path: sessionView('mqtt', 'tab=messages'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await summary(ctx);
        // The first message unfolded: payload excerpt as escaped text, properties.
        const messages = page.getByRole('list', { name: D.views.mqtt.messages.label });
        await expect(messages).toBeVisible();
        await messages.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByTestId('mqtt-payload')).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
    'mqtt-range': {
      path: async (page) => rangedPath(page, 'mqtt'),
      check: async (ctx) => {
        await connections(ctx);
        await expectWholeSessionNote(ctx);
      },
    },
    'mqtt-range-empty': {
      path: async (page) => emptyRangePath(page, 'mqtt'),
      check: async ({ page, D }) => {
        await expect(page.getByText(D.timeRange.emptyTitle).first()).toBeVisible();
      },
    },
    'mqtt-tls': {
      path: sessionView('mqtt', 'tab=tls'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await summary(ctx);
        // The TLS sessions of MQTT (port 8883, ALPN), the first one unfolded on the detail of the
        // TLS view.
        const list = page.getByRole('list', { name: D.views.mqtt.tls.label });
        await expect(list).toBeVisible();
        await list.getByRole('button', { expanded: false }).first().click();
        await expect(list.getByRole('button', { expanded: true })).toHaveCount(1);
        await page.waitForLoadState('networkidle');
        await list.evaluate((el) => {
          el.scrollIntoView({ block: 'start' });
        });
      },
    },
    'mqtt-ws': {
      path: sessionView('mqtt'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const list = await connections(ctx);
        // Connections over WebSocket only, the first one (the browser dashboard) unfolded on its
        // WebSocket section.
        await page.getByLabel(D.views.mqtt.connections.transportLabel).selectOption('ws');
        // The filtered page replaces the full one: wait until every row is a WebSocket one, or
        // the click below unfolds a row that is about to disappear.
        const rows = list.getByRole('listitem');
        await expect(rows.first()).toContainText(D.views.mqtt.connections.badge.webSocket);
        await expect(rows.filter({ hasNotText: D.views.mqtt.connections.badge.webSocket })).toHaveCount(0);
        await list.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByText(D.views.mqtt.detail.wsSubprotocol).first()).toBeVisible();
        await page.waitForLoadState('networkidle');
        await list.getByRole('button', { expanded: true }).first().evaluate((el) => {
          el.scrollIntoView({ block: 'start' });
        });
      },
    },
    'mqtt-topics': {
      path: sessionView('mqtt', 'tab=topics'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await summary(ctx);
        // The tree opened on `plant`, then `plant/line2/pressure` shown in the detail.
        const level = page.getByRole('table', { name: D.views.mqtt.topics.label }).or(page.getByRole('list', { name: D.views.mqtt.topics.label }));
        await expect(level).toBeVisible();
        await level.getByText('plant', { exact: true }).first().click();
        await level.getByText('line2', { exact: true }).first().click();
        await level.getByText('pressure', { exact: true }).first().click();
        await expect(page.getByTestId('mqtt-topic-detail')).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
  },
  { secrets: MQTT_SECRETS },
);
