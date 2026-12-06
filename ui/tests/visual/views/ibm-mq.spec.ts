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

/** Passwords of the IBM MQ user ID data of the demo (fake fixture values), never shown in clear text. */
const IBM_MQ_SECRETS = ['mq-fixture', 'guess-fixt', 'guess1-fixt', 'guess2-fixt', 'guess3-fixt', 'guess4-fixt', 'guess5-fixt', 'mqm-fixture'];

/** IBM MQ connections not followed during the import (bounds never reached by the demo). */
async function mockUnfollowed(page: Page): Promise<void> {
  await page.route(
    (url) => /^\/api\/v1\/sessions\/[^/]+\/ibm-mq\/stats$/.test(url.pathname),
    async (route) => {
      const res = await route.fetch();
      return route.fulfill({ response: res, json: { ...((await res.json()) as object), unfollowed: 1240 } });
    },
  );
}

async function summary({ page }: ShotContext): Promise<void> {
  await expect(page.getByTestId('ibm-mq-summary')).toBeVisible();
}

async function connections(ctx: ShotContext) {
  await summary(ctx);
  const list = ctx.page.getByRole('list', { name: ctx.D.views.ibmMq.connections.label });
  await expect(list).toBeVisible();
  return list;
}

/** A table of the view (cards below 768 px), scrolled to its bottom. */
async function table(ctx: ShotContext, label: string): Promise<void> {
  const { page } = ctx;
  await summary(ctx);
  await expect(page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }))).toBeVisible();
  await scrollMain(page, 'bottom');
}

defineShots(
  {
    'ibm-mq': {
      path: sessionView('ibm-mq'),
      mock: mockUnfollowed,
      check: async (ctx) => {
        await connections(ctx);
        await expect(ctx.page.getByTestId('ibm-mq-signals')).toBeVisible();
        await expect(ctx.page.getByTestId('ibm-mq-unfollowed')).toBeVisible();
      },
    },
    'ibm-mq-connection': {
      path: sessionView('ibm-mq'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const list = await connections(ctx);
        // The first connection of the showcase expanded (application with user ID data):
        // negotiation, identity with the masked password, objects, transcript; then its first
        // message unfolded on its descriptor and excerpt.
        await list.getByRole('button', { expanded: false }).first().click();
        const transcript = page.getByTestId('ibm-mq-transcript');
        await expect(transcript).toBeVisible();
        await expect(page.getByRole('button', { name: filled(D.secret.show, { label: D.views.ibmMq.detail.password }) }).first()).toBeVisible();
        await transcript.getByRole('button', { expanded: false }).first().click();
        await expect(transcript.getByTestId('ibm-mq-excerpt')).toBeVisible();
        await page.waitForLoadState('networkidle');
        await list.getByRole('button', { expanded: true }).first().evaluate((el) => {
          el.scrollIntoView({ block: 'start' });
        });
      },
    },
    'ibm-mq-messages': {
      path: sessionView('ibm-mq', 'tab=messages'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await summary(ctx);
        // The EBCDIC message of the mainframe unfolded: descriptor and decoded excerpt.
        const messages = page.getByRole('list', { name: D.views.ibmMq.messages.label });
        await expect(messages).toBeVisible();
        await page.getByPlaceholder(D.views.ibmMq.messages.search).fill('PAYROLL');
        await expect(messages.getByText('ORDERS.IN', { exact: false })).toHaveCount(0);
        await messages.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByTestId('ibm-mq-excerpt')).toBeVisible();
        await page.waitForLoadState('networkidle');
        await messages.getByRole('button', { expanded: true }).first().evaluate((el) => {
          el.scrollIntoView({ block: 'start' });
        });
      },
    },
    'ibm-mq-queues': {
      path: sessionView('ibm-mq', 'tab=queues'),
      check: async (ctx) => {
        await table(ctx, ctx.D.views.ibmMq.queues.label);
      },
    },
    'ibm-mq-qmgrs': {
      path: sessionView('ibm-mq', 'tab=queue-managers'),
      check: async (ctx) => {
        await table(ctx, ctx.D.views.ibmMq.queueManagers.label);
      },
    },
    'ibm-mq-tls': {
      path: sessionView('ibm-mq', 'tab=tls'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await summary(ctx);
        // The first TLS channel unfolded on the session detail of the TLS view.
        const list = page.getByRole('list', { name: D.views.ibmMq.tls.label });
        await expect(list).toBeVisible();
        await list.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByTestId('tls-session-detail')).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
    'ibm-mq-range': {
      path: async (page) => rangedPath(page, 'ibm-mq'),
      check: async (ctx) => {
        await connections(ctx);
        await expectWholeSessionNote(ctx);
      },
    },
    'ibm-mq-range-empty': {
      path: async (page) => emptyRangePath(page, 'ibm-mq'),
      check: async ({ page, D }) => {
        await expect(page.getByText(D.timeRange.emptyTitle).first()).toBeVisible();
      },
    },
  },
  { secrets: IBM_MQ_SECRETS },
);
