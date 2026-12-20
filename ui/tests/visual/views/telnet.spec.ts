import { expect } from '@playwright/test';
import { defineShots, expectWholeSessionNote, filled, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

/** Passwords typed in the Telnet sessions of the demo (fake fixture values), never shown in clear text. */
const TELNET_SECRETS = ['user-fixture', 'switch-fixture', 'wrong-fixture', 'env-fixture', 'cam-fixture', 'split-fixture', 'monitor-fixture'];

async function telnetData({ page, D }: ShotContext) {
  await expect(page.getByTestId('telnet-summary')).toBeVisible();
  const sessions = page.getByRole('list', { name: D.views.telnet.sessions.label });
  await expect(sessions).toBeVisible();
  return sessions;
}

defineShots(
  {
    telnet: { path: sessionView('telnet'), check: telnetData },
    'telnet-range': {
      path: async (page) => rangedPath(page, 'telnet'),
      check: async (ctx) => {
        await telnetData(ctx);
        // Folded byte counters: "whole session" under the column title, or in each row below md.
        await expectWholeSessionNote(ctx);
      },
    },
    'telnet-transcript': {
      path: sessionView('telnet'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const sessions = await telnetData(ctx);
        // The first session expanded: metadata, transcript in a wrapped mono block, password masked.
        await sessions.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByTestId('telnet-transcript')).toBeVisible();
        await expect(page.getByRole('button', { name: filled(D.secret.show, { label: D.views.telnet.detail.password }) }).first()).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
    'telnet-single': {
      path: sessionView('telnet'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await telnetData(ctx);
        // A search that leaves one session (P7.7): it opens on its own.
        await page.getByRole('searchbox', { name: D.views.telnet.sessions.search }).fill('jdoe');
        await expect(page.getByTestId('telnet-transcript')).toBeVisible();
        await page.waitForLoadState('networkidle');
      },
    },
    'telnet-truncated': {
      path: sessionView('telnet'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const sessions = await telnetData(ctx);
        // The camera session (2323) expanded: a transcript cut at its bound, in the scrolling list.
        const row = sessions.getByRole('button', {
          name: filled(D.views.telnet.sessions.rowLabel, { client: '192.168.1.11', server: '192.168.1.70' }),
        });
        await row.first().click();
        await expect(page.getByTestId('telnet-transcript')).toBeVisible();
        const note = page.getByText(D.views.telnet.detail.truncated);
        await note.scrollIntoViewIfNeeded();
        await expect(note).toBeVisible();
        await page.waitForLoadState('networkidle');
      },
    },
  },
  { secrets: TELNET_SECRETS },
);
