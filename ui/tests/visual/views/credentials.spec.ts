import { expect } from '@playwright/test';
import { DEMO_SECRETS } from '../support/demoSecrets';
import { defineShots, inspectLayout, pattern, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

async function credentialsData({ page, D }: ShotContext) {
  const list = page.getByRole('list', { name: D.views.credentials.list.label, exact: true });
  await expect(list).toBeVisible();
  await expect(
    page
      .getByRole('table', { name: D.views.credentials.paths.label })
      .or(page.getByRole('list', { name: D.views.credentials.paths.label })),
  ).toBeVisible();
  return list;
}

defineShots(
  {
    credentials: { path: sessionView('credentials'), check: credentialsData },
    'credentials-range': { path: async (page) => rangedPath(page, 'credentials'), check: credentialsData },
    'credentials-export': {
      path: sessionView('credentials'),
      check: async (ctx) => {
        const { page, D, width, theme, shotDir } = ctx;
        await credentialsData(ctx);
        // Confirmation dialog: checked and captured on its own, then the export runs and the
        // sensitive-data banner is part of the main capture.
        await page.getByRole('button', { name: D.views.credentials.export.csv, exact: true }).first().click();
        const dialog = page.getByRole('dialog', { name: D.views.credentials.export.title });
        await expect(dialog).toBeVisible();
        const r = await inspectLayout(page);
        expect(r.pageOverflow, 'horizontal page overflow (export dialog)').toBeNull();
        expect(r.documentScroll, 'the document scrolls (export dialog)').toBeNull();
        expect(r.bodyScroll, 'the body scrolls (export dialog)').toBeNull();
        expect(r.escaping, 'absolutely positioned boxes outside their scroll container (export dialog)').toEqual([]);
        expect(r.untitled, 'truncatable elements without title (export dialog)').toEqual([]);
        await page.screenshot({ path: `${shotDir}/credentials-export-dialog-${width}-${theme}.png` });
        const download = page.waitForEvent('download');
        await dialog.getByRole('button', { name: D.views.credentials.export.confirm, exact: true }).click();
        const file = await download;
        expect(file.suggestedFilename()).toMatch(/^credentials-.*\.csv$/);
        await expect(page.getByText(pattern(D.views.credentials.export.banner, { anywhere: true }))).toBeVisible();
        await expect(dialog).toBeHidden();
      },
    },
    'credentials-open': {
      path: sessionView('credentials'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const list = await credentialsData(ctx);
        // The first card expanded: its secret is fetched but stays masked in the capture.
        await list.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByText(pattern(D.secret.hidden_other.split('(')[0] ?? '')).first()).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
  },
  { secrets: DEMO_SECRETS },
);
