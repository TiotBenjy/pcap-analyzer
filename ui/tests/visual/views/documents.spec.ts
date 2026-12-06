import { expect } from '@playwright/test';
import { defineShots, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

async function documentsData({ page, D }: ShotContext) {
  await expect(page.getByTestId('documents-summary')).toBeVisible();
  const list = page.getByRole('list', { name: D.views.documents.list.label });
  await expect(list).toBeVisible();
  // Download only: nothing extracted is ever rendered in the list.
  await expect(list.locator('img, iframe, object, embed')).toHaveCount(0);
  return list;
}

defineShots({
  documents: { path: sessionView('documents'), check: documentsData },
  'documents-range': {
    path: async (page) => rangedPath(page, 'documents'),
    // Occurrences and times are those of the range: no whole-session note.
    check: documentsData,
  },
  'documents-detail': {
    path: sessionView('documents'),
    check: async (ctx) => {
      const { page, D } = ctx;
      const list = await documentsData(ctx);
      // The executable named like a PDF, expanded: warning, origin, digest and download.
      await page.getByRole('switch', { name: new RegExp(D.views.documents.filters.mismatch) }).click();
      await expect(list.getByText('contract.doc')).toHaveCount(0);
      await page.getByPlaceholder(D.views.documents.filters.search).fill('invoice.pdf');
      await expect(list.getByRole('button')).toHaveCount(1);
      await list.getByRole('button', { expanded: false }).first().click();
      await expect(page.getByRole('note')).toBeVisible();
      await expect(page.getByRole('button', { name: D.views.documents.detail.download })).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page);
    },
  },
  'documents-smb': {
    path: sessionView('documents'),
    check: async (ctx) => {
      const { page, D } = ctx;
      const list = await documentsData(ctx);
      // The files of the SMB share, the board report expanded: share, SMB path, flow.
      await page.getByLabel(D.views.documents.filters.source).selectOption('smb');
      await page.getByPlaceholder(D.views.documents.filters.search).fill('q3-board');
      await expect(list.getByRole('button')).toHaveCount(1);
      await list.getByRole('button', { expanded: false }).first().click();
      await expect(page.getByText(D.views.documents.detail.share, { exact: true })).toBeVisible();
      await expect(page.getByText(D.views.documents.detail.smbPath, { exact: true })).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scrollMain(page);
    },
  },
});
