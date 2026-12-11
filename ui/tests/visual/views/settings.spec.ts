import { expect, type Page } from '@playwright/test';
import { expectGeoipNotice, mockGeoipNotice } from '../support/geoip';
import { defineShots, filled, pattern, settled, type ShotContext } from '../support/shots';
import { mockUpdate } from '../support/updateMocks';
import type { ExportFileList } from '../../../src/api/types/ExportFileList';

/** Newer release (mocked): banner with the notes as text, result in About, release page link in web mode. */
async function updateAvailable({ page, D }: ShotContext): Promise<void> {
  // No download from the screenshot server.
  const banner = page.getByTestId('notice-update');
  await expect(banner).toContainText(pattern(D.views.updates.available.replace('{{version}}', '0.2.0'), { anywhere: true }));
  await expect(banner.getByTestId('update-release-page')).toBeVisible();
  await expect(page.getByTestId('update-status')).toHaveAttribute('data-status', 'available');
  await expect(page.getByTestId('update-section').getByTestId('update-release-page')).toBeVisible();
}

/**
 * Third-party licenses: the dialog as it opens (groups closed), then, for settings-licenses, a
 * search, one package and its license text shown.
 */
async function licenses({ page, D }: ShotContext) {
  await page.getByRole('button', { name: D.views.settings.thirdParty.open }).click();
  const dialog = page.getByRole('dialog', { name: D.views.settings.thirdParty.title });
  await expect(dialog.getByTestId('licenses-count')).toBeVisible();
  await expect(dialog.getByTestId('license-package')).toHaveCount(0);
  return dialog;
}

/** Files of the exports folder (mocked: the screenshot server never writes any). */
const EXPORT_FILES: ExportFileList = {
  folder: '/home/analyst/.local/share/NetSift/exports',
  files: [
    { name: 'netsift-01jc0ffe-technical-fr-v1w2x3y4.pdf', kind: 'report_pdf', size: 412_331, modified_at_us: 1_794_139_200_000_000 },
    { name: 'netsift-01jc0ffe-summary-en-q6r7s8t9.html', kind: 'report_html', size: 58_112, modified_at_us: 1_794_135_600_000_000 },
    { name: 'netsift-01jc0ffe-flow-18446744073709551615-k2m3n4p5.pcapng', kind: 'pcap', size: 1_532_211, modified_at_us: 1_794_132_000_000_000 },
    { name: 'netsift-01jc0ffe-session-a8b9c0d1.pcapng', kind: 'pcap', size: 4_821_337_088, modified_at_us: 1_794_128_400_000_000 },
  ],
  total: 4,
};

async function mockExportFiles(page: Page): Promise<void> {
  await page.route('**/api/v1/export-files', (route) => route.fulfill({ json: EXPORT_FILES }));
}

/** The exported files listed; deletion disabled on the read-only screenshot server. */
async function exportFiles({ page, D, width }: ShotContext) {
  const card = page.locator('section').filter({ has: page.getByTestId('export-files') });
  // A table from 768 px, cards below (`DataTable cards`).
  const list = card.getByRole(width >= 768 ? 'table' : 'list', { name: D.views.exportFiles.listLabel });
  await expect(list).toContainText(D.views.exportFiles.kind.report_pdf);
  return card;
}

defineShots({
  settings: {
    path: '/settings',
    check: async ({ page, D }) => {
      // /server-info is authenticated: "Read-only" proves the proxy injects a valid token.
      await expect(page.getByTestId('backend-status')).toContainText(D.views.settings.backendOk.split(',')[0] ?? '');
      await expect(page.getByTestId('server-mode')).toHaveText(D.views.settings.readOnly);
      // Online checks read from the server settings: off by default, locked when read-only.
      const online = page.getByTestId('online-settings');
      for (const name of [D.views.online.geoipCheck, D.views.online.updateCheck]) {
        const toggle = online.getByRole('switch', { name });
        await expect(toggle).toHaveAttribute('aria-checked', 'false');
        await expect(toggle).toBeDisabled();
      }
    },
  },
  'settings-geoip-outdated': {
    path: '/settings',
    mock: async (page) => mockGeoipNotice(page, 'outdated'),
    check: async (ctx) => expectGeoipNotice(ctx, 'outdated'),
  },
  'settings-licenses': {
    path: '/settings',
    check: async (ctx) => {
      const dialog = await licenses(ctx);
      await dialog.getByRole('searchbox').fill('tauri');
      await dialog.getByRole('button', { name: ctx.D.views.settings.thirdParty.showText }).first().click();
      await expect(dialog.locator('pre').first()).toBeVisible();
      await settled(ctx.page);
    },
  },
  'settings-licenses-initial': {
    path: '/settings',
    check: async (ctx) => {
      await licenses(ctx);
    },
  },
  'settings-notices-both': {
    path: '/settings',
    mock: async (page) => {
      await mockGeoipNotice(page, 'outdated');
      await mockUpdate(page);
    },
    check: async (ctx) => {
      await expectGeoipNotice(ctx, 'outdated');
      // MAX_NOTICES = 2: the GeoIP and update banners stack under the header, in registry order.
      const area = ctx.page.getByTestId('notice-area');
      await expect(area.getByTestId('notice-geoip')).toBeVisible();
      await expect(area.getByTestId('notice-update')).toBeVisible();
      await expect(area.locator('[data-testid^="notice-"]')).toHaveCount(2);
    },
  },
  'settings-exports': {
    path: '/settings',
    mock: mockExportFiles,
    check: async (ctx) => {
      const card = await exportFiles(ctx);
      const name = EXPORT_FILES.files[0]?.name ?? '';
      const del = card.getByRole('button', { name: filled(ctx.D.views.exportFiles.delete, { name }) });
      await expect(del).toBeDisabled();
      // The actions stay in view, without scrolling the table sideways.
      const frame = await card.getByTestId('datatable').boundingBox();
      const button = await del.boundingBox();
      expect(frame && button && button.x + button.width <= frame.x + frame.width).toBe(true);
      await card.scrollIntoViewIfNeeded();
    },
  },
  'settings-exports-delete': {
    path: '/settings',
    mock: async (page) => {
      await mockExportFiles(page);
      // A writable server, for the confirmation (nothing is deleted: the dialog stays open).
      await page.route('**/api/v1/server-info', async (route) => {
        const response = await route.fetch();
        const info = (await response.json()) as Record<string, unknown>;
        await route.fulfill({ response, json: { ...info, read_only: false } });
      });
    },
    check: async (ctx) => {
      const card = await exportFiles(ctx);
      const name = EXPORT_FILES.files[2]?.name ?? '';
      await card.getByRole('button', { name: filled(ctx.D.views.exportFiles.delete, { name }) }).click();
      const dialog = ctx.page.getByRole('dialog', { name: ctx.D.views.exportFiles.confirm.title });
      await expect(dialog).toContainText(name);
      await expect(dialog.getByRole('button', { name: ctx.D.common.cancel })).toBeFocused();
    },
  },
  'settings-update': { path: '/settings', mock: mockUpdate, check: updateAvailable },
  'settings-update-notes': {
    path: '/settings',
    mock: mockUpdate,
    check: async (ctx) => {
      const { page, D } = ctx;
      await updateAvailable(ctx);
      await page.getByTestId('update-section').getByRole('button', { name: D.views.updates.notes }).click();
      const dialog = page.getByRole('dialog', { name: filled(D.views.updates.notesTitle, { version: '0.2.0' }) });
      await expect(dialog.locator('pre')).toContainText('<b>Markup stays text</b>');
    },
  },
});
