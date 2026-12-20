import { expect } from '@playwright/test';
import { IMPORT_SESSION_ID, mockImportProgress } from '../support/anomalyMocks';
import { defineShots, filled, NO_SESSION, pattern, rangedPath, sessionView } from '../support/shots';

defineShots({
  overview: {
    path: sessionView('overview'),
    check: async ({ page, D, path }) => {
      await expect(page.getByTestId('overview-summary')).toBeVisible();
      await expect(page.getByRole('img', { name: pattern(D.views.overview.traffic.chartLabel) })).toBeVisible();
      // The demo session must show at least DNS, HTTP and TLS in the series.
      const id = path.split('/')[2] ?? NO_SESSION;
      const res = await page.request.get(`/api/v1/sessions/${id}/timeseries?points=200`);
      expect(res.ok()).toBe(true);
      const body = (await res.json()) as { series: { protocol: string }[] };
      const protocols = body.series.map((s) => s.protocol);
      for (const p of ['dns', 'http', 'tls']) expect(protocols).toContain(p);
    },
  },
  'overview-export': {
    path: sessionView('overview'),
    check: async ({ page, D }) => {
      // Save PCAP dialog with the time range: left open for the capture (read-only server:
      // the Save button stays disabled, nothing is written).
      await page.getByRole('button', { name: D.views.exportPcap.action, exact: true }).click();
      const dialog = page.getByRole('dialog', { name: D.views.exportPcap.dialog.title });
      await expect(dialog).toBeVisible();
      // The radio is visually hidden behind its label (segmented control): click the label.
      await dialog.getByText(D.views.exportPcap.dialog.range, { exact: true }).click();
      await expect(dialog.getByRole('radio', { name: D.views.exportPcap.dialog.range })).toBeChecked();
      await expect(dialog.getByRole('textbox', { name: D.views.exportPcap.dialog.from })).toBeVisible();
      await expect(dialog.getByRole('button', { name: D.views.exportPcap.dialog.start, exact: true })).toBeDisabled();
    },
  },
  'overview-range': { path: async (page) => rangedPath(page, 'overview') },
  'overview-import-range': {
    // Header of a session view under a time range while an import is followed: range chip and
    // import indicator side by side (the narrowest header of the app).
    path: async (page) => rangedPath(page, 'overview'),
    mock: async (page) => {
      await mockImportProgress(page);
      // The event stream stays open (a running import): a finished one would be forgotten when its
      // dialog closes. Registered last, this route wins over the finished stream of the mock.
      await page.route(`**/api/v1/sessions/${IMPORT_SESSION_ID}/events`, async () => {
        await new Promise<void>((resolve) => page.once('close', () => resolve()));
      });
    },
    check: async ({ page, D }) => {
      // The import is followed from the Captures list, then the view is reopened by the history.
      await page.evaluate(() => {
        window.location.hash = '#/captures';
      });
      await page.getByRole('button', { name: filled(D.views.captures.progress, { name: 'office-ring-buffer' }) }).click();
      const dialog = page.getByRole('dialog', { name: D.views.import.titleProgress });
      await expect(dialog).toBeVisible();
      // Ready: focus moved inside, which happens with the keyboard handler (Escape) in place.
      await expect.poll(() => dialog.evaluate((el) => el.contains(document.activeElement))).toBe(true);
      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
      await page.goBack();
      await page.locator('#main h1').first().waitFor();
      await expect(page.getByTestId('time-range-chip')).toBeVisible();
      await expect(page.getByTestId('import-indicator')).toBeVisible();
    },
  },
  'overview-range-dialog': {
    path: async (page) => rangedPath(page, 'overview'),
    check: async ({ page, D }) => {
      await page.getByRole('button', { name: D.timeRange.controls.edit, exact: true }).click();
      await expect(page.getByRole('dialog', { name: D.timeRange.dialog.title })).toBeVisible();
    },
  },
});
