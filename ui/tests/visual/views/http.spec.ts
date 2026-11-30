import { expect } from '@playwright/test';
import { defineShots, filled, pattern, rangedPath, sessionView, type ShotContext } from '../support/shots';

async function httpData({ page, D, view }: ShotContext): Promise<void> {
  const list = filled(view === 'http' ? D.views.http.listLabel : D.views.httpHeaders.listLabel);
  // Methods: a donut up to five groups, bars beyond.
  await expect(
    page.getByRole('img', { name: pattern(D.views.http.methodsLabel) }).or(page.getByRole('list', { name: D.views.http.methodsLabel })),
  ).toBeVisible();
  await expect(page.getByRole('list', { name: list })).toBeVisible();
  if (view === 'http-headers') {
    // Search a session cookie: the expanded row then shows masked values and highlights.
    const before = (await page.getByTestId('http-row-count').textContent()) ?? '';
    await page.getByRole('searchbox').fill('session');
    await expect(page.getByTestId('http-row-count')).not.toHaveText(before);
    await page.waitForLoadState('networkidle');
  }
  // The first row expanded: details (and masked header values) are part of the review.
  await page.getByRole('list', { name: list }).getByRole('button', { expanded: false }).first().click();
  await expect(page.getByRole('table', { name: D.views.http.detail.requestHeaders }).first()).toBeVisible();
  await page.waitForLoadState('networkidle');
}

defineShots({
  http: { path: sessionView('http'), check: httpData },
  'http-range': { path: async (page) => rangedPath(page, 'http') },
  'http-headers': { path: sessionView('http-headers'), check: httpData },
});
