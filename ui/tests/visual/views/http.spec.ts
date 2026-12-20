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

/** Secrets of the URIs, headers and forms of the demo (fake fixture values, P7.1), masked before storage. */
const QUERY_SECRETS = [
  'q-hunter2-7c1d',
  'form-s3cret-9e4a',
  'tok-3f9b1c77a2',
  'ref-pass-55e0',
  'loc-token-a81f',
  'ui-pass-6b2e',
  'js-0a1b2c3d4e',
  'semi-pw-3d71',
  'refresh-tk-90ab',
  // P7.5: JSON login and OAuth token response, Digest response (Authorization, masked by the UI).
  'json-pw-fixture',
  'at-fixture-3c9e7a1b',
  'rt-fixture-8d2f4e6a',
  'd1e5f0a0b9c8d7e6f5a4b3c2d1e0f9a8',
];

/** The JSON login answered by OAuth tokens, its body tab open: the response preview masks the tokens. */
async function maskedJson({ page, D }: ShotContext): Promise<void> {
  const list = page.getByRole('list', { name: filled(D.views.http.listLabel) });
  await expect(list).toBeVisible();
  const before = (await page.getByTestId('http-row-count').textContent()) ?? '';
  await page.getByRole('searchbox').fill('auth/login');
  await expect(page.getByTestId('http-row-count')).not.toHaveText(before);
  await list.getByRole('button', { expanded: false }).first().click();
  await list.getByRole('tab', { name: D.views.http.detail.body }).first().click();
  await expect(list.getByText('"access_token":"<masked>"', { exact: false }).first()).toBeVisible();
  await page.waitForLoadState('networkidle');
  await list.getByRole('button', { expanded: true }).first().evaluate((el) => {
    el.scrollIntoView({ block: 'start' });
  });
}

/** The long request whose authority, path parameter and query carry masked secrets, unfolded. */
async function maskedUri({ page, D }: ShotContext): Promise<void> {
  const list = page.getByRole('list', { name: filled(D.views.http.listLabel) });
  await expect(list).toBeVisible();
  const before = (await page.getByTestId('http-row-count').textContent()) ?? '';
  await page.getByRole('searchbox').fill('checkout');
  await expect(page.getByTestId('http-row-count')).not.toHaveText(before);
  await list.getByRole('button', { expanded: false }).first().click();
  await expect(page.getByRole('table', { name: D.views.http.detail.requestHeaders }).first()).toBeVisible();
  await expect(list.getByText('jsessionid=<masked>', { exact: false }).first()).toBeVisible();
  await page.waitForLoadState('networkidle');
  await list.getByRole('button', { expanded: true }).first().evaluate((el) => {
    el.scrollIntoView({ block: 'start' });
  });
}

defineShots(
  {
    http: { path: sessionView('http'), check: httpData },
    'http-range': { path: async (page) => rangedPath(page, 'http') },
    'http-headers': { path: sessionView('http-headers'), check: httpData },
    'http-masked': { path: sessionView('http'), check: maskedUri },
    'http-json': { path: sessionView('http'), check: maskedJson },
  },
  { secrets: QUERY_SECRETS },
);
