import { expect, type Page } from '@playwright/test';
import { pattern, type ShotContext } from './shots';

// Views captured with the GeoIP notice (P4.9). The shots server is read-only, so it never offers
// the database: `GET /geoip/status` is mocked, and `server-info` / `settings` are patched (writable
// server, startup check on) so that the banner and Settings > Online render as a user sees them.

export type GeoipNotice = 'missing' | 'outdated';

/** `YYYY-MM` of the month `back` months before the current one (UTC). */
function monthKey(back = 0): string {
  const now = new Date();
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1));
  return `${String(d.getUTCFullYear())}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

export async function mockGeoipNotice(page: Page, kind: GeoipNotice): Promise<void> {
  const status =
    kind === 'missing'
      ? { state: 'missing', built_month: null, online: 'off', published_month: null, offer: 'download' }
      : { state: 'outdated', built_month: monthKey(2), online: 'published', published_month: monthKey(), offer: 'update' };
  await page.route('**/api/v1/geoip/status', (route) =>
    route.fulfill({ json: { current_month: monthKey(), ...status } }),
  );
  // Settings > About shows the same database as the banner.
  const built = new Date(`${monthKey(2)}-01T00:00:00Z`).getTime() * 1000;
  const geoip =
    kind === 'outdated'
      ? { status: 'available', source: 'bundled', built_at_us: built, size_bytes: 8 << 20, installed_at_us: null }
      : { status: 'missing', source: null, built_at_us: null, size_bytes: null, installed_at_us: null };
  await page.route('**/api/v1/server-info', async (route) => {
    const res = await route.fetch();
    return route.fulfill({ response: res, json: { ...((await res.json()) as object), read_only: false, geoip } });
  });
  await page.route('**/api/v1/settings', async (route) => {
    if (route.request().method() !== 'GET') return route.continue();
    const res = await route.fetch();
    const body = (await res.json()) as { online: object };
    return route.fulfill({ response: res, json: { ...body, online: { ...body.online, geoip_check: kind === 'outdated' } } });
  });
}

/** The GeoIP banner with its action, and the result of the startup check in Settings when outdated. */
export async function expectGeoipNotice({ page, D }: ShotContext, kind: GeoipNotice): Promise<void> {
  const banner = page.getByTestId('notice-geoip');
  await expect(banner).toBeVisible();
  const action = kind === 'missing' ? D.views.geoipPrompt.download : D.views.geoipPrompt.update;
  await expect(banner.getByRole('button', { name: action, exact: true })).toBeEnabled();
  await expect(banner.getByRole('button', { name: D.notices.dismiss })).toBeVisible();
  if (kind === 'outdated') {
    await expect(page.getByTestId('geoip-check-status')).toContainText(pattern(D.views.geoipPrompt.checkPublished, { anywhere: true }));
  }
}
