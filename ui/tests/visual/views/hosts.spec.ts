import { expect, type Page } from '@playwright/test';
import { DEMO_SECRETS } from '../support/demoSecrets';
import { defineShots, demoSessionId, rangedPath, type ShotContext } from '../support/shots';

interface HostRow {
  endpoint: { ip: string; names: string[] };
}

/** Hosts of the demo session (or of its busiest range), most bytes first. */
async function demoHosts(page: Page, query = ''): Promise<{ id: string; hosts: HostRow[] }> {
  const id = await demoSessionId(page);
  const res = await page.request.get(`/api/v1/sessions/${id}/hosts?limit=1000${query === '' ? '' : `&${query}`}`);
  if (!res.ok()) return { id, hosts: [] };
  return { id, hosts: ((await res.json()) as { items: HostRow[] }).items };
}

/** Page of the first host matching `pick` (the busiest host by default), under the range of `ranged`. */
function hostPage(pick: (h: HostRow) => boolean = () => true, ranged = false): (page: Page) => Promise<string> {
  return async (page) => {
    if (!ranged) {
      const { id, hosts } = await demoHosts(page);
      const host = hosts.find(pick) ?? hosts[0];
      return `/sessions/${id}/hosts/${host?.endpoint.ip ?? '192.0.2.1'}`;
    }
    const path = await rangedPath(page, 'hosts');
    const [base, query = ''] = path.split('?');
    const { hosts } = await demoHosts(page, query);
    return `${base}/${hosts.find(pick)?.endpoint.ip ?? hosts[0]?.endpoint.ip ?? '192.0.2.1'}?${query}`;
  };
}

/** A name longer than any line, among others: the title and the names of the identity truncate or wrap. */
const LONG_NAME = `${'very-long-label-of-a-host-name-'.repeat(6)}example.test`;

async function mockLongName(page: Page): Promise<void> {
  await page.route(
    (url) => /^\/api\/v1\/sessions\/[^/]+\/hosts\/[^/]+$/.test(url.pathname) && !url.pathname.endsWith('/stats'),
    async (route) => {
      const res = await route.fetch();
      const body = (await res.json()) as { host: { endpoint: { names: string[] } } };
      const names = [LONG_NAME, ...Array.from({ length: 8 }, (_, i) => `alias-${i}.example.test`), ...body.host.endpoint.names];
      return route.fulfill({ response: res, json: { ...body, host: { ...body.host, endpoint: { ...body.host.endpoint, names } } } });
    },
  );
}

async function listData({ page, D }: ShotContext): Promise<void> {
  const label = D.views.hosts.list.label;
  await expect(page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }))).toBeVisible();
}

async function pageData({ page, D }: ShotContext): Promise<void> {
  await expect(page.getByRole('navigation', { name: D.views.hosts.page.sections })).toBeVisible();
  // Every section loaded (no skeleton left), the chart drawn or its empty state shown.
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await page.waitForLoadState('networkidle');
}

defineShots(
  {
    hosts: { path: async (page) => `/sessions/${await demoSessionId(page)}/hosts`, check: listData },
    'hosts-detail': { path: hostPage(), check: pageData },
    'hosts-range': { path: hostPage(() => true, true), check: pageData },
    'hosts-ipv6': { path: hostPage((h) => h.endpoint.ip.includes(':')), check: pageData },
    'hosts-long-name': {
      path: hostPage(),
      mock: mockLongName,
      check: async (ctx) => {
        await pageData(ctx);
        await expect(ctx.page.getByRole('heading', { level: 1, name: LONG_NAME })).toBeVisible();
      },
    },
  },
  { secrets: DEMO_SECRETS },
);
