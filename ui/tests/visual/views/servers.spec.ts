import { expect } from '@playwright/test';
import { defineShots, filled, pattern, rangedPath, scrollMain, sessionView, type ShotContext } from '../support/shots';

async function serversData({ page, D, view }: ShotContext): Promise<void> {
  await expect(page.getByRole('list', { name: D.views.servers.rolesLabel })).toBeVisible();
  const dnsServers = filled(D.views.servers.listLabel, { role: 'DNS' });
  const dns = page.getByRole('table', { name: dnsServers }).or(page.getByRole('list', { name: dnsServers }));
  await expect(dns).toBeVisible();
  // The first DNS server expanded: its evidence is laid out and checked too.
  await page.getByRole('button', { name: pattern(D.views.servers.showEvidence) }).first().click();
  await expect(
    page
      .getByRole('table', { name: pattern(D.views.servers.evidenceLabel) })
      .or(page.getByRole('list', { name: pattern(D.views.servers.evidenceLabel) })),
  ).toBeVisible();
  if (view === 'servers-range') {
    // The file server too: its folded browser announcements, marked "whole session".
    await page.getByRole('button', { name: filled(D.views.servers.showEvidence, { server: 'FILESRV01' }) }).click();
    await expect(page.getByText(D.timeRange.wholeSession).first()).toBeVisible();
  }
  await scrollMain(page);
}

async function categories({ page, D, view }: ShotContext): Promise<void> {
  const dnsServers = filled(D.views.servers.listLabel, { role: 'DNS' });
  await expect(page.getByRole('table', { name: dnsServers }).or(page.getByRole('list', { name: dnsServers }))).toBeVisible();
  await page.getByRole('button', { name: pattern(D.views.servers.categories) }).click();
  await expect(page.getByRole('group', { name: D.views.servers.categories })).toBeVisible();
  if (view === 'servers-empty') {
    // LAN servers off: the roles served only on the LAN say that none matches the categories.
    await page.getByRole('checkbox', { name: D.addressCategories.private }).uncheck();
    await expect(page.getByText(filled(D.views.servers.emptyFiltered.categories, { role: 'LDAP' }))).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('group', { name: D.views.servers.categories })).toBeHidden();
  }
  await page.waitForLoadState('networkidle');
}

/** DHCPv6 servers (direct and relayed) and NTP broadcasts (P7.8): every DHCP and NTP server expanded. */
async function dhcpv6({ page, D }: ShotContext): Promise<void> {
  for (const role of ['DHCP', 'NTP']) {
    const label = filled(D.views.servers.listLabel, { role });
    const list = page.getByRole('table', { name: label }).or(page.getByRole('list', { name: label }));
    await expect(list).toBeVisible();
    const buttons = list.getByRole('button', { name: pattern(D.views.servers.showEvidence) });
    const n = await buttons.count();
    for (let i = 0; i < n; i++) await buttons.nth(i).click();
  }
  await expect(page.getByText(D.views.servers.kinds.dhcp_advertise).first()).toBeVisible();
  await expect(page.getByText(D.views.servers.kinds.dhcp_reply).first()).toBeVisible();
  await expect(page.getByText(D.views.servers.kinds.ntp_broadcast).first()).toBeVisible();
  await expect(page.getByText('2001:db8:ffff::547').first()).toBeAttached();
  await scrollMain(page);
}

defineShots({
  servers: { path: sessionView('servers'), check: serversData },
  'servers-dhcpv6': { path: sessionView('servers'), check: dhcpv6 },
  'servers-empty': { path: sessionView('servers'), check: categories },
  'servers-filter': { path: sessionView('servers'), check: categories },
  'servers-range': { path: async (page) => rangedPath(page, 'servers'), check: serversData },
  'servers-search': {
    // A search that finds nothing (P7.7): the message names the search, not the categories.
    path: sessionView('servers'),
    check: async ({ page, D }) => {
      await expect(page.getByRole('list', { name: D.views.servers.rolesLabel })).toBeVisible();
      await page.getByRole('searchbox', { name: D.views.servers.search }).fill('no-such-host');
      await expect(page.getByText(D.views.servers.noMatch.search)).toBeVisible();
      await expect(page.getByText(filled(D.views.servers.emptyFiltered.search, { role: 'DNS' }))).toBeVisible();
      await page.waitForLoadState('networkidle');
    },
  },
});
