import { expect, type Page } from '@playwright/test';
import type { ConnectionStats } from '../../../src/api/types/ConnectionStats';
import { mockNotAnalyzed, mockRefusedList, mockUnreadableSession } from '../support/sessionProblemMocks';
import { defineShots, filled, pattern, rangedPath, sessionView, type ShotContext } from '../support/shots';

async function connectionsData({ page, D, width }: ShotContext): Promise<void> {
  await expect(page.getByRole('table', { name: D.views.connections.table.label }).or(page.getByRole('list', { name: D.views.connections.table.label }))).toBeVisible();
  await expect(page
      .getByRole('list', { name: filled(D.views.connections.countries.listLabel, { title: D.views.connections.countries.sources }) })
      .or(page.getByText(D.views.connections.countries.noCountry).first())).toBeVisible();
  // Chord diagram from 768 px, ranked pairs below.
  await expect(
    width >= 768
      ? page.getByRole('img', { name: pattern(D.views.connections.chord.chartLabel) })
      : page.getByRole('list', { name: D.views.connections.chord.listLabel }),
  ).toBeVisible();
}

/**
 * Geolocated countries (the shots server has no GeoIP database): a dozen countries over five
 * orders of magnitude, so that every step of the scale and the legend show.
 */
async function mockCountries(page: Page): Promise<void> {
  const side = (rows: [string, number, number][]) => {
    const countries = rows.map(([country, bytes, hosts]) => ({ country, bytes, hosts }));
    const placed = countries.reduce((sum, c) => sum + c.bytes, 0);
    const unknown = { bytes: 48_000, hosts: 2 };
    const local = { bytes: 14_000_000, hosts: 74 };
    return { countries, unknown, local, total_bytes: placed + unknown.bytes + local.bytes };
  };
  const stats: ConnectionStats = {
    analyzed: true,
    sources: side([
      ['US', 182_000_000, 14],
      ['DE', 41_000_000, 6],
      ['FR', 23_500_000, 9],
      ['NL', 6_200_000, 3],
      ['GB', 2_900_000, 4],
      ['JP', 820_000, 2],
      ['BR', 240_000, 1],
      ['IN', 96_000, 2],
      ['AU', 31_000, 1],
      ['ZA', 8_200, 1],
      ['CA', 2_100, 1],
    ]),
    destinations: side([
      ['US', 9_400_000, 11],
      ['IE', 3_100_000, 2],
      ['FR', 1_800_000, 7],
      ['SG', 410_000, 1],
      ['SE', 52_000, 1],
      ['RU', 4_400, 1],
    ]),
  };
  await page.route(/\/api\/v1\/sessions\/[^/]+\/connections\/stats/, (route) => route.fulfill({ json: stats }));
}

defineShots({
  connections: { path: sessionView('connections'), check: connectionsData },
  'connections-countries': {
    // Choropleth of each side with its legend, then the table of the countries opened.
    path: sessionView('connections'),
    mock: mockCountries,
    check: async (ctx) => {
      const { page, D } = ctx;
      await connectionsData(ctx);
      const sources = D.views.connections.countries.sources;
      await expect(page.getByRole('img', { name: filled(D.views.connections.countries.mapLabel, { title: sources }) })).toBeVisible();
      await expect(page.getByTestId('country-legend')).toHaveCount(2);
      await page.getByText(filled(D.views.connections.countries.tableSummary_other, { count: '11' })).click();
      await expect(page.getByRole('table', { name: filled(D.views.connections.countries.tableCaption, { title: sources }) })).toBeVisible();
    },
  },
  'connections-resize': {
    // Keyboard focus on a resize handle (accent bar), moved by one step and announced.
    path: sessionView('connections'),
    check: async (ctx) => {
      const { page, D, width } = ctx;
      await connectionsData(ctx);
      if (width < 768) return;
      const handle = page.getByRole('separator', { name: filled(D.common.resizeColumn, { column: D.views.connections.table.bytes }) });
      await handle.focus();
      const before = Number(await handle.getAttribute('aria-valuenow'));
      await page.keyboard.press('ArrowRight');
      await expect(handle).toHaveAttribute('aria-valuenow', String(before + 16));
      await expect(handle).toBeFocused();
      await expect(page.getByTestId('datatable-announcement').first()).toHaveText(
        filled(D.common.columnWidth, { column: D.views.connections.table.bytes, width: String(before + 16) }),
      );
    },
  },
  'connections-flows': {
    path: sessionView('connections'),
    check: async ({ page, D }) => {
      // Flows of the largest conversation, each with its Save PCAP action.
      await page.getByRole('button', { name: pattern(D.views.exportPcap.flows.actionLabel) }).first().click();
      const dialog = page.getByRole('dialog', { name: D.views.exportPcap.flows.title });
      await expect(dialog.getByRole('list', { name: D.views.exportPcap.flows.listLabel })).toBeVisible();
      await page.waitForLoadState('networkidle');
    },
  },
  'connections-not-analyzed': {
    // A session imported before the connections tables (ADR-013): not analyzed, not empty.
    path: sessionView('connections'),
    mock: (page) => mockNotAnalyzed(page, 'connections'),
    check: async ({ page, D }) => {
      await expect(page.getByText(D.views.connections.notAnalyzedTitle, { exact: true })).toBeVisible();
    },
  },
  'connections-error': {
    // A refused request: the translated reason and the detail of the problem.
    path: sessionView('connections'),
    mock: (page) => mockRefusedList(page, 'connections'),
    check: async ({ page, D }) => {
      await expect(page.getByText(D.errors.badRequest, { exact: true })).toBeVisible();
      // The English detail, under "Technical details", opened for the capture.
      await page.getByText(D.errors.technicalDetails, { exact: true }).click();
      await expect(page.getByText('cursor: not a cursor of this list', { exact: true })).toBeVisible();
    },
  },
  'connections-too-new': {
    // A session created by a newer NetSift: the message instead of the view, no data request.
    path: sessionView('connections'),
    mock: mockUnreadableSession,
    check: async ({ page, D }) => {
      await expect(page.getByText(D.errors.sessionTooNew, { exact: true })).toBeVisible();
    },
  },
  'connections-range': {
    path: async (page) => rangedPath(page, 'connections'),
    check: async (ctx) => {
      await connectionsData(ctx);
      // Volumes of the flows active in the range, each counted in full: said under the title.
      await expect(ctx.page.getByText(ctx.D.timeRange.wholeFlows)).toBeVisible();
    },
  },
});
