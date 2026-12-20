import { expect, type Page } from '@playwright/test';
import type { ReportJob } from '../../../src/api/types/ReportJob';
import { mockUnreadableSession } from '../support/sessionProblemMocks';
import { defineShots, rangedPath, sessionView } from '../support/shots';

// Reports view (docs/specs/reports.md). The shots server is read-only: the form is shown with its
// button disabled, and `reports-jobs` mocks the list of the session (one report of each state).

const T0 = Date.UTC(2026, 10, 8, 12) * 1000;

function job(id: string, over: Partial<ReportJob>): ReportJob {
  return {
    id,
    session_id: '',
    kind: 'technical',
    lang: 'en',
    format: 'html',
    sections: [],
    from_us: null,
    to_us: null,
    show_credentials: false,
    state: 'done',
    file_name: `netsift-01jzzzzz-technical-en-${id.slice(-8).toLowerCase()}.html`,
    folder: '/home/analyst/.local/share/NetSift/exports',
    path: null,
    steps_done: 18,
    steps_total: 18,
    findings: 11,
    bytes_written: 186_000,
    error: null,
    created_at_us: T0,
    ...over,
  };
}

async function mockJobs(page: Page): Promise<void> {
  await page.route(
    (url) => url.pathname.startsWith('/api/v1/sessions/') && url.pathname.endsWith('/reports'),
    async (route) => {
      if (route.request().method() !== 'GET') return route.continue();
      const jobs: ReportJob[] = [
        job('01JZZZZZZZZZZZZZZZZZZZJOB4', { kind: 'summary', lang: 'fr', state: 'running', steps_done: 4, steps_total: 7, findings: null }),
        job('01JZZZZZZZZZZZZZZZZZZZJOB3', {
          format: 'pdf',
          file_name: 'netsift-01jzzzzz-technical-en-zzzzjob3.pdf',
          show_credentials: true,
          from_us: T0,
          to_us: T0 + 60_000_000,
          created_at_us: T0 - 600_000_000,
        }),
        job('01JZZZZZZZZZZZZZZZZZZZJOB2', {
          kind: 'summary',
          state: 'failed',
          findings: null,
          error: { type: 'urn:netsift:problem:internal', title: 'Internal error', status: 500, detail: null },
          created_at_us: T0 - 1_200_000_000,
        }),
        job('01JZZZZZZZZZZZZZZZZZZZJOB1', { lang: 'fr', state: 'cancelled', findings: null, created_at_us: T0 - 1_800_000_000 }),
      ];
      await route.fulfill({ json: jobs });
    },
  );
}

defineShots({
  reports: {
    path: sessionView('reports'),
    check: async ({ page, D }) => {
      await expect(page.getByRole('radio', { name: D.views.reports.form.summary })).toBeChecked();
      await expect(page.getByRole('button', { name: D.views.reports.form.start, exact: true })).toBeDisabled();
      await expect(page.getByText(D.views.reports.list.empty, { exact: true })).toBeVisible();
    },
  },
  'reports-too-new': {
    // A session created by a newer NetSift: its reason instead of the form.
    path: sessionView('reports'),
    mock: mockUnreadableSession,
    check: async ({ page, D }) => {
      await expect(page.getByText(D.errors.sessionTooNew, { exact: true })).toBeVisible();
      await expect(page.getByRole('button', { name: D.views.reports.form.start })).toHaveCount(0);
    },
  },
  'reports-technical': {
    path: sessionView('reports'),
    check: async ({ page, D }) => {
      // Radios and the switch are visually hidden behind their labels: click the labels.
      await page.getByText(D.views.reports.form.technical, { exact: true }).click();
      await expect(page.getByRole('checkbox', { name: D.views.reports.section.appendix })).toBeChecked();
      await page.getByRole('switch', { name: D.views.reports.form.credentials }).click();
      await expect(page.getByText(D.views.reports.form.credentialsWarning)).toBeVisible();
    },
  },
  'reports-pdf': {
    path: sessionView('reports'),
    check: async ({ page, D }) => {
      await page.getByText(D.views.reports.form.pdf, { exact: true }).click();
      await expect(page.getByRole('radio', { name: D.views.reports.form.pdf })).toBeChecked();
      await expect(page.getByText(D.views.reports.form.pdfHint)).toBeVisible();
    },
  },
  'reports-range': {
    path: async (page) => rangedPath(page, 'reports'),
    check: async ({ page, D }) => {
      await expect(page.getByRole('radio', { name: D.views.exportPcap.dialog.range })).toBeChecked();
    },
  },
  'reports-jobs': {
    path: sessionView('reports'),
    mock: mockJobs,
    check: async ({ page, D }) => {
      const list = page.getByRole('list', { name: D.views.reports.list.label });
      await expect(list.getByRole('listitem')).toHaveCount(4);
      await expect(list.getByRole('button', { name: D.views.reports.status.cancel })).toBeVisible();
      await expect(list.getByRole('link', { name: D.views.reports.status.download })).toBeVisible();
    },
  },
});
