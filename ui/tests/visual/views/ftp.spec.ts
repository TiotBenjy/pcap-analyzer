import { expect } from '@playwright/test';
import { DEMO_SECRETS } from '../support/demoSecrets';
import {
  defineShots,
  expectWholeSessionNote,
  filled,
  rangedPath,
  scrollMain,
  sessionView,
  type ShotContext,
} from '../support/shots';

async function ftpData({ page, D }: ShotContext) {
  await expect(page.getByTestId('ftp-summary')).toBeVisible();
  const sessions = page.getByRole('list', { name: D.views.ftp.sessions.label });
  await expect(sessions).toBeVisible();
  await expect(page.getByRole('list', { name: D.views.ftp.transfers.label })).toBeVisible();
  return sessions;
}

// Fixture passwords are masked in the transcript.
defineShots(
  {
    ftp: { path: sessionView('ftp'), check: ftpData },
    'ftp-range': {
      path: async (page) => rangedPath(page, 'ftp'),
      check: async (ctx) => {
        await ftpData(ctx);
        await expectWholeSessionNote(ctx);
      },
    },
    'ftp-transcript': {
      path: sessionView('ftp'),
      check: async (ctx) => {
        const { page, D } = ctx;
        const sessions = await ftpData(ctx);
        // The first session of the file server (passive, a download and an upload) expanded:
        // transcript with its masked password, then its first transfer with the thumbnail.
        await page.getByPlaceholder(D.views.ftp.sessions.search).fill('192.168.1.33');
        // The demo logins of the workstation (192.168.1.10, no transfer) leave the list.
        await expect(sessions.getByText('192.168.1.10')).toHaveCount(0);
        await page.waitForLoadState('networkidle');
        await sessions.getByRole('button', { expanded: false }).first().click();
        await expect(page.getByTestId('ftp-transcript')).toBeVisible();
        await page
          .getByRole('list', { name: D.views.ftp.detail.transfers })
          .getByRole('button', { expanded: false })
          .first()
          .click();
        await page.waitForLoadState('networkidle');
        await scrollMain(page);
      },
    },
    'ftp-file': {
      path: sessionView('ftp'),
      check: async (ctx) => {
        const { page, D } = ctx;
        await ftpData(ctx);
        // The image downloaded by FTP expanded in "Transferred files" (not nested): backend
        // thumbnail, download and link to Pictures.
        const transfers = page.getByRole('list', { name: D.views.ftp.transfers.label });
        await page.getByPlaceholder(D.views.ftp.transfers.search).fill('photos/harbour');
        await expect(transfers.getByText('files/0.txt')).toHaveCount(0);
        await transfers.getByRole('button', { expanded: false }).first().click();
        const thumb = page.getByRole('img', { name: filled(D.views.ftp.transfers.thumbnail, { name: 'harbour.png' }) });
        await expect(thumb).toBeVisible();
        expect((await thumb.getAttribute('src'))?.startsWith('data:image/png;base64,')).toBe(true);
        await expect(page.getByRole('button', { name: D.views.ftp.transfers.download })).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scrollMain(page, 'bottom');
      },
    },
  },
  { secrets: DEMO_SECRETS },
);
