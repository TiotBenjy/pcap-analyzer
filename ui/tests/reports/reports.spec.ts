import { expect, test } from '@playwright/test';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

// Visual review of the HTML reports (`./x.sh report-shots`, scripts/ct/report-shots.sh): each report of
// $NETSIFT_REPORTS_DIR is opened from its file at four widths, captured full page into `png/`, and checked:
//   1. the page never scrolls horizontally (tables scroll inside their own box);
//   2. only one of the two SVG of each chart is shown (wide or narrow), never wider than its figure;
//   3. no two labels of a chart overlap and none leaves its SVG.
// Then it is printed to A4 by Chromium (`png/<report>-print.pdf`, turned into images by the script).

const DIR = process.env.NETSIFT_REPORTS_DIR ?? '';
const WIDTHS = [375, 768, 1280, 1920];
const TOL = 1;

const reports = DIR === '' ? [] : readdirSync(DIR).filter((f) => f.endsWith('.html')).sort();

test.describe.configure({ mode: 'parallel' });

for (const file of reports) {
  const name = file.replace(/\.html$/, '');
  for (const width of WIDTHS) {
    test(`${name} ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(pathToFileURL(join(DIR, file)).href);
      const report = await page.evaluate((tol) => {
        const out = { overflow: 0, wide: [] as string[], shown: [] as string[], outside: [] as string[], overlaps: [] as string[] };
        out.overflow = document.documentElement.scrollWidth - window.innerWidth;
        for (const figure of document.querySelectorAll('figure')) {
          const caption = figure.querySelector('figcaption')?.textContent ?? '';
          const shown = [...figure.querySelectorAll('svg.chart')].filter((s) => s.getClientRects().length > 0);
          if (shown.length !== 1) out.shown.push(`${caption}: ${shown.length} charts shown`);
          for (const svg of shown) {
            const box = svg.getBoundingClientRect();
            if (box.right > figure.getBoundingClientRect().right + tol) out.wide.push(caption);
            const texts = [...svg.querySelectorAll('text')].map((t) => ({ t: t.textContent ?? '', r: t.getBoundingClientRect() }));
            for (const { t, r } of texts) {
              if (r.left < box.left - tol || r.right > box.right + tol || r.top < box.top - tol || r.bottom > box.bottom + tol) {
                out.outside.push(`${caption}: "${t}"`);
              }
            }
            texts.forEach((a, i) => {
              for (const b of texts.slice(i + 1)) {
                const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
                const h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
                if (w > tol && h > tol) out.overlaps.push(`${caption}: "${a.t}" / "${b.t}"`);
              }
            });
          }
        }
        return out;
      }, TOL);
      await page.screenshot({ path: join(DIR, 'png', `${name}-${width}.png`), fullPage: true });
      expect(report.overflow, 'horizontal overflow of the page').toBeLessThanOrEqual(0);
      expect(report.shown, 'one SVG shown per chart').toEqual([]);
      expect(report.wide, 'charts wider than their figure').toEqual([]);
      expect(report.outside, 'labels outside their chart').toEqual([]);
      expect(report.overlaps, 'overlapping chart labels').toEqual([]);
    });
  }

  test(`${name} print`, async ({ page }) => {
    await page.goto(pathToFileURL(join(DIR, file)).href);
    await page.emulateMedia({ media: 'print' });
    await page.pdf({ path: join(DIR, 'png', `${name}-print.pdf`), format: 'A4', preferCSSPageSize: true });
  });
}
