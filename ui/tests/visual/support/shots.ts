import { expect, type Page, test } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { en } from '../../../src/i18n/en';
import { fr } from '../../../src/i18n/fr';

// Screenshots + automated layout assertions from docs/UI_GUIDELINES.md ("Tests visuels"):
//   1. PNG per view, width and theme in .artifacts/screens/<view>-<width>-<theme>.png
//   2. no horizontal overflow (page or main column); the document never scrolls (only #main does),
//      even with #main scrolled to the bottom, and no absolutely positioned box escapes its scroll
//      container (an `sr-only` label without a positioned ancestor makes the whole page scroll)
//   3. no overlapping text/tspan boxes inside one SVG chart, no label outside its SVG
//   4. every [data-testid="truncatable"] element has a title
// Select views with SHOT_VIEW=<name>|all and languages with SHOT_LANG=en|fr|all.
//
// French runs (`fr/` subfolder, light theme: text length does not depend on the theme) open the
// view in English, switch the language in Settings without reloading, come back through the
// history and only then check and capture the view: they prove the language switch reaches
// mounted views and cached queries, and that the longer French labels fit.
//
// Each view declares its captures in its own file, `tests/visual/views/<view>.spec.ts`, with
// `defineShots` (this module runs them): adding a view adds a file, nothing else.

type Lang = 'en' | 'fr';
type Theme = 'light' | 'dark';
type Dict = typeof en | typeof fr;

/** What a view's steps receive. */
export interface ShotContext {
  page: Page;
  /** Dictionary of the language of the run. */
  D: Dict;
  lang: Lang;
  width: number;
  theme: Theme;
  /** Name of the capture (`mqtt-hex`). */
  view: string;
  /** Hash route of the capture. */
  path: string;
  /** Folder of the PNG files of the run (`fr/` for French). */
  shotDir: string;
}

/** One capture of a view, at every width, theme and language. */
export interface Shot {
  /** Hash route, or a function of the page resolving it (session views: see `sessionView`). */
  path: string | ((page: Page) => Promise<string>);
  /** Mocked server answers, set before the navigation. */
  mock?: (page: Page) => Promise<void>;
  /**
   * Steps and assertions once the view has loaded (language switched): data shown, then the
   * interactions that open what the capture must show. Skipped without a demo session. A capture
   * named `*-range` first checks the header chip of the time range.
   */
  check?: (ctx: ShotContext) => Promise<unknown>;
  /** Assertions once the viewport has grown to the content height, just before the capture. */
  beforeCapture?: (ctx: ShotContext) => Promise<void>;
}

export interface ShotOptions {
  /** Fake fixture secrets that the captures of these views must never show in clear text. */
  secrets?: readonly string[];
}

/** Placeholder id when no session exists: the session views then render their error or not-found state. */
export const NO_SESSION = '00000000000000000000000000';

/**
 * Demo session used by the session views: the ready session with the most anomalies, then the
 * most chunks (best coverage timeline). Read through the `vite preview` proxy, which adds the token.
 */
export async function demoSessionId(page: Page): Promise<string> {
  const res = await page.request.get('/api/v1/sessions?limit=1000');
  if (!res.ok()) return NO_SESSION;
  const body = (await res.json()) as { items?: { id: string; state: string; anomaly_count: number; chunk_count: number }[] };
  const ranked = [...(body.items ?? [])].sort(
    (a, b) =>
      Number(b.state === 'ready') - Number(a.state === 'ready') ||
      b.anomaly_count - a.anomaly_count ||
      b.chunk_count - a.chunk_count,
  );
  return ranked[0]?.id ?? NO_SESSION;
}

/** Path of a session view (`dns`, `mqtt` with `tab=brokers`...) on the demo session. */
export function sessionView(view: string, query = ''): (page: Page) => Promise<string> {
  return async (page) => `/sessions/${await demoSessionId(page)}/${view}${query === '' ? '' : `?${query}`}`;
}

/**
 * `view` of the demo session under a time range (P5.2): the second quarter of its captured period,
 * so that the header shows the range chip and the view the figures of the range.
 */
export async function rangedPath(page: Page, view: string, extra = ''): Promise<string> {
  const id = await demoSessionId(page);
  const res = await page.request.get(`/api/v1/sessions/${id}/summary`);
  if (!res.ok()) return `/sessions/${id}/${view}`;
  const s = (await res.json()) as { first_ts_us: number | null; last_ts_us: number | null };
  if (s.first_ts_us === null || s.last_ts_us === null) return `/sessions/${id}/${view}`;
  // The busiest fifth of the period (by bytes, over 20 buckets), so that the views have rows.
  const series = await page.request.get(`/api/v1/sessions/${id}/timeseries?points=20&metric=bytes`);
  const t = (await series.json()) as { start_us: number; step_us: number; points: number; series: { bytes: number[] | null }[] };
  const totals = Array.from({ length: t.points }, (_, i) => t.series.reduce((sum, p) => sum + (p.bytes?.[i] ?? 0), 0));
  const width = Math.max(1, Math.floor(t.points / 5));
  let best = 0;
  let bestSum = -1;
  for (let i = 0; i + width <= t.points; i++) {
    const sum = totals.slice(i, i + width).reduce((a, b) => a + b, 0);
    if (sum > bestSum) {
      best = i;
      bestSum = sum;
    }
  }
  const from = t.start_us + best * t.step_us;
  const more = extra === '' ? '' : `&${extra}`;
  return `/sessions/${id}/${view}?from_us=${from}&to_us=${from + width * t.step_us - 1}${more}`;
}

/** `view` of the demo session under a range that ends a minute before its first packet: empty. */
export async function emptyRangePath(page: Page, view: string): Promise<string> {
  const id = await demoSessionId(page);
  const res = await page.request.get(`/api/v1/sessions/${id}/summary`);
  if (!res.ok()) return `/sessions/${id}/${view}`;
  const s = (await res.json()) as { first_ts_us: number | null };
  if (s.first_ts_us === null) return `/sessions/${id}/${view}`;
  return `/sessions/${id}/${view}?from_us=${s.first_ts_us - 3_600_000_000}&to_us=${s.first_ts_us - 60_000_000}`;
}

const DICTIONARIES = { en, fr } as const;

const selectedLang = process.env.SHOT_LANG ?? 'all';
if (!['en', 'fr', 'all'].includes(selectedLang)) throw new Error(`unknown language "${selectedLang}"; known: en, fr, all`);
const LANGS: readonly Lang[] = selectedLang === 'all' ? ['en', 'fr'] : [selectedLang as Lang];

export const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Accessible name or text pattern of a dictionary template: placeholders match anything, any
 * whitespace (French no-break spaces included) matches any whitespace. Anchored at the start
 * unless `anywhere`; whole value when `exact`.
 */
export function pattern(template: string, { exact = false, anywhere = false } = {}): RegExp {
  const body = template
    .split(/\{\{[^}]+\}\}/)
    .map((part) => escapeRe(part).replace(/\s+/g, '\\s+'))
    .join('.+?');
  return new RegExp(`${anywhere ? '' : '^'}${body}${exact ? '$' : ''}`);
}

/** Exact name of a dictionary value with its placeholders filled. */
export function filled(template: string, values: Record<string, string> = {}): RegExp {
  return pattern(template.replace(/\{\{(\w+)\}\}/g, (_m, k: string) => values[k] ?? `{{${k}}}`), { exact: true });
}

/**
 * Upper bound for a view to finish loading. Only this wait is long: the first chart of a view
 * needs the lazy ECharts chunk and its query, which can take several seconds when other gates
 * share the machine.
 */
const LOAD_TIMEOUT = 20_000;

/** Waits until no loading placeholder is left and every chart has drawn its SVG. */
export async function settled(page: Page): Promise<void> {
  await expect(page.locator('#main [data-skeleton]')).toHaveCount(0, { timeout: LOAD_TIMEOUT });
  await page.waitForFunction(
    () =>
      [...document.querySelectorAll('#main [data-chart]')].every(
        (chart) => (chart.querySelector('svg')?.childElementCount ?? 0) > 0,
      ),
    undefined,
    { timeout: LOAD_TIMEOUT },
  );
}

/** Scrolls the main column back to the top (a click scrolled it), or to its bottom. */
export async function scrollMain(page: Page, to: 'top' | 'bottom' = 'top'): Promise<void> {
  if (to === 'top') await page.evaluate(() => document.getElementById('main')?.scrollTo(0, 0));
  else await page.evaluate(() => document.getElementById('main')?.scrollTo(0, document.getElementById('main')?.scrollHeight ?? 0));
}

/** Folded counters of a ranged view: "whole session" under a column title, or in each card below md. */
export async function expectWholeSessionNote({ page, D }: ShotContext): Promise<void> {
  const whole = page.getByText(new RegExp(escapeRe(D.timeRange.wholeSession), 'i')).locator('visible=true');
  await expect(whole.first()).toBeVisible();
}

const WIDTHS = [375, 768, 1280, 1920] as const;
const THEMES = ['light', 'dark'] as const;
const HEIGHT = 900;
/** Upper bound of a capture height (very long views are cut there). */
const MAX_SHOT_HEIGHT = 6000;

const here = dirname(fileURLToPath(import.meta.url));
const OUT_DIR = resolve(here, '../../../../.artifacts/screens');

const selected = process.env.SHOT_VIEW ?? 'all';

export interface LayoutReport {
  pageOverflow: { scrollWidth: number; innerWidth: number } | null;
  documentScroll: { scrollWidth: number; scrollHeight: number; innerWidth: number; innerHeight: number } | null;
  bodyScroll: { scrollWidth: number; scrollHeight: number; clientWidth: number; clientHeight: number } | null;
  escaping: string[];
  mainOverflow: { scrollWidth: number; clientWidth: number } | null;
  overlaps: string[];
  outside: string[];
  untitled: string[];
  /** Column resize handles whose name is empty or not the visible header of their column (ADR-068). */
  unnamedHandles: string[];
  /** Visible text fields whose placeholder is wider than the field. */
  clippedPlaceholders: string[];
}

export async function inspectLayout(page: Page): Promise<LayoutReport> {
  return page.evaluate(() => {
    const TOL = 1;
    const doc = document.documentElement;
    const main = document.getElementById('main');
    // Measured even though html/body hide their overflow (index.css): that guard only stops the
    // user from scrolling, the overflow itself is the bug.
    const scroller = document.scrollingElement ?? doc;
    const report: LayoutReport = {
      pageOverflow: doc.scrollWidth > window.innerWidth ? { scrollWidth: doc.scrollWidth, innerWidth: window.innerWidth } : null,
      documentScroll:
        scroller.scrollHeight > window.innerHeight + TOL || scroller.scrollWidth > window.innerWidth + TOL
          ? {
              scrollWidth: scroller.scrollWidth,
              scrollHeight: scroller.scrollHeight,
              innerWidth: window.innerWidth,
              innerHeight: window.innerHeight,
            }
          : null,
      // With overflow hidden on html, body is a scroll container of its own: an in-flow overflow
      // is clipped there (not counted above) but focus can still scroll it.
      bodyScroll:
        document.body.scrollHeight > document.body.clientHeight + TOL || document.body.scrollWidth > document.body.clientWidth + TOL
          ? {
              scrollWidth: document.body.scrollWidth,
              scrollHeight: document.body.scrollHeight,
              clientWidth: document.body.clientWidth,
              clientHeight: document.body.clientHeight,
            }
          : null,
      escaping: [],
      mainOverflow:
        main !== null && main.scrollWidth > main.clientWidth + TOL
          ? { scrollWidth: main.scrollWidth, clientWidth: main.clientWidth }
          : null,
      overlaps: [],
      outside: [],
      untitled: [],
      unnamedHandles: [],
      clippedPlaceholders: [],
    };

    const label = (el: Element) => (el.textContent ?? '').trim().slice(0, 40);

    // An absolutely positioned box takes its nearest positioned ancestor as containing block. When
    // that ancestor lies outside the nearest scroll container (or there is none: the viewport), the
    // box is neither clipped nor scrolled by the container and extends the page at its static position.
    const scrolls = (el: Element) => {
      const cs = getComputedStyle(el);
      return /auto|scroll/.test(`${cs.overflowX} ${cs.overflowY}`);
    };
    for (const el of document.body.querySelectorAll('*')) {
      if (!(el instanceof HTMLElement) || getComputedStyle(el).position !== 'absolute') continue;
      let container = el.parentElement;
      while (container !== null && container !== document.body && !scrolls(container)) container = container.parentElement;
      if (container === null || container === document.body) continue;
      const block = el.offsetParent;
      // offsetParent is null for a box that is not rendered (display: none in an ancestor).
      if (block === null && el.getClientRects().length === 0) continue;
      if (block === null || !container.contains(block)) {
        const where = container.id === '' ? container.tagName.toLowerCase() : `#${container.id}`;
        report.escaping.push(`${el.tagName.toLowerCase()}.${el.className} "${label(el)}" out of ${where}`);
      }
    }
    for (const svg of document.querySelectorAll('svg')) {
      // Icons (lucide) have no text; only charts are checked.
      const texts = [...svg.querySelectorAll('text, tspan')].filter((t) => {
        // A <text> whose content is entirely in <tspan> children is checked through them.
        if (t.tagName === 'text' && t.querySelector('tspan') !== null) return false;
        const r = t.getBoundingClientRect();
        return (t.textContent ?? '').trim() !== '' && r.width > 0 && r.height > 0;
      });
      if (texts.length === 0) continue;
      const box = svg.getBoundingClientRect();
      const rects = texts.map((t) => ({ el: t, r: t.getBoundingClientRect() }));
      for (const { el, r } of rects) {
        if (r.left < box.left - TOL || r.right > box.right + TOL || r.top < box.top - TOL || r.bottom > box.bottom + TOL) {
          report.outside.push(label(el));
        }
      }
      rects.forEach((a, i) => {
        for (const b of rects.slice(i + 1)) {
          const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
          const h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
          if (w > TOL && h > TOL) report.overlaps.push(`"${label(a.el)}" / "${label(b.el)}"`);
        }
      });
    }

    for (const el of document.querySelectorAll('[data-testid="truncatable"]')) {
      if (!el.hasAttribute('title')) report.untitled.push(label(el));
    }

    // A resize handle announces the name of its column: the header the user sees, never an
    // untranslated column id (`columnName` in DataTable).
    for (const handle of document.querySelectorAll('[role="separator"][data-column-name]')) {
      const name = handle.getAttribute('data-column-name') ?? '';
      const header = handle.closest('th')?.textContent ?? '';
      if (name === '' || !header.includes(name)) report.unnamedHandles.push(`"${name}" in "${header}"`);
    }

    // A placeholder names what a field takes: cut, it reads as something else. Its room is the
    // content box of the field, less the clear button that Chromium reserves in a search field.
    const ctx = document.createElement('canvas').getContext('2d');
    const SEARCH_BUTTON = 16;
    for (const input of document.querySelectorAll('input[placeholder]')) {
      if (!(input instanceof HTMLInputElement) || ctx === null || input.placeholder === '' || input.value !== '') continue;
      if (input.getClientRects().length === 0) continue;
      const cs = getComputedStyle(input);
      ctx.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
      const box = input.getBoundingClientRect().width;
      const edges = ['borderLeftWidth', 'borderRightWidth', 'paddingLeft', 'paddingRight'] as const;
      const room = box - edges.reduce((n, k) => n + parseFloat(cs[k]), 0) - (input.type === 'search' ? SEARCH_BUTTON : 0);
      const text = ctx.measureText(input.placeholder).width;
      if (text > room + 1) report.clippedPlaceholders.push(`"${input.placeholder}" (${Math.round(text)} > ${Math.round(room)} px)`);
    }
    return report;
  });
}

/**
 * Registers the captures of one view file: every capture at every width, theme and language
 * selected by SHOT_VIEW and SHOT_LANG. A file whose captures are not selected registers nothing;
 * `scripts/ct/shots.sh` refuses a SHOT_VIEW that no file declares.
 */
export function defineShots(shots: Record<string, Shot>, options: ShotOptions = {}): void {
  const views = Object.entries(shots).filter(([name]) => selected === 'all' || selected === name);
  if (views.length === 0) return;

  test.beforeAll(() => {
    mkdirSync(OUT_DIR, { recursive: true });
    mkdirSync(`${OUT_DIR}/fr`, { recursive: true });
  });

  for (const lang of LANGS) {
    for (const [view, shot] of views) {
      for (const theme of lang === 'en' ? THEMES : (['light'] as const)) {
        for (const width of WIDTHS) {
          test(`${view} ${width}px ${theme}${lang === 'en' ? '' : ` ${lang}`}`, async ({ page }) => {
            try {
              await capture(page, { view, shot, lang, theme, width, secrets: options.secrets ?? [] });
            } finally {
              // A polled request can still be in a mock handler when the page closes; without
              // this its `route.fetch()` answer is disposed and fails a shot that passed.
              await page.unrouteAll({ behavior: 'ignoreErrors' });
            }
          });
        }
      }
    }
  }
}

interface Run {
  view: string;
  shot: Shot;
  lang: Lang;
  theme: Theme;
  width: number;
  secrets: readonly string[];
}

async function capture(page: Page, { view, shot, lang, theme, width, secrets }: Run): Promise<void> {
  const D = DICTIONARIES[lang];
  const shotDir = lang === 'en' ? OUT_DIR : `${OUT_DIR}/${lang}`;
  // Deterministic environment: English UI, theme from the emulated system preference.
  await page.addInitScript(() => {
    try {
      localStorage.setItem('netsift.lang', 'en');
      localStorage.removeItem('netsift.theme');
    } catch {
      /* ignore */
    }
    // Same as the desktop webview (`freezePrototype` in tauri.conf.json).
    Object.freeze(Object.prototype);
  });
  const pageErrors: string[] = [];
  page.on('pageerror', (e) => pageErrors.push(e.message));
  await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
  await page.setViewportSize({ width, height: HEIGHT });

  const path = typeof shot.path === 'string' ? shot.path : await shot.path(page);
  // Mocked server answers of some views (online checks: no network in screenshots).
  await shot.mock?.(page);
  await page.goto(`/#${path}`);
  await page.locator('#main h1').first().waitFor();
  await page.waitForLoadState('networkidle');
  await page.evaluate(() => document.fonts.ready);
  await settled(page);

  await expect(page.locator('html')).toHaveClass(theme === 'dark' ? /\bdark\b/ : /^(?!.*\bdark\b)/);

  if (lang !== 'en') {
    // Language switch without reload: Settings (in-app navigation), then back to the view,
    // whose queries are already cached.
    const away = path !== '/settings';
    if (away) {
      await page.evaluate(() => {
        window.location.hash = '#/settings';
      });
    }
    // The radio is visually hidden behind its label (segmented control): click the label.
    const choice = page.getByRole('radio', { name: D.language[lang] });
    await page.locator('label').filter({ has: choice }).click();
    await expect(choice).toBeChecked();
    await expect(page.locator('html')).toHaveAttribute('lang', lang);
    if (away) {
      await page.goBack();
      await expect(page).toHaveURL(new RegExp(`#${escapeRe(path)}$`));
    }
    await page.locator('#main h1').first().waitFor();
    await page.waitForLoadState('networkidle');
    await settled(page);
  }

  const ctx: ShotContext = { page, D, lang, width, theme, view, path, shotDir };
  // With the demo sessions, the data views must show data, not an empty or error state.
  const demo = !path.includes(NO_SESSION);
  if (demo) {
    if (view.endsWith('-range')) {
      // The header chip shows the active range (dimmed on a view that does not apply it).
      await expect(page.getByTestId('time-range-chip')).toBeVisible();
      await page.waitForLoadState('networkidle');
    }
    await shot.check?.(ctx);
    // Fixture secrets of the demo session never appear in clear text.
    if (secrets.length > 0) {
      const text = await page.evaluate(() => document.body.innerText);
      for (const secret of secrets) expect(text.includes(secret), `secret visible: ${secret.length} chars`).toBe(false);
    }
  }

  const check = async (when: string) => {
    const r = await inspectLayout(page);
    expect(r.pageOverflow, `horizontal page overflow (${when})`).toBeNull();
    expect(r.documentScroll, `the document scrolls, not only #main (${when})`).toBeNull();
    expect(r.bodyScroll, `the body scrolls, not only #main (${when})`).toBeNull();
    expect(r.escaping, `absolutely positioned boxes outside their scroll container (${when})`).toEqual([]);
    expect(r.mainOverflow, `horizontal overflow in the main column (${when})`).toBeNull();
    expect(r.overlaps, `overlapping chart labels (${when})`).toEqual([]);
    expect(r.outside, `chart labels outside their SVG (${when})`).toEqual([]);
    expect(r.untitled, `truncatable elements without title (${when})`).toEqual([]);
    expect(r.unnamedHandles, `column resize handles without the name of their column (${when})`).toEqual([]);
    expect(r.clippedPlaceholders, `placeholders cut by their field (${when})`).toEqual([]);
  };
  await settled(page);
  await check(`${HEIGHT}px high`);
  expect(pageErrors, 'uncaught errors in the page (frozen Object.prototype)').toEqual([]);

  // Bottom of a long view: boxes laid out far down #main must not extend the document.
  const scrollTop = await page.evaluate(() => {
    const main = document.getElementById('main');
    const top = main?.scrollTop ?? 0;
    main?.scrollTo(0, main.scrollHeight);
    return top;
  });
  await check('#main scrolled to the bottom');
  await page.evaluate((top) => document.getElementById('main')?.scrollTo(0, top), scrollTop);

  // `#main` scrolls, not the page, so `fullPage` alone would only capture the first screen:
  // grow the viewport to the content height (same width, same layout) before the capture.
  const contentHeight = await page.evaluate(() => {
    const main = document.getElementById('main');
    return main === null ? 0 : Math.ceil(main.getBoundingClientRect().top + main.scrollHeight);
  });
  if (contentHeight > HEIGHT) {
    await page.setViewportSize({ width, height: Math.min(contentHeight, MAX_SHOT_HEIGHT) });
    await page.waitForTimeout(100); // ResizeObserver-driven layouts (timeline) settle
  }

  // Key data must be visible in the capture, not clipped by an internal scroll.
  const hidden = await page.evaluate(() =>
    [...document.querySelectorAll('[data-shot-visible]')]
      .filter((el) => {
        // Behind an open modal dialog (import progress), the page is covered on purpose.
        const modal = document.querySelector('[aria-modal="true"]');
        if (modal !== null && !modal.contains(el)) return false;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.right > window.innerWidth || r.bottom > window.innerHeight) return true;
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return hit === null || !el.contains(hit);
      })
      .map((el) => el.getAttribute('data-shot-visible')),
  );
  expect(hidden, 'key elements hidden or clipped in the capture').toEqual([]);
  if (demo) await shot.beforeCapture?.(ctx);

  await page.screenshot({ path: `${shotDir}/${view}-${width}-${theme}.png`, fullPage: true });
  await check('full height');
}
