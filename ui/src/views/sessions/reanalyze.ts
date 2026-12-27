// Re-analysis of a session analyzed by an older version (P7.13, ADR-069): what it lacks, in words,
// and the banners hidden by the user (display preference, per session and per list of missing
// analyses: a later version that lacks more shows the banner again).

import type { TFunction } from 'i18next';
import { ApiError } from '../../api/client';
import type { ReanalyzeSource } from '../../api/types/ReanalyzeSource';
import type { AnalysisStatus } from '../../api/types/AnalysisStatus';
import type { SessionSummary } from '../../api/types/SessionSummary';
import { en } from '../../i18n/en';
import { readPref, writePref } from '../../lib/storage';

const HIDDEN_KEY = 'netsift.reanalyze.hidden';
/** Hidden banners remembered at most (the oldest are forgotten). */
export const MAX_HIDDEN = 200;

/** Identifies the banner of a session: hidden until what it lacks changes. */
export function bannerKey(sessionId: string, status: AnalysisStatus): string {
  return [sessionId, status.version ?? '', ...status.modules, '|', ...status.features].join(',');
}

function readHidden(): string[] {
  try {
    const value: unknown = JSON.parse(readPref(HIDDEN_KEY) ?? '[]');
    return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
}

export function isBannerHidden(key: string): boolean {
  return readHidden().includes(key);
}

export function hideBanner(key: string): void {
  const kept = readHidden().filter((k) => k !== key);
  kept.push(key);
  writePref(HIDDEN_KEY, JSON.stringify(kept.slice(-MAX_HIDDEN)));
}

type FeatureKey = keyof (typeof en)['views']['reanalyze']['features'];

/**
 * What the session lacks, in words: names of the views never analyzed, then the analyses missing
 * from those that ran (an unknown code, from a newer backend, gets the generic label once).
 */
export function missingLabels(t: TFunction, status: AnalysisStatus): string[] {
  const views = status.modules.map((id) => {
    const key = `nav.items.${id}`;
    const label = t(key as never);
    return label === key ? id : label;
  });
  const features = status.features.map((code) =>
    t(`views.reanalyze.features.${(Object.hasOwn(en.views.reanalyze.features, code) ? code : 'other') as FeatureKey}`),
  );
  return [...new Set([...views, ...features])];
}

/** Missing analyses named by the banner; the others are counted ("and N others"). */
export const MAX_LISTED_MISSING = 6;

/**
 * Line of the banner: the first [`MAX_LISTED_MISSING`] missing analyses and the count of the
 * others, and the whole list (tooltip).
 */
export function missingSummary(t: TFunction, status: AnalysisStatus): { text: string; full: string } {
  const labels = missingLabels(t, status);
  const full = labels.join(', ');
  if (labels.length <= MAX_LISTED_MISSING) return { text: full, full };
  const more = labels.length - MAX_LISTED_MISSING;
  const shown = labels.slice(0, MAX_LISTED_MISSING).join(', ');
  return { text: `${shown} ${t('views.reanalyze.missingMore', { count: more, n: more })}`, full };
}

/** True when the session can be re-analyzed now (ready or incomplete, nothing running on it). */
export function canReanalyze(session: SessionSummary): boolean {
  return (
    (session.state === 'ready' || session.state === 'incomplete') &&
    session.reanalyzing !== true &&
    session.watch?.active !== true
  );
}

/** Problem type of a re-analysis refused because chunks are missing or modified. */
export const REANALYZE_SOURCES = 'urn:netsift:problem:reanalyze-sources';

/** Chunks listed by a `reanalyze-sources` refusal (the first ones) and their total, else `null`. */
export function reanalyzeSources(error: unknown): { chunks: ReanalyzeSource[]; total: number } | null {
  if (!(error instanceof ApiError) || error.kind !== REANALYZE_SOURCES) return null;
  const { chunks, total } = error.problem;
  const list = Array.isArray(chunks)
    ? chunks.filter(
        (c): c is ReanalyzeSource =>
          typeof c === 'object' && c !== null && typeof (c as Partial<ReanalyzeSource>).name === 'string',
      )
    : [];
  return { chunks: list, total: typeof total === 'number' ? total : list.length };
}
