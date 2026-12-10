// Text helpers of chart labels and tooltips. Labels come from the capture (hostile input):
// ECharts tooltips are HTML, so every captured string goes through `escapeHtml`, which also writes
// its invisible characters `[U+XXXX]` (ADR-048).

import { visibleMiddle, visibleText, visibleWithin } from '../lib/visibleText';

/** Chart labels longer than this are cut (the full text is in the tooltip). */
export const LABEL_MAX = 24;

/** Escapes text for an HTML tooltip, invisible characters shown. */
export function escapeHtml(s: string): string {
  return visibleText(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c);
}

/**
 * Cuts a label at `max` characters, ending with an ellipsis (invisible characters shown first,
 * a `[U+XXXX]` never cut).
 */
export function truncateLabel(raw: string, max = LABEL_MAX): string {
  return visibleWithin(raw, max);
}

/** Cuts in the middle (`ECDHE_ECDSA…GCM_SHA256`) when both ends tell labels apart. */
export function truncateMiddle(raw: string, max = LABEL_MAX): string {
  return visibleMiddle(raw, max);
}
