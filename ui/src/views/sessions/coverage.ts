import type { AnomalyInfo } from '../../api/types/AnomalyInfo';
import type { ChunkInfo } from '../../api/types/ChunkInfo';
import { detailSeconds, missingRange } from './anomalies';

// Geometry-free model of the chunk coverage timeline (one segment per chunk, time gaps, overlaps,
// missing sequence numbers). Times are microseconds; the component maps them to pixels.

export interface Interval {
  start: number;
  end: number;
}

export interface Segment extends Interval {
  chunk: ChunkInfo;
  /** Row of the segment: overlapping chunks are stacked on separate lanes. */
  lane: number;
  /** Truncated, duplicate or skipped chunk. */
  issue: boolean;
}

export interface Gap extends Interval {
  seconds: number;
}

export interface MissingMark {
  /** Position of the marker, in the middle of the hole when it can be located. */
  at: number;
  /** The hole itself: end of the previous chunk to start of the next one (`at` alone when unknown). */
  start: number;
  end: number;
  first: number;
  last: number;
}

export interface Coverage extends Interval {
  lanes: number;
  /** The last lane holds every chunk that found no free lane (multiple overlaps). */
  crowded: boolean;
  /** Chunks whose timestamps lie far outside the capture: clamped to the displayed range. */
  outliers: number;
  segments: Segment[];
  gaps: Gap[];
  overlaps: Interval[];
  missing: MissingMark[];
}

/** Maximum number of lanes; further overlapping chunks share the last one. */
export const MAX_LANES = 8;
/** Fence factor of the robust range (Tukey's "far out" values use 3). */
const FENCE = 3;

function quantile(sorted: readonly number[], q: number): number {
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const a = sorted[lo] ?? 0;
  const b = sorted[Math.min(lo + 1, sorted.length - 1)] ?? a;
  return a + (b - a) * (pos - lo);
}

/**
 * Displayed time range, robust to aberrant timestamps (a chunk dated 1970 would otherwise squash
 * the whole capture into a pixel): chunk midpoints beyond Q1 - 3 IQR or Q3 + 3 IQR are outliers.
 * The spread is at least the median chunk duration, so a regular capture never loses a chunk.
 */
function robustRange(spans: readonly Interval[]): Interval & { inside: (s: Interval) => boolean } {
  const mids = spans.map((s) => (s.start + s.end) / 2).sort((a, b) => a - b);
  const durations = spans.map((s) => s.end - s.start).sort((a, b) => a - b);
  const q1 = quantile(mids, 0.25);
  const q3 = quantile(mids, 0.75);
  const spread = Math.max(q3 - q1, quantile(durations, 0.5), 1_000_000);
  const lo = q1 - FENCE * spread;
  const hi = q3 + FENCE * spread;
  const inside = (s: Interval) => (s.start + s.end) / 2 >= lo && (s.start + s.end) / 2 <= hi;
  let start = Infinity;
  let end = -Infinity;
  for (const s of spans) {
    if (!inside(s)) continue;
    start = Math.min(start, s.start);
    end = Math.max(end, s.end);
  }
  return { start, end, inside };
}

/** Builds the timeline model; `null` when no chunk has timestamps. */
export function buildCoverage(chunks: readonly ChunkInfo[], anomalies: readonly AnomalyInfo[]): Coverage | null {
  const timed = chunks
    .filter((c): c is ChunkInfo & { first_ts_us: number; last_ts_us: number } => c.first_ts_us !== null && c.last_ts_us !== null)
    .map((c) => ({ chunk: c, start: c.first_ts_us, end: Math.max(c.first_ts_us, c.last_ts_us) }))
    .sort((a, b) => a.start - b.start || a.chunk.id - b.chunk.id);
  if (timed.length === 0) return null;
  const range = robustRange(timed);
  const clamp = (v: number) => Math.min(Math.max(v, range.start), range.end);
  let outliers = 0;

  // Greedy lane assignment (bounded) and overlap detection, in start order.
  const laneEnds: number[] = [];
  const segments: Segment[] = [];
  const overlaps: Interval[] = [];
  let crowded = false;
  let maxEnd = -Infinity;
  for (const raw of timed) {
    const t = range.inside(raw) ? raw : { ...raw, start: clamp(raw.start), end: clamp(raw.end) };
    if (t !== raw) outliers += 1;
    let lane = laneEnds.findIndex((end) => end <= t.start);
    if (lane < 0 && laneEnds.length < MAX_LANES) {
      lane = laneEnds.length;
      laneEnds.push(t.end);
    } else if (lane < 0) {
      lane = MAX_LANES - 1;
      crowded = true;
      laneEnds[lane] = Math.max(laneEnds[lane] ?? t.end, t.end);
    } else {
      laneEnds[lane] = t.end;
    }
    segments.push({ chunk: t.chunk, start: t.start, end: t.end, lane, issue: t.chunk.state !== 'ok' || t !== raw });
    if (t.start < maxEnd) {
      const o = { start: t.start, end: Math.min(t.end, maxEnd) };
      const last = overlaps.at(-1);
      if (last !== undefined && o.start <= last.end) last.end = Math.max(last.end, o.end);
      else overlaps.push(o);
    }
    maxEnd = Math.max(maxEnd, t.end);
  }

  const byId = new Map(chunks.map((c) => [c.id, c]));
  const startOf = (a: AnomalyInfo): number | null => {
    const c = a.chunk === null ? undefined : byId.get(a.chunk);
    return c?.first_ts_us ?? a.ts_us;
  };
  // Latest chunk end at or before `t`: start of the hole that ends at `t`.
  const previousEnd = (t: number): number | null => {
    let best: number | null = null;
    for (const s of segments) if (s.end <= t && (best === null || s.end > best)) best = s.end;
    return best;
  };

  const gaps: Gap[] = [];
  const missing: MissingMark[] = [];
  for (const a of anomalies) {
    if (a.code === 'time_gap') {
      const end = startOf(a);
      if (end === null) continue;
      const seconds = detailSeconds(a.detail, 'gap');
      const start = seconds === null ? previousEnd(end) : end - seconds * 1e6;
      if (start === null || start >= end) continue;
      // The duration is the real one; the drawn interval stays inside the displayed range.
      if (clamp(start) < clamp(end)) gaps.push({ start: clamp(start), end: clamp(end), seconds: (end - start) / 1e6 });
    } else if (a.code === 'missing_sequence') {
      const seqRange = missingRange(a);
      const next = startOf(a);
      if (seqRange === null || next === null) continue;
      const prev = previousEnd(next);
      const from = clamp(prev ?? next);
      const to = clamp(next);
      missing.push({ at: clamp(prev === null ? next : (prev + next) / 2), start: Math.min(from, to), end: to, ...seqRange });
    }
  }

  return {
    start: range.start,
    end: Math.max(range.end, range.start),
    lanes: Math.max(1, laneEnds.length),
    crowded,
    outliers,
    segments,
    gaps,
    overlaps,
    missing,
  };
}

const SECOND = 1_000_000;
/** Round tick steps: 1, 2, 5, 10, 15, 30 s; 1, 2, 5, 10, 15, 30 min; 1, 2, 3, 6, 12 h; 1, 2, 7 days. */
export const TICK_STEPS_US = [
  1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10_800, 21_600, 43_200, 86_400, 172_800, 604_800,
].map((s) => s * SECOND);

/**
 * Ticks on round local times (e.g. every 15 min at :00, :15, :30, :45) inside `[start, end]`,
 * using the smallest round step at least `minSpacing` px apart on a `width` px axis.
 * `tzOffsetMin` is `Date#getTimezoneOffset()` (local alignment of day and hour steps).
 */
export function ticks(
  start: number,
  end: number,
  width: number,
  minSpacing: number,
  tzOffsetMin: number = new Date(start / 1000).getTimezoneOffset(),
): { values: number[]; step: number } {
  const span = Math.max(1, end - start);
  const step = tickStep(span / Math.max(1, width), minSpacing);
  const values = roundTimes(start, end, step, tzOffsetMin);
  return { values: values.length === 0 ? [start] : values, step };
}

/** Smallest round step at least `minSpacing` px apart at `usPerPx`. */
function tickStep(usPerPx: number, minSpacing: number): number {
  const week = TICK_STEPS_US.at(-1) ?? 604_800 * SECOND;
  return TICK_STEPS_US.find((s) => s / usPerPx >= minSpacing) ?? Math.ceil((minSpacing * usPerPx) / week) * week;
}

/** Multiples of `step` in local time inside `[start, end]` (at most `max`). */
function roundTimes(start: number, end: number, step: number, tzOffsetMin: number, max = 100): number[] {
  const offset = tzOffsetMin * 60 * SECOND;
  const values: number[] = [];
  for (let v = Math.ceil((start - offset) / step) * step + offset; v <= end && values.length < max; v += step) {
    values.push(v);
  }
  return values;
}

/** A stretch of the time axis: drawn to scale, or a long gap shortened to a fixed width. */
export interface AxisPiece extends Interval {
  /** Pixels of the piece on the axis. */
  x0: number;
  x1: number;
  /** A long gap drawn shorter than its duration (axis break). */
  broken: boolean;
}

export interface CoverageScale {
  /** Total width of the drawing, px. */
  width: number;
  pieces: AxisPiece[];
  /** Pixel position of a time (clamped to the axis). */
  x: (us: number) => number;
  /** Ticks on round local times, inside the pieces drawn to scale only. */
  ticks: { values: number[]; step: number };
}

export interface ScaleOptions {
  /** Width available in the container, px. */
  available: number;
  /** Horizontal padding inside the drawing, px. */
  pad: number;
  /** Width of a shortened gap, px. */
  breakPx: number;
  /** A chunk of median duration gets at least this width (the drawing scrolls beyond the container). */
  minChunkPx: number;
  maxWidth: number;
  tickSpacing: number;
  tzOffsetMin?: number;
}

/** A gap is shortened when it takes this share of the session or more... */
const BREAK_SHARE = 0.1;
/** ...and lasts at least this many median chunks. */
const BREAK_CHUNKS = 8;

function median(values: readonly number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  return quantile(sorted, 0.5);
}

/**
 * Time axis of the coverage timeline. Long time gaps (a capture stopped for the night, a missing
 * stretch of a ring buffer) are shortened to `breakPx`, so that the chunks around them stay
 * legible instead of being squeezed at both ends; they keep their duration in their tooltip.
 * The drawing is at least as wide as the container, and wider (scrolling inside it) when a chunk
 * of median duration would get less than `minChunkPx`.
 */
export function coverageScale(coverage: Coverage, o: ScaleOptions): CoverageScale {
  const span = Math.max(1, coverage.end - coverage.start);
  const typical = Math.max(1_000_000, median(coverage.segments.map((s) => s.end - s.start)));
  const candidates = coverage.gaps
    .filter(
      (g) =>
        g.end - g.start >= Math.max(BREAK_SHARE * span, BREAK_CHUNKS * typical) &&
        // A chunk of another lane running through the gap keeps it to scale.
        !coverage.segments.some((s) => s.start < g.end && s.end > g.start),
    )
    .sort((a, b) => a.start - b.start)
    .reduce<Interval[]>((acc, g) => {
      const last = acc.at(-1);
      if (last !== undefined && g.start <= last.end) last.end = Math.max(last.end, g.end);
      else acc.push({ start: g.start, end: g.end });
      return acc;
    }, []);
  // Breaks only shorten the axis around stretches drawn to scale: when the chunks last (almost)
  // nothing, as one-packet files do, they would leave no time to scale and the drawing would
  // collapse into its breaks. The whole axis then stays linear.
  const remaining = span - candidates.reduce((n, b) => n + (b.end - b.start), 0);
  const breaks = remaining * 1000 >= span ? candidates : [];
  const linear = Math.max(1, span - breaks.reduce((n, b) => n + (b.end - b.start), 0));
  const fixed = 2 * o.pad + breaks.length * o.breakPx;
  const wanted = Math.min((linear / typical) * o.minChunkPx, coverage.segments.length * o.minChunkPx * 4);
  const width = Math.max(o.available, Math.min(Math.ceil(fixed + wanted), o.maxWidth));
  const pxPerUs = Math.max(0, width - fixed) / linear;

  const pieces: AxisPiece[] = [];
  let at = coverage.start;
  let x = o.pad;
  const push = (start: number, end: number, broken: boolean) => {
    if (end <= start && !broken) return;
    const w = broken ? o.breakPx : (end - start) * pxPerUs;
    pieces.push({ start, end, x0: x, x1: x + w, broken });
    x += w;
  };
  for (const b of breaks) {
    push(at, b.start, false);
    push(b.start, b.end, true);
    at = b.end;
  }
  push(at, Math.max(at, coverage.end), false);
  if (pieces.length === 0) pieces.push({ start: coverage.start, end: coverage.end, x0: o.pad, x1: width - o.pad, broken: false });

  const toX = (us: number): number => {
    const first = pieces[0];
    const last = pieces.at(-1);
    if (first === undefined || last === undefined) return o.pad;
    if (us <= first.start) return first.x0;
    if (us >= last.end) return last.x1;
    const p = pieces.find((q) => us <= q.end) ?? last;
    const len = p.end - p.start;
    return len <= 0 ? p.x0 : p.x0 + ((us - p.start) / len) * (p.x1 - p.x0);
  };

  // One round step for the whole axis (same density in every piece), ticks of the pieces drawn
  // to scale only, never two labels closer than half the spacing (around a break).
  const step = tickStep(pxPerUs > 0 ? 1 / pxPerUs : span, o.tickSpacing);
  const tz = o.tzOffsetMin ?? new Date(coverage.start / 1000).getTimezoneOffset();
  const values: number[] = [];
  let lastX = -Infinity;
  for (const p of pieces) {
    if (p.broken) continue;
    // A piece cannot hold more ticks than spacings in its width: the drawing may be very wide.
    const room = Math.ceil((p.x1 - p.x0) / (o.tickSpacing / 2)) + 1;
    for (const v of roundTimes(p.start, p.end, step, tz, room)) {
      const vx = toX(v);
      if (vx - lastX < o.tickSpacing / 2) continue;
      values.push(v);
      lastX = vx;
    }
  }
  return { width, pieces, x: toX, ticks: { values: values.length === 0 ? [coverage.start] : values, step } };
}
