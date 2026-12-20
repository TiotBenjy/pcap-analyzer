import type { EChartsCoreOption } from 'echarts/core';
import type { TlsStats } from '../../api/types/TlsStats';
import { distinctColors, OTHER_COLOR, SEQUENTIAL, SEQUENTIAL_DARK, tlsVersionColor } from '../../charts/palette';
import { escapeHtml, truncateMiddle } from '../../charts/text';
import { suiteLabel } from './tlsFormat';

// ECharts options of the TLS view (pure functions, unit tested).

export interface TlsChartFormat {
  /** Name of a version, `null` = no ServerHello. */
  version: (v: number | null) => string;
  /** Tooltip line: count and share. */
  share: (count: number, total: number) => string;
  /** Label of the "other suites" row. */
  other: string;
  /** Text under the total of the donut. */
  sessions: (count: number) => string;
  /** Localized weakness label. */
  weak: (w: string) => string;
  /** Localized count (bar value labels). */
  count: (n: number) => string;
}

/** Donut item names that are not versions (ECharts drops legend entries with an empty name). */
const NO_VERSION = 'none';
const OTHER_VERSIONS = 'other';

/** Version of a donut item name; `null` for "no ServerHello" and for the other versions. */
function versionOfName(name: string): number | null {
  if (name === NO_VERSION || name === OTHER_VERSIONS) return null;
  const v = Number(name);
  return Number.isInteger(v) ? v : null;
}

/** Vertical center of the versions donut, in percent of the chart height (its total goes there). */
export const VERSIONS_CENTER_Y = 42;

/** Sessions counted by the versions donut: the shown versions and the other ones. */
export function versionsTotal(stats: TlsStats): number {
  return stats.versions.reduce((n, v) => n + v.count, 0) + stats.other_versions;
}

/** Donut of the negotiated versions (top 8, then the other versions summed). */
export function buildVersionsOption(stats: TlsStats, fmt: TlsChartFormat): EChartsCoreOption {
  const total = versionsTotal(stats);
  const label = (name: string) => (name === OTHER_VERSIONS ? fmt.other : fmt.version(versionOfName(name)));
  const parts = stats.versions.map((v) => ({
    name: v.version === null ? NO_VERSION : String(v.version),
    value: v.count,
    color: tlsVersionColor(v.version),
  }));
  if (stats.other_versions > 0) parts.push({ name: OTHER_VERSIONS, value: stats.other_versions, color: OTHER_COLOR });
  // No two slices of one color: no ServerHello and the folded versions are both grey, the folded
  // "other" keeps it (colors resolved from the last slice).
  const colors = distinctColors(parts.map((p) => p.color).reverse()).reverse();
  const data = parts.map((p, i) => ({ name: p.name, value: p.value, itemStyle: { color: colors[i] ?? p.color } }));
  return {
    tooltip: {
      trigger: 'item',
      formatter: (p: { name: string; value: number }) =>
        `${escapeHtml(label(p.name))}<br/>${escapeHtml(fmt.share(p.value, total))}`,
    },
    // A plain legend wraps on narrow cards (a scrolled one leaves entries outside the SVG).
    legend: { type: 'plain', formatter: label },
    series: [
      {
        type: 'pie',
        radius: ['50%', '72%'],
        center: ['50%', `${VERSIONS_CENTER_Y}%`],
        label: { show: false },
        labelLine: { show: false },
        data,
      },
    ],
  };
}

/** Category label of a suite row (top first). */
export function suiteRowLabel(s: { suite: number | null; name: string | null }, other: string): string {
  return s.suite === null ? other : suiteLabel(s.name, s.suite);
}

/** Full name of a suite row, for tooltips. */
export function suiteFullName(s: { suite: number | null; name: string | null }, other: string): string {
  return s.suite === null ? other : (s.name ?? suiteLabel(null, s.suite));
}

/** Height of the heatmap for `rows` suites (plus the column labels). */
export function matrixHeight(rows: number): number {
  return Math.min(32 * Math.max(rows, 1) + 30, 540);
}

/** Columns of the heatmap: the versions of the matrix, oldest first. */
export function matrixVersions(stats: TlsStats): (number | null)[] {
  return [...new Set(stats.matrix.map((c) => c.version))].sort(
    (a, b) => (a ?? Number.MAX_SAFE_INTEGER) - (b ?? Number.MAX_SAFE_INTEGER),
  );
}

/**
 * Version (columns) x suite (rows) heatmap over the folded suites and versions. The blue scale
 * follows the theme (`dark`: dark to bright, so that light cells do not glare).
 */
export function buildMatrixOption(stats: TlsStats, fmt: TlsChartFormat, dark: boolean): EChartsCoreOption {
  const versions = matrixVersions(stats);
  const rows = [...stats.suites].reverse();
  const max = Math.max(1, ...stats.matrix.map((c) => c.count));
  const data = stats.matrix.flatMap((c) => {
    const x = versions.indexOf(c.version);
    const y = rows.findIndex((s) => s.suite === c.suite);
    if (x < 0 || y < 0) return [];
    const high = c.count / max > 0.5;
    // Light text on dark cells: high values in the light theme, low ones in the dark theme.
    const lightText = dark ? !high : high;
    return [{ value: [x, y, c.count], label: { color: lightText ? '#ffffff' : '#172554' } }];
  });
  // `1.2` for TLS, `D1.2` for DTLS: short and still distinct when both are present.
  const columnLabel = (v: number | null) =>
    v === null ? fmt.other : fmt.version(v).replace(/^TLS /, '').replace(/^DTLS /, 'D');
  return {
    // `containLabel` ignores the labels of a top axis: the top margin holds them.
    grid: { left: 4, right: 12, top: 22, bottom: 4, containLabel: true },
    tooltip: {
      trigger: 'item',
      formatter: (p: { value: [number, number, number] }) => {
        const [x, y, count] = p.value;
        const s = rows[y];
        const name = s === undefined ? '' : suiteFullName(s, fmt.other);
        const v = versions[x] ?? null;
        return `${escapeHtml(v === null ? fmt.other : fmt.version(v))}<br/>${escapeHtml(name)}<br/>${escapeHtml(fmt.sessions(count))}`;
      },
    },
    xAxis: {
      type: 'category',
      position: 'top',
      // Short labels (`1.2`, `D1.2`): the card title names the axis, and four columns fit at 375 px.
      data: versions.map(columnLabel),
      splitArea: { show: false },
      axisTick: { show: false },
      axisLabel: { interval: 0, hideOverlap: true },
    },
    yAxis: {
      type: 'category',
      data: rows.map((s) => suiteRowLabel(s, fmt.other)),
      axisTick: { show: false },
      axisLabel: { interval: 0, formatter: (v: string) => truncateMiddle(v) },
    },
    visualMap: {
      show: false,
      min: 0,
      max,
      dimension: 2,
      inRange: { color: dark ? [...SEQUENTIAL_DARK] : [...SEQUENTIAL] },
    },
    series: [
      {
        type: 'heatmap',
        data,
        label: { show: true, fontSize: 11, formatter: (p: { value: [number, number, number] }) => fmt.count(p.value[2]) },
        itemStyle: { borderColor: 'transparent', borderWidth: 2 },
      },
    ],
  };
}

/** Version of a donut click (`undefined` without `ServerHello` and for the other versions). */
export function versionOfPie(params: unknown): number | undefined {
  const name = (params as { name?: unknown }).name;
  return typeof name === 'string' ? (versionOfName(name) ?? undefined) : undefined;
}

/** Suite of a bar or heatmap row click (`undefined` for the "other" row). */
export function suiteOfRow(stats: TlsStats, rowIndex: number): number | undefined {
  const s = [...stats.suites].reverse()[rowIndex];
  return s?.suite ?? undefined;
}
