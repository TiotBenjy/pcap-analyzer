import type { EChartsCoreOption } from 'echarts/core';
import { CATEGORICAL, CHOROPLETH, CHOROPLETH_DARK, NO_DATA, NO_DATA_DARK, SEQUENTIAL } from './palette';
import type { LonLat } from './geo';

// Option of the world map (components/WorldMap.tsx): light choropleth of values per country
// (ISO 3166-1 alpha-2 codes) and optional points proportional to the values, at an anchor point
// of each country. Pure: testable without ECharts.

/** Name under which `charts/worldMap.ts` registers the shapes (kept equal by a test). */
export const WORLD_MAP_NAME = 'netsift-world';

/** Light choropleth: the three lightest steps of the sequential scale. */
const STEPS = SEQUENTIAL.slice(0, 3);

/** Countries without data under the light choropleth (points drawn over it). */
const LIGHT_NO_DATA = { fill: 'rgba(115, 115, 115, 0.16)', border: 'rgba(115, 115, 115, 0.45)' };

/**
 * Width / height of the map without Antarctica (360 by about 140 degrees, with the 0.75 aspect
 * scale of ECharts): the chart height follows its width so that the map is not stretched.
 */
const MAP_RATIO = 3.2;
const MAP_HEIGHT_MIN = 110;
const MAP_HEIGHT_MAX = 420;

export function worldMapHeight(width: number): number {
  return Math.round(Math.min(MAP_HEIGHT_MAX, Math.max(MAP_HEIGHT_MIN, width / MAP_RATIO)));
}

/** Step of the light choropleth (logarithmic, 0..2). */
export function stepOf(value: number, max: number): number {
  if (max <= 0 || value <= 0) return 0;
  const ratio = Math.log1p(value) / Math.log1p(max);
  return Math.min(STEPS.length - 1, Math.floor(ratio * STEPS.length));
}

/** Steps of the full choropleth (`fullScale`). */
export const FULL_STEPS = CHOROPLETH.length;
/** Rounding slack of the logarithms: a bound computed by `fullStepBounds` falls in its step. */
const LOG_SLACK = 1e-9;

/**
 * Step of the full choropleth (0..FULL_STEPS-1): logarithmic between the smallest and the largest
 * value of the map, so that every step holds values whatever the range. A single value (or a
 * single country) takes the strongest step.
 */
export function fullStepOf(value: number, min: number, max: number): number {
  if (value <= 0 || min <= 0) return 0;
  if (max <= min) return FULL_STEPS - 1;
  const ratio = Math.log(value / min) / Math.log(max / min);
  return Math.min(FULL_STEPS - 1, Math.max(0, Math.floor(ratio * FULL_STEPS + LOG_SLACK)));
}

/** Smallest value of each step of `fullStepOf`, rounded up to an integer (one bound when min = max). */
export function fullStepBounds(min: number, max: number): number[] {
  if (min <= 0) return [];
  if (max <= min) return [min];
  return Array.from({ length: FULL_STEPS }, (_, k) => (k === 0 ? min : Math.ceil(min * (max / min) ** (k / FULL_STEPS))));
}

/** Colors of the full choropleth (pale to strong in the light theme, dark to bright in the dark one). */
export function fullScale(dark: boolean): readonly string[] {
  return dark ? CHOROPLETH_DARK : CHOROPLETH;
}

/** Countries without data on the full choropleth. */
export function noDataStyle(dark: boolean): { fill: string; border: string } {
  return dark ? NO_DATA_DARK : NO_DATA;
}

export interface WorldMapData {
  /** Value per alpha-2 country code (only positive values are drawn). */
  values: ReadonlyMap<string, number>;
  /** Points proportional to the values, at the anchors of the countries. */
  points: boolean;
  /** Tooltip HTML of a country (escape what comes from the data). */
  tooltip: (code: string, value: number | undefined) => string;
  /**
   * `light` (default): three pale steps under points. `full`: the four steps of `fullScale`
   * between the smallest and the largest value, for a map read by its colors with a legend.
   */
  scale?: 'light' | 'full';
  /** Dark theme (full scale only). */
  dark?: boolean;
}

export function worldMapOption(data: WorldMapData, anchors: ReadonlyMap<string, LonLat>): EChartsCoreOption {
  const entries = [...data.values].filter(([, v]) => v > 0);
  const max = Math.max(1, ...entries.map(([, v]) => v));
  const min = Math.min(max, ...entries.map(([, v]) => v));
  const full = data.scale === 'full';
  const dark = data.dark === true;
  const colors = full ? fullScale(dark) : STEPS;
  const noData = full ? noDataStyle(dark) : LIGHT_NO_DATA;
  const step = (v: number) => (full ? fullStepOf(v, min, max) : stepOf(v, max));
  return {
    tooltip: {
      trigger: 'item',
      formatter: (p: { name?: string }) =>
        p.name === undefined || p.name === '' ? '' : data.tooltip(p.name, data.values.get(p.name)),
    },
    geo: {
      map: WORLD_MAP_NAME,
      roam: false,
      left: 0,
      right: 0,
      top: 8,
      bottom: 8,
      label: { show: false },
      itemStyle: { areaColor: noData.fill, borderColor: noData.border, borderWidth: full ? 0.6 : 0.5 },
      emphasis: { disabled: true },
      select: { disabled: true },
      regions: entries.map(([code, v]) => ({ name: code, itemStyle: { areaColor: colors[step(v)] } })),
    },
    series: data.points
      ? [
          {
            type: 'scatter',
            coordinateSystem: 'geo',
            data: entries.flatMap(([code, v]) => {
              const at = anchors.get(code);
              return at === undefined ? [] : [{ name: code, value: [at[0], at[1], v] }];
            }),
            symbolSize: (v: number[]) => 4 + 14 * Math.sqrt((v[2] ?? 0) / max),
            // Amber points stand out on the blue choropleth, in both themes.
            itemStyle: { color: CATEGORICAL[2], opacity: 0.9, borderColor: '#ffffff', borderWidth: 1 },
            label: { show: false },
            emphasis: { scale: false },
          },
        ]
      : [],
  };
}
