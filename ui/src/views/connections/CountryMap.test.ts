import { describe, expect, it } from 'vitest';
import { CHOROPLETH, CHOROPLETH_DARK, NO_DATA, NO_DATA_DARK } from '../../charts/palette';
import { FULL_STEPS, fullStepBounds, fullStepOf, worldMapOption } from '../../charts/worldMapOption';
import { legendSteps } from './countryScale';

/** Relative luminance (WCAG) of a `#rrggbb` color. */
function luminance(hex: string): number {
  const channel = (i: number) => {
    const c = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

describe('country choropleth', () => {
  it('splits the bytes on four logarithmic steps from the smallest country, matching the legend', () => {
    const [min, max] = [2_000, 200_000_000];
    const bounds = fullStepBounds(min, max);
    expect(bounds).toHaveLength(FULL_STEPS);
    expect(bounds[0]).toBe(min);
    for (const [k, from] of bounds.entries()) {
      expect(fullStepOf(from, min, max)).toBe(k);
      if (k > 0) expect(fullStepOf(from - 1, min, max)).toBe(k - 1);
    }
    expect(fullStepOf(max, min, max)).toBe(FULL_STEPS - 1);
    expect(legendSteps(min, max, false)).toEqual(bounds.map((from, k) => ({ from, color: CHOROPLETH[k] })));
    expect(legendSteps(min, max, true).map((s) => s.color)).toEqual([...CHOROPLETH_DARK]);
  });

  it('gives a single value the strongest step and a one entry legend', () => {
    expect(fullStepOf(500, 500, 500)).toBe(FULL_STEPS - 1);
    expect(legendSteps(500, 500, false)).toEqual([{ from: 500, color: CHOROPLETH[FULL_STEPS - 1] }]);
    expect(legendSteps(0, 0, false)).toEqual([]);
  });

  it('keeps one legend entry per distinct bound for a narrow range', () => {
    const steps = legendSteps(10, 12, false);
    expect(steps.map((s) => s.from)).toEqual([...new Set(steps.map((s) => s.from))]);
    for (const s of steps) expect(s.color).toBe(CHOROPLETH[fullStepOf(s.from, 10, 12)]);
  });

  it('sets the countries without traffic clearly apart from the first step, in both themes', () => {
    expect(contrast(CHOROPLETH[0], NO_DATA.fill)).toBeGreaterThanOrEqual(2);
    expect(contrast(CHOROPLETH_DARK[0], NO_DATA_DARK.fill)).toBeGreaterThanOrEqual(2);
    expect([...CHOROPLETH, ...CHOROPLETH_DARK]).not.toContain(NO_DATA.fill);
    expect([...CHOROPLETH, ...CHOROPLETH_DARK]).not.toContain(NO_DATA_DARK.fill);
  });

  it('colors the countries with traffic on the full scale, the others with the no-data style', () => {
    for (const dark of [false, true]) {
      const option = worldMapOption(
        { values: new Map([['FR', 1_000_000], ['DE', 10], ['IT', 0]]), points: false, tooltip: () => '', scale: 'full', dark },
        new Map(),
      ) as {
        geo: { itemStyle: { areaColor: string; borderColor: string }; regions: { name: string; itemStyle: { areaColor: string } }[] };
        series: unknown[];
      };
      const noData = dark ? NO_DATA_DARK : NO_DATA;
      const scale = dark ? CHOROPLETH_DARK : CHOROPLETH;
      expect(option.geo.itemStyle).toMatchObject({ areaColor: noData.fill, borderColor: noData.border });
      const fills = new Map(option.geo.regions.map((r) => [r.name, r.itemStyle.areaColor]));
      expect(fills.get('FR')).toBe(scale[FULL_STEPS - 1]);
      // The smallest country takes the first step, whatever its value.
      expect(fills.get('DE')).toBe(scale[0]);
      // No traffic: not a region, so the no-data style.
      expect(fills.has('IT')).toBe(false);
      expect(option.series).toEqual([]);
    }
  });
});
