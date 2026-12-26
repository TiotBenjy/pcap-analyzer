import { describe, expect, it } from 'vitest';
import { SEQUENTIAL, SEQUENTIAL_DARK } from '../../charts/palette';
import { NO_DATA_FILL, stepBounds, stepOf, worldMapOption } from '../../charts/worldMapOption';
import { legendSteps } from './countryScale';

describe('country choropleth', () => {
  it('splits the bytes on five logarithmic steps whose bounds match the legend', () => {
    const max = 1_000_000;
    const bounds = stepBounds(max, 5);
    expect(bounds[0]).toBe(1);
    for (const [k, from] of bounds.entries()) {
      expect(stepOf(from, max, 5)).toBe(k);
      if (k > 0) expect(stepOf(from - 1, max, 5)).toBe(k - 1);
    }
    expect(stepOf(max, max, 5)).toBe(4);
    expect(legendSteps(max, false).map((s) => s.color)).toEqual([...SEQUENTIAL]);
    expect(legendSteps(max, true).map((s) => s.color)).toEqual([...SEQUENTIAL_DARK]);
  });

  it('gives a tiny maximum one legend step per distinct bound, in the color of the map', () => {
    const steps = legendSteps(2, false);
    expect(steps).toEqual([
      { from: 1, color: SEQUENTIAL[stepOf(1, 2, 5)] },
      { from: 2, color: SEQUENTIAL[4] },
    ]);
  });

  it('colors the countries with traffic on the full scale, the others with the no-data fill', () => {
    const option = worldMapOption(
      { values: new Map([['FR', 1_000_000], ['DE', 10], ['IT', 0]]), points: false, tooltip: () => '', scale: 'full' },
      new Map(),
    ) as { geo: { itemStyle: { areaColor: string }; regions: { name: string; itemStyle: { areaColor: string } }[] }; series: unknown[] };
    expect(option.geo.itemStyle.areaColor).toBe(NO_DATA_FILL);
    const fills = new Map(option.geo.regions.map((r) => [r.name, r.itemStyle.areaColor]));
    expect(fills.get('FR')).toBe(SEQUENTIAL[4]);
    expect(fills.get('DE')).toBe(SEQUENTIAL[0]);
    // No traffic: not a region, so the no-data fill.
    expect(fills.has('IT')).toBe(false);
    expect(option.series).toEqual([]);
    expect(SEQUENTIAL).not.toContain(NO_DATA_FILL);
  });
});
