import { fullScale, stepBounds, stepOf } from '../../charts/worldMapOption';

// Legend of the country choropleth of Connections (CountryMap.tsx).

/** Steps of the scale (`fullScale`). */
const STEPS = 5;

export interface LegendStep {
  color: string;
  /** Smallest byte count of the step. */
  from: number;
}

/** Legend of the scale for a largest value of `max` bytes (no step above `max`, none repeated). */
export function legendSteps(max: number, dark: boolean): LegendStep[] {
  const colors = fullScale(dark);
  const bounds = stepBounds(max, STEPS);
  const out: LegendStep[] = [];
  for (const from of bounds) {
    // Small maxima give equal bounds: one entry each, with the color the map gives that value.
    if (from > max || out.at(-1)?.from === from) continue;
    const color = colors[stepOf(from, max, STEPS)];
    if (color !== undefined) out.push({ color, from });
  }
  return out;
}
