import { fullScale, fullStepBounds, fullStepOf } from '../../charts/worldMapOption';

// Legend of the country choropleth of Connections (CountryMap.tsx).

export interface LegendStep {
  color: string;
  /** Smallest byte count of the step. */
  from: number;
}

/**
 * Legend of the scale for the byte counts of the map, from the smallest to the largest (no step
 * above the largest, none repeated), each in the color the map gives its lower bound.
 */
export function legendSteps(min: number, max: number, dark: boolean): LegendStep[] {
  const colors = fullScale(dark);
  const out: LegendStep[] = [];
  for (const from of fullStepBounds(min, max)) {
    if (from > max || out.at(-1)?.from === from) continue;
    const color = colors[fullStepOf(from, min, max)];
    if (color !== undefined) out.push({ color, from });
  }
  return out;
}
