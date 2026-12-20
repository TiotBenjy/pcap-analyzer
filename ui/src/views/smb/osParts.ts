// Slices of the operating system donut of the SMB view.

import { OTHER_COLOR, rankColor } from '../../charts/palette';

/** Slices with a color of their own; the next ones are folded into one "Other systems" slice. */
const OS_SLICES = 7;

interface OsPart {
  /** `null`: the folded "Other systems" slice. */
  label: string | null;
  count: number;
  color: string;
}

/**
 * Slices of the OS donut: the first [`OS_SLICES`] labels with the palette in its order, the rest
 * folded into one grey slice (docs/UI_GUIDELINES.md: the "Other" grey is never shared).
 */
export function osParts(os: readonly { label: string; count: number }[]): OsPart[] {
  const parts: OsPart[] = os.slice(0, OS_SLICES).map((o, i) => ({ label: o.label, count: Number(o.count), color: rankColor(i) }));
  const rest = os.slice(OS_SLICES).reduce((sum, o) => sum + Number(o.count), 0);
  if (rest > 0) parts.push({ label: null, count: rest, color: OTHER_COLOR });
  return parts;
}
