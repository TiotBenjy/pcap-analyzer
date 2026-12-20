import { describe, expect, it } from 'vitest';
import { CATEGORICAL, OTHER_COLOR } from '../../charts/palette';
import { osParts } from './osParts';

describe('osParts', () => {
  it('keeps seven slices in palette order and folds the rest into one grey slice', () => {
    const os = Array.from({ length: 10 }, (_, i) => ({ label: `OS ${i}`, count: 10 - i }));
    const parts = osParts(os);
    expect(parts).toHaveLength(8);
    expect(parts.slice(0, 7).map((p) => p.color)).toEqual(CATEGORICAL.slice(0, 7));
    expect(parts[7]).toEqual({ label: null, count: 3 + 2 + 1, color: OTHER_COLOR });
    // The grey of "Other" is never given to a named slice.
    expect(parts.filter((p) => p.color === OTHER_COLOR)).toHaveLength(1);
  });

  it('adds no folded slice up to seven systems', () => {
    expect(osParts([{ label: 'Windows 10 / Server 2016+', count: 2 }])).toEqual([
      { label: 'Windows 10 / Server 2016+', count: 2, color: CATEGORICAL[0] },
    ]);
  });
});
