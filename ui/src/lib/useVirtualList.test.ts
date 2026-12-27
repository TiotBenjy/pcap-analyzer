import { describe, expect, it } from 'vitest';
import { virtualPadding } from './useVirtualList';

describe('virtualPadding', () => {
  it('leaves the scroll margin (sticky header) out of the spacers', () => {
    // Rows of 32 px under a 40 px header: the virtualizer starts them at 40.
    const items = [
      { start: 40 + 32 * 10, end: 40 + 32 * 11 },
      { start: 40 + 32 * 11, end: 40 + 32 * 12 },
    ];
    expect(virtualPadding(items, 32 * 300, 40)).toEqual({ padTop: 320, padBottom: 32 * 300 - 32 * 12 });
  });

  it('holds the whole list below before any row is drawn, so the scroll container gets its height', () => {
    expect(virtualPadding([], 1000, 40)).toEqual({ padTop: 0, padBottom: 1000 });
    expect(virtualPadding([], 0, 0)).toEqual({ padTop: 0, padBottom: 0 });
  });

  it('has no top spacer for the first row', () => {
    expect(virtualPadding([{ start: 0, end: 32 }], 64, 0)).toEqual({ padTop: 0, padBottom: 32 });
  });
});
