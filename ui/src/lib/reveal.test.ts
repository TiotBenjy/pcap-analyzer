import { describe, expect, it } from 'vitest';
import { NAV_GROUPS, NAV_ITEMS } from '../app/nav';
import { revealScrollTop } from './reveal';

describe('revealScrollTop', () => {
  const area = { top: 48, bottom: 548 };
  it('keeps the scroll of an entry already in view', () => {
    expect(revealScrollTop(area, { top: 100, bottom: 132 }, 0)).toBe(0);
    expect(revealScrollTop(area, { top: 516, bottom: 548 }, 40)).toBe(40);
  });
  it('scrolls down to an entry below the area, with a margin', () => {
    // An entry at the bottom of a long list (Wi-Fi, Telnet) opened on a short window.
    expect(revealScrollTop(area, { top: 700, bottom: 732 }, 0)).toBe(732 - 548 + 8);
  });
  it('scrolls up to an entry above the area, never below 0', () => {
    expect(revealScrollTop(area, { top: 20, bottom: 52 }, 200)).toBe(200 - 28 - 8);
    expect(revealScrollTop(area, { top: 44, bottom: 76 }, 2)).toBe(0);
  });
});

describe('sidebar groups', () => {
  it('lists Captures apart from the views of the opened session', () => {
    expect(NAV_GROUPS[0]).toBe('start');
    expect(NAV_ITEMS.filter((i) => i.group === 'start').map((i) => i.id)).toEqual(['captures']);
    // Every view of the "Session" group belongs to a session.
    for (const item of NAV_ITEMS.filter((i) => i.group === 'session')) expect(item.scope).toBe('session');
  });
});
