import { describe, expect, it } from 'vitest';
import { NAV_ITEMS } from '../app/nav';
import * as VIEWS from './registry';

// Every view manifest (`<folder>/<id>.view.ts`) on disk, to check the registry against.
const MANIFESTS = import.meta.glob('./**/*.view.ts', { eager: true });

describe('view registry', () => {
  it('registers every view manifest under the id of its file', () => {
    const files = Object.entries(MANIFESTS).map(([path, mod]) => [path.replace(/^.*\/([^/]+)\.view\.ts$/, '$1'), mod] as const);
    expect(files.map(([id]) => id).sort()).toEqual(Object.keys(VIEWS).sort());
    for (const [id, mod] of files) expect(VIEWS[id as keyof typeof VIEWS], id).toBe(mod);
  });

  it('gives every view its own path', () => {
    const paths = NAV_ITEMS.map((i) => `${i.scope} ${i.path}`);
    expect(new Set(paths).size).toBe(paths.length);
  });

  it('gives every enabled session view its own module', () => {
    const missing = NAV_ITEMS.filter((i) => i.scope === 'session' && i.enabled && i.load === undefined).map((i) => i.id);
    expect(missing).toEqual([]);
  });

  it('orders the sidebar by `order`', () => {
    const orders = NAV_ITEMS.map((i) => i.order);
    expect(orders).toEqual([...orders].sort((a, b) => a - b));
  });
});
