import { Settings } from 'lucide-react';
import type { en } from '../i18n/en';
import * as VIEWS from '../views/registry';
import { parseSessionPath, sessionPath } from './session';
import { NAV_GROUPS, type NavGroup, type ViewManifest } from './views';

export { NAV_GROUPS, type NavGroup };

export type NavId = keyof (typeof en)['nav']['items'];

export interface NavItem extends ViewManifest {
  id: NavId;
}

export const SETTINGS_ITEM: NavItem = {
  id: 'settings',
  scope: 'global',
  path: '/settings',
  icon: Settings,
  group: 'more',
  order: Number.MAX_SAFE_INTEGER,
  enabled: true,
};

/** Throws when two items share `key`: one of them would be hidden or unreachable. */
function assertUnique(items: readonly NavItem[], what: string, key: (item: NavItem) => string | number): void {
  const seen = new Map<string | number, NavId>();
  for (const item of items) {
    const value = key(item);
    const first = seen.get(value);
    if (first !== undefined) throw new Error(`views: ${first} and ${item.id} have the same ${what} (${value})`);
    seen.set(value, item.id);
  }
}

/**
 * Sidebar items of a registry, sorted by `order`. Throws when two views share an order or a path
 * (the Settings item included): the registry is checked when the app starts and by its tests.
 */
export function navItems(registry: Readonly<Record<string, { readonly view: ViewManifest }>>): NavItem[] {
  const items = Object.entries(registry)
    .map(([id, entry]): NavItem => ({ id: id as NavId, ...entry.view }))
    .sort((a, b) => a.order - b.order);
  assertUnique([...items, SETTINGS_ITEM], 'order', (i) => i.order);
  assertUnique([...items, SETTINGS_ITEM], 'path', (i) => `${i.scope} ${i.path}`);
  return items;
}

// Every view declares its entry in `views/<folder>/<id>.view.ts` and registers it with one line of
// src/views/registry.ts (ADR-035): nothing to edit here for a new view.
export const NAV_ITEMS: readonly NavItem[] = navItems(VIEWS);

const matches = (pathname: string, path: string) => pathname === path || pathname.startsWith(`${path}/`);

/** Nav item of a location, session routes included (`/sessions/<id>/dns` -> DNS). */
export function findNavItem(pathname: string): NavItem | undefined {
  const session = parseSessionPath(pathname);
  if (session !== null) return NAV_ITEMS.find((i) => i.scope === 'session' && matches(session.rest, i.path));
  return [...NAV_ITEMS, SETTINGS_ITEM].find((i) => i.scope === 'global' && matches(pathname, i.path));
}

/** Link target of an item; `null` for a session view when no session is open. */
export function navHref(item: NavItem, sessionId: string | null): string | null {
  if (item.scope === 'global') return item.path;
  return sessionId === null ? null : sessionPath(sessionId, item.path);
}
