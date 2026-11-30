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

// Every view declares its entry in `views/<folder>/<id>.view.ts` and registers it with one line of
// src/views/registry.ts (ADR-035): nothing to edit here for a new view.
export const NAV_ITEMS: readonly NavItem[] = Object.entries(VIEWS)
  .map(([id, entry]): NavItem => ({ id: id as NavId, ...entry.view }))
  .sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));

export const SETTINGS_ITEM: NavItem = {
  id: 'settings',
  scope: 'global',
  path: '/settings',
  icon: Settings,
  group: 'more',
  order: Number.MAX_SAFE_INTEGER,
  enabled: true,
};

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
