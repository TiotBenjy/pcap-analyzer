import type { LucideIcon } from 'lucide-react';
import type { ComponentType } from 'react';

/**
 * Sidebar groups, in display order. `start` (Captures, the list of every session) has no heading:
 * it is not part of the opened session, unlike the views under "Session".
 */
export const NAV_GROUPS = ['start', 'session', 'analysis', 'more'] as const;
export type NavGroup = (typeof NAV_GROUPS)[number];

/**
 * Entry of a view: `view` of its `<folder>/<id>.view.ts`, next to `texts` (its strings), registered
 * by one line of src/views/registry.ts (ADR-035). The id is the registry key.
 */
export interface ViewManifest {
  /**
   * `global` views: absolute path. `session` views: path relative to `/sessions/$sessionId`
   * (`/dns` -> `/sessions/<id>/dns`), linked to the current or last opened session.
   */
  readonly scope: 'global' | 'session';
  readonly path: `/${string}`;
  readonly icon: LucideIcon;
  readonly group: NavGroup;
  /**
   * Position in the sidebar and among the Overview module cards: ascending, one per view (checked
   * by `navItems`). Steps of ten leave room for a view between two others.
   */
  readonly order: number;
  /** False for views planned in later phases: shown dimmed, not navigable. */
  readonly enabled: boolean;
  /**
   * Session view that applies the global time range (ADR-030). Without it, the view shows the whole
   * session and the range chip of the header says so. A new view applies the range from its
   * creation, or its spec says why not.
   */
  readonly timeRange?: boolean;
  /** Code-split module of a session view; the shared placeholder when absent. */
  readonly load?: () => Promise<{ default: ComponentType }>;
  /**
   * More routes served by the same module, relative to `path` (`/$ip` -> `/hosts/$ip`, the page of
   * one host): they belong to the view (sidebar entry, time range).
   */
  readonly subPaths?: readonly `/${string}`[];
}
