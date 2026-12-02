import type { LucideIcon } from 'lucide-react';
import type { ComponentType } from 'react';

/** Sidebar groups, in display order. */
export const NAV_GROUPS = ['session', 'analysis', 'more'] as const;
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
}
