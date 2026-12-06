import { useCallback, useState } from 'react';
import type { Endpoint } from '../../api/types/Endpoint';
import { NAV_ITEMS, type NavId } from '../../app/nav';
import { readPref, writePref } from '../../lib/storage';

// Sections of the host page (docs/specs/hosts.md): ids, fold preference and what they receive.

/** Sections of the host page, in display order (docs/specs/hosts.md). */
export const SECTIONS = ['identity', 'activity', 'peers', 'services', 'web', 'credentials', 'files', 'other'] as const;
export type SectionId = (typeof SECTIONS)[number];

const FOLDED_KEY = 'netsift.hosts.folded';

/** DOM id of a section (target of the section links). */
export const sectionDomId = (id: SectionId) => `host-section-${id}`;

function readFolded(): Set<SectionId> {
  try {
    const raw: unknown = JSON.parse(readPref(FOLDED_KEY) ?? '[]');
    return new Set(Array.isArray(raw) ? raw.filter((v): v is SectionId => (SECTIONS as readonly unknown[]).includes(v)) : []);
  } catch {
    return new Set();
  }
}

/**
 * Folded sections of the host page: one preference for every host (a folded section sends no
 * request), kept in the local storage.
 */
export function useFolded() {
  const [folded, setFolded] = useState<ReadonlySet<SectionId>>(readFolded);
  const update = useCallback((change: (s: Set<SectionId>) => void) => {
    setFolded((prev) => {
      const next = new Set(prev);
      change(next);
      writePref(FOLDED_KEY, next.size === 0 ? null : JSON.stringify([...next]));
      return next;
    });
  }, []);
  const toggle = useCallback(
    (id: SectionId) => {
      update((s) => {
        if (s.has(id)) s.delete(id);
        else s.add(id);
      });
    },
    [update],
  );
  const unfold = useCallback(
    (id: SectionId) => {
      update((s) => s.delete(id));
    },
    [update],
  );
  return { folded, toggle, unfold };
}

/** What every section of the host page receives. */
export interface SectionProps {
  sessionId: string;
  /** Canonical address of the host. */
  ip: string;
  /** The host as the summary describes it (names for the labels). */
  host: Endpoint;
  /** False while the session cannot be read. */
  enabled: boolean;
  folded: ReadonlySet<SectionId>;
  onToggle: (id: SectionId) => void;
  /** A time range applies (folded counters are those of the session). */
  ranged: boolean;
}

/** Name of a host in a sentence: its first name, else its address. */
export const hostLabel = (host: Endpoint) => host.names[0] ?? host.ip;

/** True for a view id of the sidebar (activity rows name the view that details them). */
export function isNavId(id: string): id is NavId {
  return NAV_ITEMS.some((i) => i.id === id);
}

