import type { ReactNode } from 'react';
import { HostLinkContext } from './hostLink';

/**
 * Turns the host links off for a subtree whose element is already interactive (clickable row, card
 * header button, selectable bar): its addresses stay plain text, never a button inside a button.
 */
export function NoHostLink({ children }: { children: ReactNode }) {
  return <HostLinkContext.Provider value={null}>{children}</HostLinkContext.Provider>;
}
