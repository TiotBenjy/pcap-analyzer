// Scrolling an entry into view inside its own scroll area (sidebar), never the page.

/** Space kept above or below the active entry when it is scrolled into view, in px. */
const REVEAL_MARGIN = 8;

/**
 * `scrollTop` of a scroll area that shows an entry whole, given their boxes in the same
 * coordinates (`getBoundingClientRect`): unchanged when it is already visible, else the smallest
 * scroll that brings it in, with a small margin.
 */
export function revealScrollTop(
  area: { top: number; bottom: number },
  entry: { top: number; bottom: number },
  scrollTop: number,
): number {
  if (entry.top < area.top) return Math.max(0, scrollTop - (area.top - entry.top) - REVEAL_MARGIN);
  if (entry.bottom > area.bottom) return scrollTop + (entry.bottom - area.bottom) + REVEAL_MARGIN;
  return scrollTop;
}
