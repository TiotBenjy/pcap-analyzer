import { useQuery } from '@tanstack/react-query';
import { useRouterState } from '@tanstack/react-router';
import { getOverviewSummary } from '../api/overview';
import { overviewKeys } from '../api/overviewQueries';
import { useSession } from '../api/sessionQueries';
import { isViewable } from '../views/connections/session';
import type { NavId } from './nav';
import { parseSessionPath } from './session';

/**
 * Item counts of the sidebar badges (docs/UI_GUIDELINES.md): the module counters of the overview
 * for the session open in the URL, over the whole session (the same request as the overview
 * without a time range, shared through its cache). A view that did not run has no count, and no
 * badge; a view at 0 is dimmed. `undefined` outside a session or while it cannot be read.
 */
export function useNavCounts(): Partial<Record<NavId, number>> | undefined {
  const sessionId = useRouterState({ select: (s) => parseSessionPath(s.location.pathname)?.sessionId ?? null });
  const session = useSession(sessionId ?? '', sessionId !== null);
  const viewable = sessionId !== null && isViewable(session.data);
  const summary = useQuery({
    queryKey: overviewKeys.summary(sessionId ?? '', null),
    queryFn: ({ signal }) => getOverviewSummary(sessionId ?? '', signal, null),
    enabled: viewable,
  });
  if (!viewable || summary.data === undefined) return undefined;
  return navCounts(summary.data.modules);
}

/** Counts by view id; a whole-session count (`scope` ignored: the request has no range). */
export function navCounts(modules: readonly { id: string; count: number }[] | undefined): Partial<Record<NavId, number>> {
  return Object.fromEntries((modules ?? []).map((m) => [m.id, m.count])) as Partial<Record<NavId, number>>;
}
