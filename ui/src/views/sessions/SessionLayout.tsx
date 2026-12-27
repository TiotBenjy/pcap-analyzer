import { getRouteApi, Link, Outlet, useNavigate } from '@tanstack/react-router';
import { SearchX } from 'lucide-react';
import { useEffect, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { useSession } from '../../api/sessionQueries';
import { forgetSession, rememberSession } from '../../app/session';
import { useRangeGuard } from '../../app/timeRange';
import { preloadChartRenderer } from '../../charts/loadRenderer';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { type HostLink, HostLinkContext } from '../../components/hostLink';
import { PageHeader } from '../../components/PageHeader';
import { hostPath } from '../hosts/hostPath';
import { ReanalyzeBanner } from './ReanalyzeBanner';

const route = getRouteApi('/sessions/$sessionId');

/**
 * Parent of the session-scoped views (`/sessions/$sessionId/...`): remembers the session as the
 * last opened one (sidebar, `/overview`), and replaces the view by a "not found" state when the
 * backend does not know the id. Other errors are left to the views (each block has its own).
 */
export default function SessionLayout() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const session = useSession(sessionId);
  const notFound = session.error instanceof ApiError && session.error.status === 404;
  // The time range of the URL belongs to one session: never carried over to another one.
  useRangeGuard(sessionId);

  useEffect(() => {
    if (notFound) forgetSession(sessionId);
    else rememberSession(sessionId);
  }, [sessionId, notFound]);

  // Most session views draw charts: their renderer is loaded once the session is shown.
  useEffect(() => preloadChartRenderer(), []);

  // Every address of the session views opens the page of its host (P5.12): set once here. The
  // time range of the URL is kept (`retainSearchParams` of the session route).
  const navigate = useNavigate();
  const hostLink = useMemo<HostLink>(
    () => ({
      open: (ip) => {
        void navigate({ to: hostPath(sessionId, ip) } as never);
      },
      label: (ip) => t('views.hosts.openHost', { ip }),
    }),
    [navigate, sessionId, t],
  );

  if (notFound) {
    return (
      <div className="flex flex-col gap-4">
        <PageHeader title={t('views.session.notFoundTitle')} />
        <Card>
          <EmptyState
            icon={SearchX}
            title={t('views.session.notFoundTitle')}
            description={t('views.session.notFoundText')}
            action={
              <Link to="/captures" className="text-accent hover:underline">
                {t('views.session.back')}
              </Link>
            }
          />
        </Card>
      </div>
    );
  }
  return (
    <HostLinkContext value={hostLink}>
      {/* Analyzed by an older version: what it lacks and the re-analysis (ADR-069). */}
      {session.data !== undefined && <ReanalyzeBanner session={session.data} />}
      <Outlet />
    </HostLinkContext>
  );
}
