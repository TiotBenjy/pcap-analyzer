import { Link } from '@tanstack/react-router';
import { ArrowLeft, SearchX } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { useHostSection } from '../../api/hostQueries';
import { useSession } from '../../api/sessionQueries';
import { useTimeRange, useViewRange } from '../../app/timeRange';
import { Badge } from '../../components/Badge';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { ErrorState } from '../../components/ErrorState';
import { Flag } from '../../components/Flag';
import { Skeleton } from '../../components/Skeleton';
import { countryName } from '../../lib/countries';
import { isViewable } from '../connections/session';
import { SessionGate } from '../connections/SessionGate';
import { ActivitySection } from './ActivitySection';
import { CredentialsSection } from './CredentialsSection';
import { FilesSection } from './FilesSection';
import { hostsPath } from './hostPath';
import { SECTIONS, sectionDomId, useFolded } from './sections';
import { IdentitySection } from './IdentitySection';
import { OtherSection } from './OtherSection';
import type { SectionProps } from './sections';
import { PeersSection } from './PeersSection';
import { ServicesSection } from './ServicesSection';
import { WebSection } from './WebSection';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/**
 * Page of one host (docs/specs/hosts.md): identity and activity over the full width, then the other
 * sections in two columns from 1280 px. Each section has its own request (ADR-043) and can be folded.
 */
export function HostPage({ sessionId, ip }: { sessionId: string; ip: string }) {
  const { t, i18n } = useTranslation();
  const session = useSession(sessionId);
  const viewable = isViewable(session.data);
  const { folded, toggle, unfold } = useFolded();
  const range = useViewRange();
  const { setRange } = useTimeRange();
  const summary = useHostSection(sessionId, ip, 'summary', viewable);
  const notFound = summary.error instanceof ApiError && summary.error.status === 404;
  const s = summary.data;
  const endpoint = s?.host.endpoint;
  const title = endpoint?.names[0] ?? ip;

  const back = (
    <Link to={hostsPath(sessionId) as never} className="inline-flex items-center gap-1.5 text-meta text-accent hover:underline">
      <ArrowLeft aria-hidden size={16} strokeWidth={1.75} />
      {t('views.hosts.page.back')}
    </Link>
  );

  let content;
  if (notFound)
    content = (
      <Card>
        <EmptyState
          icon={SearchX}
          title={range === null ? t('views.hosts.page.notFound') : t('views.hosts.page.notInRange')}
          description={range === null ? t('views.hosts.page.notFoundText') : t('views.hosts.page.notInRangeText')}
          action={
            range === null ? (
              back
            ) : (
              <Button
                onClick={() => {
                  setRange(null);
                }}
              >
                {t('views.hosts.page.clearRange')}
              </Button>
            )
          }
        />
      </Card>
    );
  else if (summary.isError)
    content = (
      <Card>
        <ErrorState error={summary.error} message={t('views.hosts.page.loadError')} onRetry={() => void summary.refetch()} />
      </Card>
    );
  else if (s === undefined || endpoint === undefined)
    content = (
      <div aria-busy="true" className="flex flex-col gap-4">
        <span className="sr-only">{t('common.loading')}</span>
        <Skeleton height={220} />
        <Skeleton height={320} />
      </div>
    );
  else {
    const props: SectionProps = { sessionId, ip: endpoint.ip, host: endpoint, enabled: viewable, folded, onToggle: toggle, ranged: range !== null };
    content = (
      <>
        <nav aria-label={t('views.hosts.page.sections')} className="flex flex-wrap gap-x-1 gap-y-1">
          {SECTIONS.map((id) => (
            <Button
              key={id}
              variant="ghost"
              className="h-7 px-2 text-meta"
              onClick={() => {
                unfold(id);
                document.getElementById(sectionDomId(id))?.scrollIntoView({ block: 'start' });
              }}
            >
              {t(`views.hosts.sections.${id}`)}
            </Button>
          ))}
        </nav>
        <IdentitySection {...props} summary={s} />
        <ActivitySection {...props} />
        <div className="grid min-w-0 items-start gap-4 xl:grid-cols-2">
          <PeersSection {...props} />
          <ServicesSection {...props} />
          <WebSection {...props} />
          <CredentialsSection {...props} />
          <FilesSection {...props} />
          <OtherSection {...props} />
        </div>
      </>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex min-w-0 flex-col gap-2">
        {back}
        <header className="flex min-w-0 flex-col gap-1.5">
          <h1 data-testid="truncatable" title={visibleText(title)} className="truncate text-page font-semibold">
            <CaptureText value={title} />
          </h1>
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
            <span className="min-w-0 font-mono text-muted [overflow-wrap:anywhere]">{ip}</span>
            {endpoint !== undefined && (
              <>
                <Badge>{t(`addressCategories.${endpoint.category}`)}</Badge>
                {endpoint.country !== null && (
                  <span className="inline-flex items-center gap-1 text-muted">
                    <Flag country={endpoint.country} />
                    {countryName(endpoint.country, i18n.language)}
                  </span>
                )}
              </>
            )}
            {s?.roles.map((r) => (
              <Badge key={r}>{t('views.hosts.identity.role', { role: t(`views.servers.roles.${r}`) })}</Badge>
            ))}
          </div>
        </header>
      </div>
      <SessionGate session={session}>{content}</SessionGate>
    </div>
  );
}
