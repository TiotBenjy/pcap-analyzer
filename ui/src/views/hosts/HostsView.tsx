import { getRouteApi, Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, SearchX } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { PageHeader } from '../../components/PageHeader';
import { HostList } from './HostList';
import { HostPage } from './HostPage';
import { decodedAddress, hostsPath } from './hostPath';

const route = getRouteApi('/sessions/$sessionId');

/** Page of an address that cannot be read (hand-edited URL). */
function Unreadable({ sessionId }: { sessionId: string }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('views.hosts.page.notFound')} />
      <Card>
        <EmptyState
          icon={SearchX}
          title={t('views.hosts.page.notFound')}
          description={t('views.hosts.page.notFoundText')}
          action={
            <Link to={hostsPath(sessionId) as never} className="inline-flex items-center gap-1.5 text-accent hover:underline">
              <ArrowLeft aria-hidden size={16} strokeWidth={1.75} />
              {t('views.hosts.page.back')}
            </Link>
          }
        />
      </Card>
    </div>
  );
}

/**
 * Hosts view (docs/specs/hosts.md): the list of the hosts (`/hosts`), or the page of one host
 * (`/hosts/$ip`, a `subPaths` route of the manifest served by this module).
 */
export default function HostsView() {
  const { sessionId } = route.useParams();
  const { ip } = useParams({ strict: false }) as { ip?: string };
  if (ip === undefined || ip === '') return <HostList sessionId={sessionId} />;
  const address = decodedAddress(ip);
  if (address === null) return <Unreadable sessionId={sessionId} />;
  return <HostPage key={address} sessionId={sessionId} ip={address} />;
}
