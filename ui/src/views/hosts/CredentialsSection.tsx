import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import { Badge, type BadgeTone } from '../../components/Badge';
import { EmptyState } from '../../components/EmptyState';
import { Endpoint } from '../../components/Endpoint';
import { Skeleton } from '../../components/Skeleton';
import { WholeSessionLine } from '../../components/WholeSession';
import { formatCount } from '../../lib/format';
import { HostSection, SectionError } from './HostSection';
import { ViewLink } from './parts';
import { hostLabel, type SectionProps } from './sections';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/** Badge tones of the secret states, as in the Credentials view: clear text in amber. */
const STATE_TONES: Record<string, BadgeTone> = { plaintext: 'warning' };

/**
 * Section « Identifiants »: the credentials whose client or server is the host, without any secret
 * (ADR-019): protocol, kind, identity, state of the secret and the other side.
 */
export function CredentialsSection({ sessionId, ip, host, enabled, folded, onToggle, ranged }: SectionProps) {
  const { t } = useTranslation();
  const open = !folded.has('credentials');
  const query = useHostSection(sessionId, ip, 'credentials', enabled && open);
  const data = query.data;
  const total = data?.total_estimate ?? 0;
  // Untyped lookups: the kinds and states are open lists (`defaultValue` keeps an unknown one).
  const token = (group: 'kind' | 'state', value: string) => t(`views.credentials.${group}.${value}` as never, { defaultValue: value });

  let body;
  if (query.isPending) body = <Skeleton height={120} />;
  else if (query.isError || data === undefined) body = <SectionError onRetry={() => void query.refetch()} />;
  else if (data.items.length === 0) body = <EmptyState title={t('views.hosts.credentials.empty')} />;
  else
    body = (
      <div className="flex min-w-0 flex-col gap-2">
        <ul aria-label={t('views.hosts.credentials.label', { host: hostLabel(host) })} className="flex min-w-0 flex-col divide-y divide-line">
          {data.items.map((c) => {
            const asClient = c.client?.endpoint.ip === ip;
            const other = asClient ? c.server : c.client;
            return (
              <li key={c.id} className="flex min-w-0 flex-col gap-1 py-2">
                <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                  <Badge className="uppercase">{c.protocol}</Badge>
                  <span className="text-muted">{token('kind', c.kind)}</span>
                  <Badge tone={STATE_TONES[c.secret_state] ?? 'neutral'}>{token('state', c.secret_state)}</Badge>
                  <span className="num ml-auto text-meta text-muted">
                    {t('views.hosts.credentials.seen', { count: c.seen_count })}
                    {ranged && <WholeSessionLine inline className="ml-1" />}
                  </span>
                </span>
                <span className="flex min-w-0 flex-wrap items-center gap-x-2 text-meta">
                  <span className="text-muted">{t('views.hosts.credentials.identity')}</span>
                  <span
                    data-testid="truncatable"
                    title={visibleText(c.username ?? t('views.hosts.credentials.unavailable'))}
                    className={c.username === null ? 'min-w-0 truncate text-faint' : 'min-w-0 truncate font-mono'}
                  >
                    <CaptureText value={c.username ?? t('views.hosts.credentials.unavailable')} />
                  </span>
                </span>
                {other !== null && (
                  <span className="flex min-w-0 items-center gap-2 text-meta">
                    <span className="shrink-0 text-muted">
                      {asClient ? t('views.hosts.credentials.asClient') : t('views.hosts.credentials.asServer')}
                    </span>
                    <Endpoint endpoint={other.endpoint} port={other.port} />
                  </span>
                )}
              </li>
            );
          })}
        </ul>
        {total > data.items.length && (
          <p className="text-meta text-muted">{t('views.hosts.credentials.shown', { shown: data.items.length, total })}</p>
        )}
        <p className="text-meta text-faint">{t('views.hosts.credentials.hidden')}</p>
      </div>
    );

  return (
    <HostSection
      id="credentials"
      folded={!open}
      onToggle={onToggle}
      actions={
        <>
          {total > 0 && <Badge>{formatCount(total)}</Badge>}
          <ViewLink sessionId={sessionId} view="credentials" />
        </>
      }
    >
      {body}
    </HostSection>
  );
}
