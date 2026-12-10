import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import type { HostNamedCount } from '../../api/types/HostNamedCount';
import { Badge } from '../../components/Badge';
import { BarList } from '../../components/BarList';
import { Skeleton } from '../../components/Skeleton';
import { formatCount } from '../../lib/format';
import { HostSection, SectionError } from './HostSection';
import { Block, ViewLink } from './parts';
import { hostLabel, type SectionProps } from './sections';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

function Ranking({ title, list, none }: { title: string; list: readonly HostNamedCount[]; none: string }) {
  return (
    <Block title={title}>
      {list.length === 0 ? (
        <p className="text-faint">{none}</p>
      ) : (
        <BarList
          ariaLabel={title}
          items={list.map((n) => ({ key: n.name, label: n.name, value: n.count, valueText: formatCount(n.count) }))}
        />
      )}
    </Block>
  );
}

/** Section « DNS et web »: names asked and resolving to the host, HTTP hosts and TLS names by role. */
export function WebSection({ sessionId, ip, host, enabled, folded, onToggle }: SectionProps) {
  const { t } = useTranslation();
  const open = !folded.has('web');
  const query = useHostSection(sessionId, ip, 'web', enabled && open);
  const data = query.data;
  const none = t('views.hosts.web.none');

  let body;
  if (query.isPending) body = <Skeleton height={200} />;
  else if (query.isError || data === undefined) body = <SectionError onRetry={() => void query.refetch()} />;
  else
    body = (
      <div className="flex min-w-0 flex-col gap-4">
        <dl className="grid grid-cols-3 gap-3">
          {[
            { label: t('views.hosts.web.queries'), value: data.dns_queries },
            { label: t('views.hosts.web.names'), value: data.dns_names },
            { label: t('views.hosts.web.errors'), value: data.dns_errors },
          ].map((f) => (
            <div key={f.label} className="flex min-w-0 flex-col">
              <dt className="truncate text-meta text-muted">{f.label}</dt>
              <dd className="num text-card font-medium">{formatCount(f.value)}</dd>
            </div>
          ))}
        </dl>
        <Block title={t('views.hosts.web.asked')}>
          {data.asked.length === 0 ? (
            <p className="text-faint">{t('views.hosts.web.noDns')}</p>
          ) : (
            <BarList
              ariaLabel={t('views.hosts.web.askedLabel', { host: hostLabel(host) })}
              items={data.asked.map((a) => ({
                key: a.name,
                label: a.name,
                title: `${a.name}\n${a.types.join(', ')}`,
                value: a.count,
                valueText: formatCount(a.count),
                ...(a.errors > 0 ? { detail: t('views.hosts.web.errorsDetail', { count: a.errors }) } : {}),
              }))}
            />
          )}
        </Block>
        <Block title={t('views.hosts.web.resolved')}>
          {data.resolved.length === 0 ? (
            <p className="text-faint">{t('views.hosts.web.noResolved')}</p>
          ) : (
            <ul className="flex min-w-0 flex-col gap-1">
              {data.resolved.map((r) => (
                <li key={`${r.proto} ${r.name}`} className="flex min-w-0 items-center gap-2">
                  <Badge className="shrink-0 uppercase">{r.proto}</Badge>
                  <span data-testid="truncatable" title={visibleText(r.name)} className="min-w-0 flex-1 truncate">
                    <CaptureText value={r.name} />
                  </span>
                  <span className="num shrink-0 text-meta text-muted">{formatCount(r.count)}</span>
                </li>
              ))}
            </ul>
          )}
        </Block>
        <div className="grid min-w-0 gap-4 sm:grid-cols-2">
          <Ranking title={t('views.hosts.web.httpRequested')} list={data.http_requested} none={none} />
          <Ranking title={t('views.hosts.web.httpServed')} list={data.http_served} none={none} />
          <Ranking title={t('views.hosts.web.tlsRequested')} list={data.tls_requested} none={none} />
          <Ranking title={t('views.hosts.web.tlsServed')} list={data.tls_served} none={none} />
        </div>
      </div>
    );

  return (
    <HostSection
      id="web"
      folded={!open}
      onToggle={onToggle}
      actions={
        <>
          <ViewLink sessionId={sessionId} view="dns" />
          <ViewLink sessionId={sessionId} view="http" />
          <ViewLink sessionId={sessionId} view="tls" />
        </>
      }
    >
      {body}
    </HostSection>
  );
}
