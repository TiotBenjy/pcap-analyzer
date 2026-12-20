import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import { Badge } from '../../components/Badge';
import { Skeleton } from '../../components/Skeleton';
import { Timestamp } from '../../components/Timestamp';
import { WholeSessionLine } from '../../components/WholeSession';
import { formatCount, labelled } from '../../lib/format';
import { HostSection, SectionError } from './HostSection';
import { Block, ViewLink } from './parts';
import { hostLabel, type SectionProps } from './sections';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

function Labels({ list, none }: { list: readonly string[]; none: string }) {
  if (list.length === 0) return <p className="text-faint">{none}</p>;
  return (
    <ul className="flex flex-wrap gap-1">
      {list.map((p) => (
        <li key={p}>
          <Badge className="uppercase">{p}</Badge>
        </li>
      ))}
    </ul>
  );
}

/** Section « Services et protocoles »: open ports, server roles, protocols by role. */
export function ServicesSection({ sessionId, ip, host, enabled, folded, onToggle, ranged }: SectionProps) {
  const { t } = useTranslation();
  const open = !folded.has('services');
  const query = useHostSection(sessionId, ip, 'services', enabled && open);
  const data = query.data;

  let body;
  if (query.isPending) body = <Skeleton height={160} />;
  else if (query.isError || data === undefined) body = <SectionError onRetry={() => void query.refetch()} />;
  else
    body = (
      <div className="flex min-w-0 flex-col gap-4">
        <Block title={t('views.hosts.services.ports')}>
          {data.ports.length === 0 ? (
            <p className="text-faint">{t('views.hosts.services.noPorts')}</p>
          ) : (
            <>
              <ul aria-label={t('views.hosts.services.portsLabel', { host: hostLabel(host) })} className="flex min-w-0 flex-col divide-y divide-line">
                {data.ports.map((p) => {
                  const differs = p.detected !== null && p.detected !== p.service;
                  return (
                    <li key={`${p.transport}/${p.port}`} className="flex min-w-0 flex-col gap-0.5 py-1.5">
                      <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="font-mono">{`${p.port}/${p.transport}`}</span>
                        {p.service !== null && <span>{p.service}</span>}
                        {differs && <Badge tone="warning">{t('views.hosts.services.detected', { service: p.detected })}</Badge>}
                        <span className="num ml-auto text-meta text-muted">
                          {labelled(t('views.hosts.services.clients'), formatCount(p.clients))}
                        </span>
                      </span>
                      <span className="flex min-w-0 flex-wrap items-baseline gap-x-2 text-meta text-muted">
                        <span className="shrink-0">{t('views.hosts.services.lastSeen')}</span>
                        <Timestamp us={p.last_ts_us} />
                        {ranged && <WholeSessionLine inline />}
                      </span>
                      {p.banner !== null && (
                        <span data-testid="truncatable" title={visibleText(p.banner)} className="truncate font-mono text-meta text-muted">
                          <CaptureText value={p.banner} />
                        </span>
                      )}
                    </li>
                  );
                })}
              </ul>
              {data.ports_total > data.ports.length && (
                <p className="text-meta text-muted">{t('views.hosts.services.shown', { shown: data.ports.length, total: data.ports_total })}</p>
              )}
            </>
          )}
        </Block>
        <Block title={t('views.hosts.services.roles')}>
          {data.roles.length === 0 ? (
            <p className="text-faint">{t('views.hosts.services.noRoles')}</p>
          ) : (
            <ul className="flex flex-wrap gap-1">
              {data.roles.map((r) => (
                <li key={r}>
                  <Badge>{t('views.hosts.identity.role', { role: t(`views.servers.roles.${r}`) })}</Badge>
                </li>
              ))}
            </ul>
          )}
        </Block>
        <div className="grid min-w-0 gap-4 sm:grid-cols-2">
          <Block title={t('views.hosts.services.asClient')}>
            <Labels list={data.client_protocols} none={t('views.hosts.services.none')} />
          </Block>
          <Block title={t('views.hosts.services.asServer')}>
            <Labels list={data.server_protocols} none={t('views.hosts.services.none')} />
          </Block>
        </div>
      </div>
    );

  return (
    <HostSection
      id="services"
      folded={!open}
      onToggle={onToggle}
      actions={
        <>
          <ViewLink sessionId={sessionId} view="openPorts" />
          <ViewLink sessionId={sessionId} view="servers" />
        </>
      }
    >
      {body}
    </HostSection>
  );
}
