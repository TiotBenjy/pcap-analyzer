import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import { BarList } from '../../components/BarList';
import { Endpoint } from '../../components/Endpoint';
import { endpointTitle } from '../../components/endpointText';
import { formatBytes, labelled } from '../../lib/format';
import { RECEIVED_COLOR, SENT_COLOR } from './hostChart';
import { HostSection } from './HostSection';
import { hostLabel, type SectionProps } from './sections';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/** Section « Pairs »: the peers with the most bytes, both directions in each bar. */
export function PeersSection({ sessionId, ip, host, enabled, folded, onToggle }: SectionProps) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const open = !folded.has('peers');
  const query = useHostSection(sessionId, ip, 'peers', enabled && open);
  const data = query.data;
  const more = data === undefined ? 0 : data.total - data.peers.length;

  return (
    <HostSection id="peers" folded={!open} onToggle={onToggle}>
      <div className="flex min-w-0 flex-col gap-2">
        {data !== undefined && data.peers.length > 0 && (
          <p className="flex flex-wrap gap-x-4 gap-y-1 text-meta text-muted">
            {[
              { color: SENT_COLOR, label: t('views.hosts.peers.toPeer') },
              { color: RECEIVED_COLOR, label: t('views.hosts.peers.fromPeer') },
            ].map((l) => (
              <span key={l.label} className="inline-flex items-center gap-1.5">
                <span aria-hidden className="inline-block size-2.5 rounded-sm" style={{ backgroundColor: l.color }} />
                {l.label}
              </span>
            ))}
          </p>
        )}
        <BarList
          ariaLabel={t('views.hosts.peers.label', { host: hostLabel(host) })}
          loading={query.isPending}
          loadingRows={6}
          error={query.isError ? t('views.hosts.page.sectionError') : null}
          onRetry={() => void query.refetch()}
          emptyText={t('views.hosts.peers.empty')}
          items={(data?.peers ?? []).map((p) => {
            const protocols = p.protocols.join(', ');
            return {
              key: p.endpoint.ip,
              label: p.endpoint.names[0] ?? p.endpoint.ip,
              title: [
                endpointTitle(p.endpoint, null),
                labelled(t('views.hosts.peers.toPeer'), formatBytes(p.bytes_sent, lang), lang),
                labelled(t('views.hosts.peers.fromPeer'), formatBytes(p.bytes_received, lang), lang),
                protocols,
              ].join('\n'),
              node: (
                <span className="flex min-w-0 flex-1 flex-col">
                  <Endpoint endpoint={p.endpoint} />
                  {protocols !== '' && (
                    <span data-testid="truncatable" title={visibleText(protocols)} className="truncate text-meta text-muted">
                      <CaptureText value={protocols} />
                    </span>
                  )}
                </span>
              ),
              value: p.bytes_sent + p.bytes_received,
              valueText: formatBytes(p.bytes_sent + p.bytes_received, lang),
              segments: [
                { value: p.bytes_sent, color: SENT_COLOR },
                { value: p.bytes_received, color: RECEIVED_COLOR },
              ],
            };
          })}
        />
        {more > 0 && <p className="text-meta text-muted">{t('views.hosts.peers.more', { count: more })}</p>}
      </div>
    </HostSection>
  );
}
