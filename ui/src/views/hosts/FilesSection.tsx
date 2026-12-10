import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import { Badge } from '../../components/Badge';
import { EmptyState } from '../../components/EmptyState';
import { Endpoint } from '../../components/Endpoint';
import { Skeleton } from '../../components/Skeleton';
import { Timestamp } from '../../components/Timestamp';
import { formatBytes, formatCount } from '../../lib/format';
import { HostSection, SectionError } from './HostSection';
import { ViewLink } from './parts';
import { hostLabel, type SectionProps } from './sections';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/**
 * Section « Fichiers »: the extracted files the host received or sent (never rendered, ADR-016,
 * ADR-039): counts, then the latest ones with their direction and the other side.
 */
export function FilesSection({ sessionId, ip, host, enabled, folded, onToggle }: SectionProps) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const open = !folded.has('files');
  const query = useHostSection(sessionId, ip, 'files', enabled && open);
  const data = query.data;

  let body;
  if (query.isPending) body = <Skeleton height={120} />;
  else if (query.isError || data === undefined) body = <SectionError onRetry={() => void query.refetch()} />;
  else if (data.recent.length === 0) body = <EmptyState title={t('views.hosts.files.empty')} />;
  else
    body = (
      <div className="flex min-w-0 flex-col gap-3">
        <dl className="grid grid-cols-3 gap-3">
          {[
            { label: t('views.hosts.files.images'), value: formatCount(data.images, lang) },
            { label: t('views.hosts.files.others'), value: formatCount(data.others, lang) },
            { label: t('views.hosts.files.size'), value: formatBytes(data.bytes, lang) },
          ].map((f) => (
            <div key={f.label} className="flex min-w-0 flex-col">
              <dt className="truncate text-meta text-muted">{f.label}</dt>
              <dd className="num truncate text-card font-medium">{f.value}</dd>
            </div>
          ))}
        </dl>
        <ul aria-label={t('views.hosts.files.label', { host: hostLabel(host) })} className="flex min-w-0 flex-col divide-y divide-line">
          {data.recent.map((o) => {
            const received = o.client.ip === ip;
            const other = received ? o.server : o.client;
            return (
              <li key={o.sha256} className="flex min-w-0 flex-col gap-1 py-2">
                <span className="flex min-w-0 items-center gap-2">
                  <span data-testid="truncatable" title={visibleText(o.file_name)} className="min-w-0 flex-1 truncate font-mono text-meta">
                    <CaptureText value={o.file_name} />
                  </span>
                  <Badge className="shrink-0 uppercase">{o.format}</Badge>
                  <span className="num shrink-0 text-meta text-muted">{formatBytes(o.size, lang)}</span>
                </span>
                <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-meta">
                  <span className="shrink-0 text-muted">{received ? t('views.hosts.files.receivedFrom') : t('views.hosts.files.sentTo')}</span>
                  <Endpoint endpoint={other} className="min-w-0" />
                  <span className="shrink-0 text-faint uppercase">{o.source}</span>
                  <Timestamp us={o.first_ts_us} className="ml-auto text-muted" />
                </span>
              </li>
            );
          })}
        </ul>
      </div>
    );

  return (
    <HostSection
      id="files"
      folded={!open}
      onToggle={onToggle}
      actions={
        <>
          <ViewLink sessionId={sessionId} view="pictures" />
          <ViewLink sessionId={sessionId} view="documents" />
        </>
      }
    >
      {body}
    </HostSection>
  );
}
