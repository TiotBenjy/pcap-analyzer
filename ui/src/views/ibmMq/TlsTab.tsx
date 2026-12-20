import { type ReactNode, useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useIbmMqTls } from '../../api/ibmMqQueries';
import type { MqTlsSessionInfo } from '../../api/types/MqTlsSessionInfo';
import { Badge } from '../../components/Badge';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { ErrorState } from '../../components/ErrorState';
import { ExpandableList } from '../../components/ExpandableList';
import { SearchInput } from '../../components/SearchInput';
import { Timestamp } from '../../components/Timestamp';
import { formatCount, formatTimestamp } from '../../lib/format';
import { useDebounced } from '../../lib/useDebounced';
import { SessionDetail } from '../tls/SessionDetail';
import { versionLabel } from '../tls/tlsFormat';
import { ListLoading, Pair } from './parts';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/** Column layout of the session rows (wide screens). */
const ROW_GRID =
  'md:grid md:grid-cols-[4.5rem_minmax(0,1.2fr)_minmax(0,1fr)_7rem] md:items-start md:gap-3 ' +
  'xl:grid-cols-[8.5rem_minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,0.8fr)_7rem]';

/** JA4 shown in a row: its first two parts (the rest in the detail). */
function shortJa4(ja4: string): string {
  return ja4.split('_').slice(0, 2).join('_');
}

/** TLS sessions to port 1414 or announcing an IBM MQ channel; the content stays encrypted. */
export function TlsTab({ sessionId, enabled, oneDay }: { sessionId: string; enabled: boolean; oneDay: boolean }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const query = useIbmMqTls(sessionId, q === '' ? {} : { q }, enabled);
  const items = useMemo(() => query.data?.pages.flatMap((p) => p.items) ?? [], [query.data]);
  const total = query.data?.pages[0]?.total_estimate ?? null;
  const loadMore = useCallback(() => {
    void query.fetchNextPage();
  }, [query]);

  let body: ReactNode;
  if (query.isPending) body = <ListLoading />;
  else if (query.isError)
    body = (
      <ErrorState
        error={query.error}
        message={t('views.ibmMq.loadError')}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  else if (items.length === 0) body = <EmptyState title={t('views.ibmMq.tls.noMatch')} />;
  else
    body = (
      <ExpandableList
        items={items}
        getKey={(s) => s.id}
        ariaLabel={t('views.ibmMq.tls.label')}
        header={<RowHeader />}
        renderRow={(s) => <SessionRow session={s} oneDay={oneDay} />}
        renderDetail={(s) => <TlsDetail sessionId={sessionId} session={s} />}
        rowLabel={(s) =>
          t('views.ibmMq.tls.rowLabel', {
            client: s.client.ip,
            server: s.server.ip,
            time: formatTimestamp(s.ts_us, !oneDay),
          })
        }
        hasMore={query.hasNextPage}
        loadingMore={query.isFetchingNextPage}
        onLoadMore={loadMore}
      />
    );

  return (
    <Card
      title={t('views.ibmMq.tls.title')}
      flush
      {...(total === null
        ? {}
        : {
            actions: <span className="num text-meta text-muted">{formatCount(total)}</span>,
          })}
      filters={
        <div className="flex min-w-0 flex-col gap-2">
          <p className="max-w-[80ch] text-meta text-muted">{t('views.ibmMq.tls.note')}</p>
          <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
            <SearchInput value={search} onChange={setSearch} placeholder={t('views.ibmMq.tls.search')} />
          </div>
        </div>
      }
    >
      {body}
    </Card>
  );
}

function RowHeader() {
  const { t } = useTranslation();
  return (
    <div aria-hidden className="hidden border-b border-line py-2 pr-3 pl-9 text-meta font-medium text-muted md:block">
      <div className={ROW_GRID}>
        <span>{t('views.ibmMq.tls.col.start')}</span>
        <span>{t('views.ibmMq.tls.col.endpoints')}</span>
        <span>{t('views.ibmMq.tls.col.channel')}</span>
        <span className="hidden xl:block">{t('views.ibmMq.tls.col.version')}</span>
        <span className="hidden xl:block">{t('views.ibmMq.tls.col.cert')}</span>
        <span className="text-right">{t('views.ibmMq.tls.col.reason')}</span>
      </div>
    </div>
  );
}

function ChannelCell({ session: s }: { session: MqTlsSessionInfo }) {
  const { t } = useTranslation();
  if (s.channel !== null) return <span className="min-w-0 font-mono break-all"><CaptureText value={s.channel} /></span>;
  if (s.sni === null) return <span className="text-muted italic">{t('views.ibmMq.tls.noSni')}</span>;
  return (
    <span data-testid="truncatable" title={visibleText(s.sni)} className="min-w-0 truncate text-muted">
      <CaptureText value={s.sni} />
    </span>
  );
}

function SessionRow({ session: s, oneDay }: { session: MqTlsSessionInfo; oneDay: boolean }) {
  const { t } = useTranslation();
  const version = versionLabel(s.version ?? s.offered_version);
  const reason = t(`views.ibmMq.tls.reasons.${s.reason}`);
  return (
    <span className={`flex min-w-0 flex-col gap-1 ${ROW_GRID}`}>
      <Timestamp us={s.ts_us} withDate={!oneDay} className="hidden text-meta md:block" />
      <Pair client={s.client} server={s.server} port={s.server_port} />
      <ChannelCell session={s} />
      <span className="hidden min-w-0 flex-wrap items-center gap-1.5 text-meta xl:flex">
        {version !== null && <Badge className="font-mono">{version}</Badge>}
        {/* The whole JA4 is in the tooltip and in the detail (copyable there: no button inside the row's button). */}
        {s.ja4 !== null && (
          <span data-testid="truncatable" title={s.ja4} className="min-w-0 truncate font-mono text-muted">
            {shortJa4(s.ja4)}
          </span>
        )}
      </span>
      <span className="hidden min-w-0 flex-wrap items-center gap-1.5 text-meta xl:flex">
        {s.leaf_subject_cn !== null && (
          <span data-testid="truncatable" title={visibleText(s.leaf_subject_cn)} className="min-w-0 truncate">
            <CaptureText value={s.leaf_subject_cn} />
          </span>
        )}
        {s.cert_issues.length > 0 && <Badge tone="warning">{s.cert_issues.length}</Badge>}
      </span>
      {/* Narrow screens: start, version and reason. */}
      <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-meta text-muted md:hidden">
        <Timestamp us={s.ts_us} withDate={!oneDay} />
        {version !== null && <span className="font-mono">{version}</span>}
        <span>{reason}</span>
      </span>
      <span className="hidden text-right text-meta text-muted md:block">{reason}</span>
    </span>
  );
}

/** Detail of a session: the component of the TLS view, on the row's fields. */
function TlsDetail({ sessionId, session }: { sessionId: string; session: MqTlsSessionInfo }) {
  const [open, setOpen] = useState(true);
  if (!open) return null;
  return (
    <SessionDetail
      sessionId={sessionId}
      // Broker and queue manager sessions start with TLS: never upgraded by STARTTLS.
      item={{ ...session, flow_id: session.id, transport: 'tcp', starttls: null }}
      onClose={() => {
        setOpen(false);
      }}
    />
  );
}
