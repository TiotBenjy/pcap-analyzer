import { ArrowRight } from 'lucide-react';
import { type ReactNode, useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMqttTls } from '../../api/mqttQueries';
import type { MqttTlsSessionInfo } from '../../api/types/MqttTlsSessionInfo';
import { Badge } from '../../components/Badge';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { Endpoint } from '../../components/Endpoint';
import { ErrorState } from '../../components/ErrorState';
import { ExpandableList } from '../../components/ExpandableList';
import { SearchInput } from '../../components/SearchInput';
import { Timestamp } from '../../components/Timestamp';
import { formatCount, formatTimestamp } from '../../lib/format';
import { useDebounced } from '../../lib/useDebounced';
import { SessionDetail } from '../tls/SessionDetail';
import { CERT_ISSUE_KEYS, isCertIssue, versionLabel } from '../tls/tlsFormat';
import { ListLoading } from './ConnectionsTab';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/** Column layout of the session rows (wide screens), shared by the header and the rows. */
const ROW_GRID =
  'md:grid md:grid-cols-[4.5rem_minmax(0,1.2fr)_minmax(0,1fr)_6.5rem] md:items-start md:gap-3 ' +
  'xl:grid-cols-[8.5rem_minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,0.8fr)_6.5rem]';

/** JA4 shown in a row: its first two parts (the whole value in the detail and the tooltip). */
function shortJa4(ja4: string): string {
  return ja4.split('_').slice(0, 2).join('_');
}

/** TLS sessions to port 8883 or announcing MQTT by ALPN (docs/specs/mqtt.md, « Chiffré »); nothing is decrypted. */
export function TlsTab({ sessionId, enabled, oneDay }: { sessionId: string; enabled: boolean; oneDay: boolean }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const query = useMqttTls(sessionId, q === '' ? {} : { q }, enabled);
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
        message={t('views.mqtt.loadError')}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  else if (items.length === 0) body = <EmptyState title={t('views.mqtt.tls.noMatch')} />;
  else
    body = (
      <ExpandableList
        items={items}
        getKey={(s) => s.id}
        ariaLabel={t('views.mqtt.tls.label')}
        header={<RowHeader />}
        renderRow={(s) => <SessionRow session={s} oneDay={oneDay} />}
        renderDetail={(s) => <TlsDetail sessionId={sessionId} session={s} />}
        rowLabel={(s) =>
          t('views.mqtt.tls.rowLabel', {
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
      title={t('views.mqtt.tls.title')}
      flush
      {...(total === null ? {} : { actions: <span className="num text-meta text-muted">{formatCount(total)}</span> })}
      filters={
        <div className="flex min-w-0 flex-col gap-2">
          <p className="max-w-[80ch] text-meta text-muted">{t('views.mqtt.tls.note')}</p>
          <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
            <SearchInput value={search} onChange={setSearch} placeholder={t('views.mqtt.tls.search')} />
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
        <span>{t('views.mqtt.tls.col.start')}</span>
        <span>{t('views.mqtt.tls.col.endpoints')}</span>
        <span>{t('views.mqtt.tls.col.sni')}</span>
        <span className="hidden xl:block">{t('views.mqtt.tls.col.version')}</span>
        <span className="hidden xl:block">{t('views.mqtt.tls.col.cert')}</span>
        <span className="text-right">{t('views.mqtt.tls.col.reason')}</span>
      </div>
    </div>
  );
}

function SniCell({ session: s }: { session: MqttTlsSessionInfo }) {
  const { t } = useTranslation();
  const alpn = s.alpn ?? s.alpn_offered.find((a) => a === 'mqtt' || a === 'x-amzn-mqtt-ca') ?? null;
  return (
    <span className="flex min-w-0 flex-col">
      {s.sni === null ? (
        <span className="text-muted italic">{t('views.mqtt.tls.noSni')}</span>
      ) : (
        <span data-testid="truncatable" title={visibleText(s.sni)} className="min-w-0 truncate font-mono">
          <CaptureText value={s.sni} />
        </span>
      )}
      {alpn !== null && (
        <span data-testid="truncatable" title={visibleText(alpn)} className="min-w-0 truncate font-mono text-meta text-muted">
          <CaptureText value={alpn} />
        </span>
      )}
    </span>
  );
}

function SessionRow({ session: s, oneDay }: { session: MqttTlsSessionInfo; oneDay: boolean }) {
  const { t } = useTranslation();
  const version = versionLabel(s.version ?? s.offered_version);
  const reason = t(`views.mqtt.tls.reasons.${s.reason}`);
  return (
    <span className={`flex min-w-0 flex-col gap-1 ${ROW_GRID}`}>
      <Timestamp us={s.ts_us} withDate={!oneDay} className="hidden text-meta md:block" />
      <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta">
        <span className="min-w-0 max-w-full">
          <Endpoint endpoint={s.client} show="address" className="text-meta" />
        </span>
        <span className="flex min-w-0 items-center gap-1.5">
          <ArrowRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0 text-faint" />
          <span className="min-w-0 max-w-full">
            <Endpoint endpoint={s.server} port={s.server_port} show="address" className="text-meta" />
          </span>
        </span>
      </span>
      <SniCell session={s} />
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
        {s.cert_issues.filter(isCertIssue).map((issue) => (
          <Badge key={issue} tone="warning">
            {t(CERT_ISSUE_KEYS[issue])}
          </Badge>
        ))}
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
function TlsDetail({ sessionId, session }: { sessionId: string; session: MqttTlsSessionInfo }) {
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
