import { ArrowRight } from 'lucide-react';
import { type ReactNode, useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { MqttSnMessageParams } from '../../../api/mqttSn';
import { useMqttSnMessages } from '../../../api/mqttSnQueries';
import type { MqttSnDir } from '../../../api/types/MqttSnDir';
import type { MqttSnMessageInfo } from '../../../api/types/MqttSnMessageInfo';
import { Badge } from '../../../components/Badge';
import { Button } from '../../../components/Button';
import { Card } from '../../../components/Card';
import { EmptyState } from '../../../components/EmptyState';
import { Endpoint } from '../../../components/Endpoint';
import { ErrorState } from '../../../components/ErrorState';
import { ExpandableList } from '../../../components/ExpandableList';
import { MiddleTruncate } from '../../../components/MiddleTruncate';
import { SearchInput } from '../../../components/SearchInput';
import { Timestamp } from '../../../components/Timestamp';
import { formatByteCount, formatCount, formatLatency, formatTimestamp } from '../../../lib/format';
import { useDebounced } from '../../../lib/useDebounced';
import { ClientId, ListLoading } from '../ConnectionsTab';
import { PayloadView, Select } from '../parts';
import { SnChips } from './chips';
import type { SnMessageFilters } from './filterState';
import { rcLabel, topicText } from './labels';

const ROW_GRID =
  'md:grid md:grid-cols-[4.5rem_minmax(0,0.8fr)_minmax(0,1.2fr)_8rem] md:items-start md:gap-3 ' +
  'xl:grid-cols-[7.5rem_minmax(0,0.8fr)_minmax(0,1.2fr)_9rem]';

const LIST_HEIGHT = 640;
const QOS_VALUES = ['all', '-1', '0', '1', '2'] as const;
type QosValue = (typeof QOS_VALUES)[number];

interface SectionProps {
  sessionId: string;
  enabled: boolean;
  oneDay: boolean;
  /** Section control of the sub-tab, shown in the header of the card (from `sm`). */
  control: ReactNode;
  /** The same control below `sm`, at the top of the filters. */
  narrowControl: ReactNode;
}

/** Messages: the stored PUBLISH, by time, with their payload. */
export function MessagesSection({
  sessionId,
  enabled,
  oneDay,
  control,
  narrowControl,
  filters,
  onFilters,
  onShowSession,
}: SectionProps & {
  filters: SnMessageFilters;
  onFilters: (f: SnMessageFilters) => void;
  onShowSession: (m: MqttSnMessageInfo) => void;
}) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [dir, setDir] = useState<MqttSnDir | 'all'>('all');
  const [qos, setQos] = useState<QosValue>('all');
  const params = useMemo<MqttSnMessageParams>(() => {
    const p: MqttSnMessageParams = {};
    if (q !== '') p.q = q;
    if (dir !== 'all') p.dir = dir;
    if (qos !== 'all') p.qos = Number(qos);
    const topic = filters.topic;
    if (topic !== null) {
      if (topic.topic !== undefined) p.topic = topic.topic;
      if (topic.topicType !== undefined) p.topicType = topic.topicType;
      if (topic.topicId !== undefined) p.topicId = topic.topicId;
    }
    if (filters.session !== null) p.session = filters.session.id;
    if (filters.client !== null) p.client = filters.client.key;
    if (filters.gateway !== null) p.gateway = filters.gateway;
    return p;
  }, [q, dir, qos, filters]);
  const query = useMqttSnMessages(sessionId, params, enabled);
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
        message={t('views.mqtt.sn.loadError')}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  else if (items.length === 0) body = <EmptyState title={t('views.mqtt.sn.messages.noMatch')} />;
  else
    body = (
      <ExpandableList
        items={items}
        getKey={(m) => m.id}
        ariaLabel={t('views.mqtt.sn.messages.label')}
        header={<RowHeader />}
        renderRow={(m) => <MessageRow message={m} oneDay={oneDay} />}
        renderDetail={(m) => <MessageDetail message={m} onShowSession={onShowSession} />}
        rowLabel={(m) => t('views.mqtt.sn.messages.rowLabel', { topic: topicText(t, m), time: formatTimestamp(m.ts_us, !oneDay) })}
        hasMore={query.hasNextPage}
        loadingMore={query.isFetchingNextPage}
        onLoadMore={loadMore}
        maxHeight={LIST_HEIGHT}
      />
    );

  return (
    <Card
      title={t('views.mqtt.sn.messages.title')}
      flush
      actions={
        <>
          {control}
          {total !== null && <span className="num text-meta text-muted">{formatCount(total)}</span>}
        </>
      }
      filters={
        <>
          {narrowControl}
          <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
            <SearchInput value={search} onChange={setSearch} placeholder={t('views.mqtt.sn.messages.search')} />
            <Select
              label={t('views.mqtt.sn.messages.dirLabel')}
              value={dir}
              options={(['all', 'client', 'gateway'] as const).map((v) => ({ value: v, label: t(`views.mqtt.sn.messages.dirs.${v}`) }))}
              onChange={setDir}
            />
            <Select
              label={t('views.mqtt.sn.messages.qosLabel')}
              value={qos}
              options={QOS_VALUES.map((v) => ({
                value: v,
                label: v === 'all' ? t('views.mqtt.sn.messages.qosAll') : t('views.mqtt.sn.msg.qos', { qos: v }),
              }))}
              onChange={setQos}
            />
          </div>
          <SnChips message={filters} onMessage={onFilters} />
        </>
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
        <span>{t('views.mqtt.sn.messages.col.time')}</span>
        <span>{t('views.mqtt.sn.messages.col.client')}</span>
        <span>{t('views.mqtt.sn.messages.col.topic')}</span>
        <span className="text-right">{t('views.mqtt.sn.messages.col.figures')}</span>
      </div>
    </div>
  );
}

function MessageRow({ message: m, oneDay }: { message: MqttSnMessageInfo; oneDay: boolean }) {
  const { t } = useTranslation();
  const text = topicText(t, m);
  const figures = `${m.qos === null ? '' : `${t('views.mqtt.sn.msg.qos', { qos: m.qos })}, `}${formatByteCount(m.payload?.len ?? m.size)}`;
  return (
    <span className={`flex min-w-0 flex-col gap-1 ${ROW_GRID}`}>
      <Timestamp us={m.ts_us} withDate={!oneDay} className="hidden text-meta md:block" />
      <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-meta">
        <span className="text-muted">{t(`views.mqtt.sn.msg.${m.dir}`)}</span>
        {m.peer?.client_id === null || m.peer === null ? (
          <span className="text-muted italic">{t('views.mqtt.sn.sessions.unknownId')}</span>
        ) : (
          <ClientId id={m.peer.client_id} />
        )}
      </span>
      <span className="flex min-w-0 flex-wrap items-center gap-1.5 text-meta">
        <span className={m.topic === null ? 'min-w-0 text-warning italic' : 'min-w-0 max-w-full font-mono'}>
          {m.topic === null ? text : <MiddleTruncate text={text} />}
        </span>
        {m.retain && <Badge>{t('views.mqtt.sn.msg.retain')}</Badge>}
        {m.dup && <Badge>{t('views.mqtt.sn.msg.dup')}</Badge>}
        {m.buffered && <Badge>{t('views.mqtt.sn.msg.buffered')}</Badge>}
      </span>
      <span className="flex min-w-0 flex-wrap items-center gap-x-2 text-meta text-muted md:hidden">
        <Timestamp us={m.ts_us} withDate={!oneDay} />
        <span className="num">{figures}</span>
      </span>
      <span className="num hidden text-right text-meta md:block">{figures}</span>
    </span>
  );
}

function MessageDetail({ message: m, onShowSession }: { message: MqttSnMessageInfo; onShowSession: (m: MqttSnMessageInfo) => void }) {
  const { t } = useTranslation();
  let ack: ReactNode = null;
  if (m.ack_state === 'acked')
    ack = (
      <span className="text-muted">
        {t('views.mqtt.sn.msg.ack', { ack: m.qos === 2 ? 'PUBCOMP' : 'PUBACK', delay: m.ack_delay_us === null ? '' : formatLatency(m.ack_delay_us) })}
      </span>
    );
  else if (m.ack_state === 'rejected' && m.ack_code !== null) ack = <span className="text-danger">{rcLabel(t, m.ack_code)}</span>;
  else if (m.ack_state === 'missing') ack = <span className="text-warning">{t('views.mqtt.sn.msg.missing')}</span>;
  else if (m.ack_state === 'received') ack = <span className="text-warning">{t('views.mqtt.sn.msg.received')}</span>;
  return (
    <div className="flex min-w-0 flex-col gap-2">
      {m.peer !== null && (
        <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta">
          <span className="min-w-0 max-w-full">
            <Endpoint endpoint={m.peer.client} show="address" className="text-meta" />
          </span>
          <ArrowRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0 text-faint" />
          <span className="min-w-0 max-w-full">
            <Endpoint endpoint={m.peer.gateway} port={m.peer.gateway_port} show="address" className="text-meta" />
          </span>
        </span>
      )}
      {m.payload !== null && <PayloadView payload={m.payload} />}
      {ack !== null && <p className="text-meta">{ack}</p>}
      <div>
        <Button
          variant="secondary"
          onClick={() => {
            onShowSession(m);
          }}
        >
          {t('views.mqtt.sn.messages.showSession')}
        </Button>
      </div>
    </div>
  );
}
