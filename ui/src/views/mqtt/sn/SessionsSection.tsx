import type { TFunction } from 'i18next';
import { ArrowRight, ChevronRight } from 'lucide-react';
import { type ReactNode, useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { MQTT_SN_ENDS, MQTT_SN_KINDS, MQTT_SN_RESULTS, type MqttSnResultFilter, type MqttSnSessionParams } from '../../../api/mqttSn';
import { useMqttSnSession, useMqttSnSessions, useMqttSnTranscript } from '../../../api/mqttSnQueries';
import type { MqttSnEnd } from '../../../api/types/MqttSnEnd';
import type { MqttSnKind } from '../../../api/types/MqttSnKind';
import type { MqttSnMessageInfo } from '../../../api/types/MqttSnMessageInfo';
import type { MqttSnSessionDetail } from '../../../api/types/MqttSnSessionDetail';
import type { MqttSnSessionInfo } from '../../../api/types/MqttSnSessionInfo';
import { Badge } from '../../../components/Badge';
import { Button } from '../../../components/Button';
import { Card } from '../../../components/Card';
import { CopyButton } from '../../../components/CopyButton';
import { EmptyState } from '../../../components/EmptyState';
import { Endpoint } from '../../../components/Endpoint';
import { ErrorState } from '../../../components/ErrorState';
import { ExpandableList } from '../../../components/ExpandableList';
import { SearchInput } from '../../../components/SearchInput';
import { Skeleton } from '../../../components/Skeleton';
import { Timestamp } from '../../../components/Timestamp';
import { WholeSessionHeader, WholeSessionValue } from '../../../components/WholeSession';
import { formatByteCount, formatCount, formatFixedDuration, formatLatency, formatNumber, formatTimestamp } from '../../../lib/format';
import { useDebounced } from '../../../lib/useDebounced';
import { ClientId, ListLoading } from '../ConnectionsTab';
import { Field, PayloadView, Select } from '../parts';
import { SnChips } from './chips';
import type { SnSessionFilters } from './filterState';
import { rcLabel, typeName } from './labels';
import { CaptureText } from '../../../components/CaptureText';
import { visibleText } from '../../../lib/visibleText';

/** Column layout of the session rows (wide screens), shared by the header and the rows. */
const ROW_GRID =
  'md:grid md:grid-cols-[4.5rem_minmax(0,1.1fr)_minmax(0,1fr)_9rem] md:items-start md:gap-3 ' +
  'xl:grid-cols-[7.5rem_minmax(14rem,0.9fr)_minmax(0,1.1fr)_9.5rem_5.5rem_5.5rem]';

type All<V> = V | 'all';

/** Height of the session list: room for a sleeping sensor unfolded. */
const LIST_HEIGHT = 820;
/** Messages of a transcript shown before « show all ». */
const FIRST_MESSAGES = 40;

interface SectionProps {
  sessionId: string;
  enabled: boolean;
  oneDay: boolean;
  ranged: boolean;
  /** Section control of the sub-tab, shown in the header of the card (from `sm`). */
  control: ReactNode;
  /** The same control below `sm`, at the top of the filters. */
  narrowControl: ReactNode;
}

/** Sessions: filters, list, and the detail of each session with its transcript. */
export function SessionsSection({
  sessionId,
  enabled,
  oneDay,
  ranged,
  control,
  narrowControl,
  filters,
  onFilters,
}: SectionProps & { filters: SnSessionFilters; onFilters: (f: SnSessionFilters) => void }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [kind, setKind] = useState<All<MqttSnKind>>('all');
  const [result, setResult] = useState<All<MqttSnResultFilter>>('all');
  const [end, setEnd] = useState<All<MqttSnEnd>>('all');
  const params = useMemo<MqttSnSessionParams>(() => {
    const p: MqttSnSessionParams = {};
    if (q !== '') p.q = q;
    if (kind !== 'all') p.kind = kind;
    if (result !== 'all') p.result = result;
    if (end !== 'all') p.end = end;
    if (filters.client !== null) p.client = filters.client.key;
    if (filters.gateway !== null) p.gateway = filters.gateway;
    if (filters.signal !== null) p.signal = filters.signal;
    if (filters.session !== null) p.session = filters.session.id;
    return p;
  }, [q, kind, result, end, filters]);
  const query = useMqttSnSessions(sessionId, params, enabled);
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
  else if (items.length === 0) body = <EmptyState title={t('views.mqtt.sn.sessions.noMatch')} />;
  else
    body = (
      <ExpandableList
        items={items}
        getKey={(s) => s.id}
        ariaLabel={t('views.mqtt.sn.sessions.label')}
        header={<RowHeader ranged={ranged} />}
        renderRow={(s) => <SessionRow session={s} oneDay={oneDay} ranged={ranged} />}
        renderDetail={(s) => <SessionDetail sessionId={sessionId} session={s} oneDay={oneDay} ranged={ranged} />}
        rowLabel={(s) =>
          t('views.mqtt.sn.sessions.rowLabel', {
            client: s.client.ip,
            gateway: s.gateway.ip,
            time: formatTimestamp(s.first_ts_us, !oneDay),
          })
        }
        hasMore={query.hasNextPage}
        loadingMore={query.isFetchingNextPage}
        onLoadMore={loadMore}
        maxHeight={LIST_HEIGHT}
      />
    );

  return (
    <Card
      title={t('views.mqtt.sn.sessions.title')}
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
            <SearchInput value={search} onChange={setSearch} placeholder={t('views.mqtt.sn.sessions.search')} />
            <Select
              label={t('views.mqtt.sn.sessions.kindLabel')}
              value={kind}
              options={(['all', ...MQTT_SN_KINDS] as const).map((v) => ({ value: v, label: t(`views.mqtt.sn.sessions.kinds.${v}`) }))}
              onChange={setKind}
            />
            <Select
              label={t('views.mqtt.sn.sessions.resultLabel')}
              value={result}
              options={(['all', ...MQTT_SN_RESULTS] as const).map((v) => ({ value: v, label: t(`views.mqtt.sn.sessions.results.${v}`) }))}
              onChange={setResult}
            />
            <Select
              label={t('views.mqtt.sn.sessions.endLabel')}
              value={end}
              options={(['all', ...MQTT_SN_ENDS] as const).map((v) => ({ value: v, label: t(`views.mqtt.sn.sessions.ends.${v}`) }))}
              onChange={setEnd}
            />
          </div>
          <SnChips session={filters} onSession={onFilters} />
        </>
      }
    >
      {body}
    </Card>
  );
}

function RowHeader({ ranged }: { ranged: boolean }) {
  const { t } = useTranslation();
  return (
    <div aria-hidden className="hidden border-b border-line py-2 pr-3 pl-9 text-meta font-medium text-muted md:block">
      <div className={ROW_GRID}>
        <span>{t('views.mqtt.sn.sessions.col.start')}</span>
        <span>{t('views.mqtt.sn.sessions.col.endpoints')}</span>
        <span>{t('views.mqtt.sn.sessions.col.client')}</span>
        <span className="text-right xl:hidden">
          <WholeSessionHeader label={t('views.mqtt.sn.sessions.col.figures')} ranged={ranged} />
        </span>
        <span className="hidden text-right xl:block">
          <WholeSessionHeader label={t('views.mqtt.sn.sessions.col.published')} ranged={ranged} />
        </span>
        <span className="hidden text-right xl:block">
          <WholeSessionHeader label={t('views.mqtt.sn.sessions.col.sleeps')} ranged={ranged} />
        </span>
        <span className="hidden text-right xl:block">
          <WholeSessionHeader label={t('views.mqtt.sn.sessions.col.duration')} ranged={ranged} />
        </span>
      </div>
    </div>
  );
}

/** Kind, result and end of a session. */
function StatusBadges({ session: s }: { session: MqttSnSessionInfo }) {
  const { t } = useTranslation();
  return (
    <>
      {s.kind === 'connectionless' && <Badge tone="warning">{t('views.mqtt.sn.sessions.badge.connectionless')}</Badge>}
      {s.kind === 'partial' && <Badge>{t('views.mqtt.sn.sessions.badge.partial')}</Badge>}
      {s.connack_code === 0 && <Badge tone="success">{t('views.mqtt.sn.sessions.badge.accepted')}</Badge>}
      {s.connack_code !== null && s.connack_code !== 0 && (
        <span className="min-w-0 text-meta break-words text-warning">{rcLabel(t, s.connack_code)}</span>
      )}
      <Badge>{t(`views.mqtt.sn.sessions.endBadge.${s.end}`)}</Badge>
    </>
  );
}

/** Client side of a session: address, and the wireless node behind a forwarder. */
function ClientEnd({ session: s }: { session: MqttSnSessionInfo }) {
  const { t } = useTranslation();
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta">
      <span className="min-w-0 max-w-full">
        <Endpoint endpoint={s.client} port={s.client_port} show="address" className="text-meta" />
      </span>
      {s.node_id !== null && (
        <>
          <Badge>{t('views.mqtt.sn.sessions.viaForwarder')}</Badge>
          <span data-testid="truncatable" title={visibleText(s.node_id)} className="max-w-[10rem] min-w-0 truncate font-mono text-muted">
            <CaptureText value={s.node_id} />
          </span>
        </>
      )}
      <span className="flex min-w-0 items-center gap-1.5">
        <ArrowRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0 text-faint" />
        <span className="min-w-0 max-w-full">
          <Endpoint endpoint={s.gateway} port={s.gateway_port} show="address" className="text-meta" />
        </span>
      </span>
    </span>
  );
}

function SessionRow({ session: s, oneDay, ranged }: { session: MqttSnSessionInfo; oneDay: boolean; ranged: boolean }) {
  const { t } = useTranslation();
  const published = sentReceived(t, s.publish_c2g, s.publish_g2c);
  const title = t('views.mqtt.sn.sessions.publishTitle', { sent: formatCount(s.publish_c2g), received: formatCount(s.publish_g2c) });
  const sleeps = t('views.mqtt.sn.sessions.sleepsValue', { count: s.sleeps });
  const duration = formatFixedDuration(Math.max(0, s.last_ts_us - s.first_ts_us) / 1e6);
  return (
    <span className={`flex min-w-0 flex-col gap-1 ${ROW_GRID}`}>
      <Timestamp us={s.first_ts_us} withDate={!oneDay} className="hidden text-meta md:block" />
      <ClientEnd session={s} />
      <span className="flex min-w-0 flex-wrap items-center gap-1.5">
        <ClientIdText id={s.client_id} />
        <StatusBadges session={s} />
      </span>
      <span className="flex min-w-0 flex-wrap items-center gap-x-2 text-meta text-muted md:hidden">
        <Timestamp us={s.first_ts_us} withDate={!oneDay} />
        <WholeSessionValue ranged={ranged} className="num" title={title}>
          {`${published}, ${sleeps}, ${duration}`}
        </WholeSessionValue>
      </span>
      <span className="hidden min-w-0 flex-col items-end text-meta md:flex xl:hidden" title={title}>
        <span className="num text-right">{published}</span>
        <span className="num text-right text-muted">{`${sleeps}, ${duration}`}</span>
      </span>
      <span className="num hidden text-right text-meta xl:block" title={title}>
        {published}
      </span>
      <span className="num hidden text-right text-meta xl:block">{formatCount(s.sleeps)}</span>
      <span className="num hidden text-right text-meta text-muted xl:block">{duration}</span>
    </span>
  );
}

/** `n sent, m received`, each agreed with its number. */
function sentReceived(t: TFunction, sent: number, received: number): string {
  return `${t('views.mqtt.sn.sessions.sentValue', { count: sent, value: formatCount(sent) })}, ${t('views.mqtt.sn.sessions.receivedValue', { count: received, value: formatCount(received) })}`;
}

/** Client identifier, « unknown » in italics for a session without CONNECT. */
function ClientIdText({ id }: { id: string | null }) {
  const { t } = useTranslation();
  if (id === null)
    return <span className="min-w-0 truncate text-muted italic">{t('views.mqtt.sn.sessions.unknownId')}</span>;
  return <ClientId id={id} />;
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-2">
      <h4 className="text-meta font-medium">{title}</h4>
      {children}
    </section>
  );
}

const DL = 'grid min-w-0 gap-3 [grid-template-columns:repeat(auto-fill,minmax(min(100%,11rem),1fr))]';

function SessionDetail({
  sessionId,
  session: s,
  oneDay,
  ranged,
}: {
  sessionId: string;
  session: MqttSnSessionInfo;
  oneDay: boolean;
  ranged: boolean;
}) {
  const { t } = useTranslation();
  const detail = useMqttSnSession(sessionId, s.id, true);
  if (detail.isPending) return <Skeleton height={160} />;
  if (detail.isError)
    return (
      <ErrorState
        error={detail.error}
        message={t('views.mqtt.sn.detail.loadError')}
        onRetry={() => {
          void detail.refetch();
        }}
      />
    );
  const d = detail.data;
  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="mqtt-sn-detail">
      <div className="grid min-w-0 gap-4 lg:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4">
          <ConnectionSection detail={d} oneDay={oneDay} />
          <WillSection detail={d} />
          <SleepSection detail={d} oneDay={oneDay} />
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <RegistrySection detail={d} />
          <SubscriptionsSection detail={d} oneDay={oneDay} />
          <TopicsSection detail={d} />
        </div>
      </div>
      <Transcript sessionId={sessionId} session={s} detail={d} ranged={ranged} />
    </div>
  );
}

function ConnectionSection({ detail: d, oneDay }: { detail: MqttSnSessionDetail; oneDay: boolean }) {
  const { t } = useTranslation();
  const s = d.session;
  const yesNo = (v: boolean | null) => (v === null ? '-' : v ? t('views.mqtt.sn.detail.yes') : t('views.mqtt.sn.detail.no'));
  return (
    <Section title={t('views.mqtt.sn.detail.connection')}>
      <dl className={DL}>
        <Field label={t('views.mqtt.sn.detail.clientId')}>
          {s.client_id === null ? (
            <span className="text-muted italic">{t('views.mqtt.sn.sessions.unknownId')}</span>
          ) : (
            <span className="flex min-w-0 items-center gap-1">
              <span className="min-w-0 font-mono break-all"><CaptureText value={s.client_id} /></span>
              <CopyButton value={s.client_id} name={t('views.mqtt.sn.detail.clientId')} />
            </span>
          )}
        </Field>
        <Field label={t('views.mqtt.sn.detail.cleanSession')}>{yesNo(s.clean_session)}</Field>
        <Field label={t('views.mqtt.sn.detail.keepAlive')}>
          {s.keep_alive === null ? '-' : t('views.mqtt.sn.detail.seconds', { count: s.keep_alive })}
        </Field>
        {s.node_id !== null && (
          <Field label={t('views.mqtt.sn.detail.forwarder')}>
            <Endpoint endpoint={s.client} port={s.client_port} show="address" className="text-meta" />
          </Field>
        )}
        {s.node_id !== null && (
          <Field label={t('views.mqtt.sn.detail.node')}>
            <span className="font-mono break-all"><CaptureText value={s.node_id} /></span>
          </Field>
        )}
        <Field label={t('views.mqtt.sn.detail.connack')}>
          {s.connack_code === null ? (
            <span className="text-muted">{t('views.mqtt.sn.detail.noConnack')}</span>
          ) : (
            <span className={s.connack_code === 0 ? '' : 'text-warning'}>
              {rcLabel(t, s.connack_code)}
              {d.connack_ts_us !== null && (
                <span className="text-muted">{` ${formatTimestamp(d.connack_ts_us, !oneDay)}`}</span>
              )}
            </span>
          )}
        </Field>
        <Field label={t('views.mqtt.sn.detail.traffic')}>
          <span className="num">{sentReceived(t, d.datagrams_c2g, d.datagrams_g2c)}</span>
        </Field>
      </dl>
    </Section>
  );
}

function WillSection({ detail: d }: { detail: MqttSnSessionDetail }) {
  const { t } = useTranslation();
  const w = d.will;
  return (
    <Section title={t('views.mqtt.sn.detail.will')}>
      {w === null ? (
        <p className="text-meta text-muted">{t('views.mqtt.sn.detail.noWill')}</p>
      ) : (
        <div className="flex min-w-0 flex-col gap-2">
          <dl className={DL}>
            <Field label={t('views.mqtt.sn.detail.willTopic')}>
              <span className="font-mono break-all"><CaptureText value={w.topic ?? '-'} /></span>
            </Field>
            <Field label={t('views.mqtt.sn.detail.willQos')}>{w.qos ?? '-'}</Field>
            <Field label={t('views.mqtt.sn.detail.willRetain')}>
              {w.retain === null ? '-' : w.retain ? t('views.mqtt.sn.detail.yes') : t('views.mqtt.sn.detail.no')}
            </Field>
          </dl>
          {w.payload !== null && <PayloadView payload={w.payload} />}
          {w.updates > 0 && <p className="text-meta text-muted">{t('views.mqtt.sn.detail.willUpdates', { count: w.updates })}</p>}
        </div>
      )}
    </Section>
  );
}

function SleepSection({ detail: d, oneDay }: { detail: MqttSnSessionDetail; oneDay: boolean }) {
  const { t } = useTranslation();
  const time = (us: number) => formatTimestamp(us, !oneDay);
  return (
    <Section title={t('views.mqtt.sn.detail.sleep')}>
      {d.cycles.length === 0 ? (
        <p className="text-meta text-muted">{t('views.mqtt.sn.detail.neverAsleep')}</p>
      ) : (
        <ul className="flex min-w-0 flex-col gap-0.5 text-meta" data-testid="mqtt-sn-cycles">
          {d.cycles.map((c, i) => (
            <li key={i} className="min-w-0 break-words">
              {c.wake_ts_us === null
                ? t('views.mqtt.sn.detail.cycleAsleep', { start: time(c.start_ts_us), duration: formatCount(c.duration_s) })
                : t('views.mqtt.sn.detail.cycle', {
                    start: time(c.start_ts_us),
                    duration: formatCount(c.duration_s),
                    wake: time(c.wake_ts_us),
                    count: c.delivered,
                  })}
            </li>
          ))}
        </ul>
      )}
      <p className="text-meta text-muted">
        {d.session.end === 'reconnect'
          ? t(`views.mqtt.sn.detail.stateReconnect.${d.session.last_state}`)
          : t(`views.mqtt.sn.detail.state.${d.session.last_state}`)}
      </p>
    </Section>
  );
}

function RegistrySection({ detail: d }: { detail: MqttSnSessionDetail }) {
  const { t } = useTranslation();
  if (d.registry.length === 0 && d.unknown_ids.length === 0)
    return (
      <Section title={t('views.mqtt.sn.detail.registry')}>
        <p className="text-meta text-muted">{t('views.mqtt.sn.detail.noRegistry')}</p>
      </Section>
    );
  return (
    <Section title={t('views.mqtt.sn.detail.registry')}>
      {d.registry.length > 0 && (
        <table className="w-full min-w-0 table-fixed text-meta" data-testid="mqtt-sn-registry">
          <thead className="text-muted">
            <tr>
              <th scope="col" className="w-12 py-1 pr-2 text-right font-medium">
                {t('views.mqtt.sn.detail.col.id')}
              </th>
              <th scope="col" className="py-1 pr-2 text-left font-medium">
                {t('views.mqtt.sn.detail.col.name')}
              </th>
              <th scope="col" className="w-[22%] py-1 pr-2 text-left font-medium">
                {t('views.mqtt.sn.detail.col.source')}
              </th>
              <th scope="col" className="hidden w-[22%] py-1 text-left font-medium sm:table-cell">
                {t('views.mqtt.sn.detail.col.result')}
              </th>
            </tr>
          </thead>
          <tbody>
            {d.registry.map((r, i) => (
              <tr key={i} className="border-t border-line align-top">
                <td className="num py-1 pr-2 text-right font-mono">{r.topic_id}</td>
                <td className="min-w-0 py-1 pr-2 font-mono break-all"><CaptureText value={r.topic} /></td>
                <td className="py-1 pr-2 break-words">
                  {r.source === 'client' || r.source === 'gateway' || r.source === 'suback' || r.source === 'inherited'
                    ? t(`views.mqtt.sn.detail.sources.${r.source}`)
                    : r.source}
                  {r.return_code !== null && r.return_code !== 0 && (
                    <span className="block text-warning sm:hidden">{rcLabel(t, r.return_code)}</span>
                  )}
                </td>
                <td className={`hidden py-1 break-words sm:table-cell ${r.return_code !== null && r.return_code !== 0 ? 'text-warning' : 'text-muted'}`}>
                  {r.return_code === null ? '' : rcLabel(t, r.return_code)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {d.unknown_ids.length > 0 && (
        <ul className="flex min-w-0 flex-col gap-0.5 text-meta text-warning">
          {d.unknown_ids.map((id) => (
            <li key={id}>{t('views.mqtt.sn.detail.unknownIds', { id })}</li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function SubscriptionsSection({ detail: d, oneDay }: { detail: MqttSnSessionDetail; oneDay: boolean }) {
  const { t } = useTranslation();
  return (
    <Section title={t('views.mqtt.sn.detail.subscriptions')}>
      {d.subscriptions.length === 0 ? (
        <p className="text-meta text-muted">{t('views.mqtt.sn.detail.noSubscription')}</p>
      ) : (
        <ul className="flex min-w-0 flex-col gap-1 text-meta">
          {d.subscriptions.map((s, i) => {
            const name =
              s.topic_type === 'predefined'
                ? t('views.mqtt.sn.detail.predefined', { id: s.topic_id ?? 0 })
                : s.topic_type === 'short'
                  ? t('views.mqtt.sn.detail.short', { name: s.filter ?? '' })
                  : (s.filter ?? '');
            const parts = [t('views.mqtt.sn.msg.qos', { qos: s.qos })];
            if (s.granted_qos !== null && s.return_code === 0) parts.push(t('views.mqtt.sn.detail.granted', { qos: s.granted_qos }));
            if (s.granted_topic_id !== null && s.topic_type === 'name') parts.push(t('views.mqtt.sn.detail.assigned', { id: s.granted_topic_id }));
            return (
              <li key={i} className="flex min-w-0 flex-wrap items-baseline gap-x-2">
                <span className={s.topic_type === 'name' ? 'min-w-0 font-mono break-all' : 'min-w-0 break-all'}><CaptureText value={name} /></span>
                <span className="text-muted">{parts.join(', ')}</span>
                {s.return_code !== null && s.return_code !== 0 && <span className="text-warning">{rcLabel(t, s.return_code)}</span>}
                {s.unsubscribed_ts_us !== null && (
                  <span className="text-muted">
                    {t('views.mqtt.sn.detail.unsubscribed', { time: formatTimestamp(s.unsubscribed_ts_us, !oneDay) })}
                  </span>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Section>
  );
}

function TopicsSection({ detail: d }: { detail: MqttSnSessionDetail }) {
  const { t } = useTranslation();
  if (d.topics.length === 0) return null;
  return (
    <Section title={t('views.mqtt.sn.detail.topics')}>
      <ul className="flex min-w-0 flex-col gap-1 text-meta">
        {d.topics.map((topic, i) => {
          const name =
            topic.topic_type === null
              ? t('views.mqtt.sn.detail.otherTopics')
              : topic.topic ??
                (topic.topic_type === 'predefined'
                  ? t('views.mqtt.sn.topics.predefined', { id: topic.topic_id ?? 0 })
                  : t('views.mqtt.sn.topics.unresolved', { id: topic.topic_id ?? 0 }));
          return (
            <li key={i} className="flex min-w-0 flex-wrap items-baseline gap-x-2">
              <span className={topic.topic === null ? 'text-muted italic' : 'min-w-0 font-mono break-all'}><CaptureText value={name} /></span>
              <span className="num text-muted">
                {`${formatCount(topic.messages)} ${topic.dir === 'client' ? t('views.mqtt.sn.detail.published') : t('views.mqtt.sn.detail.delivered')}, ${formatByteCount(topic.payload_bytes)}`}
              </span>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

/** Offset of a message from the start of the session (`+12.345 s`). */
function offset(t: TFunction, m: MqttSnMessageInfo, start: number): string {
  return t('views.mqtt.sn.msg.offset', { seconds: formatNumber(Math.max(0, m.ts_us - start) / 1e6, 3) });
}

/** The topic of a message with its id in grey, or « unknown topic » in amber. */
function TopicParts({ message: m }: { message: MqttSnMessageInfo }) {
  const { t } = useTranslation();
  if (m.topic_source === 'unresolved')
    return <span className="text-warning">{` ${t('views.mqtt.sn.msg.unknownTopic', { id: m.topic_id ?? 0 })}`}</span>;
  if (m.topic_type === 'predefined')
    return <span className="text-accent">{` ${t('views.mqtt.sn.msg.predefined', { id: m.topic_id ?? 0 })}`}</span>;
  if (m.topic === null) return null;
  const id =
    m.topic_type === 'short'
      ? t('views.mqtt.sn.msg.short')
      : m.topic_id !== null
        ? t('views.mqtt.sn.msg.topicId', { id: m.topic_id })
        : null;
  return (
    <>
      {' '}
      <span className="text-accent"><CaptureText value={m.topic} /></span>
      {id !== null && <span className="text-faint">{` ${id}`}</span>}
    </>
  );
}

/** Acknowledgement of a message and its delay, or its refusal. */
function AckText({ message: m }: { message: MqttSnMessageInfo }) {
  const { t } = useTranslation();
  const state = m.ack_state;
  if (state === null || state === 'none') return null;
  if (state === 'rejected' && m.ack_code !== null) return <span className="text-danger">{` ${rcLabel(t, m.ack_code)}`}</span>;
  if (state === 'missing') return <span className="text-warning">{` ${t('views.mqtt.sn.msg.missing')}`}</span>;
  if (state === 'received') return <span className="text-warning">{` ${t('views.mqtt.sn.msg.received')}`}</span>;
  const ack =
    m.msg_type === 'publish' ? (m.qos === 2 ? 'PUBCOMP' : 'PUBACK')
    : m.msg_type === 'register' ? 'REGACK'
    : m.msg_type === 'subscribe' ? 'SUBACK'
    : m.msg_type === 'unsubscribe' ? 'UNSUBACK'
    : m.msg_type === 'willtopicupd' ? 'WILLTOPICRESP'
    : 'WILLMSGRESP';
  return (
    <span className="text-muted">
      {` ${t('views.mqtt.sn.msg.ack', { ack, delay: m.ack_delay_us === null ? '' : formatLatency(m.ack_delay_us) })}`}
    </span>
  );
}

function MessageLine({ message: m, start }: { message: MqttSnMessageInfo; start: number }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const parts: string[] = [];
  if (m.qos !== null) parts.push(t('views.mqtt.sn.msg.qos', { qos: m.qos }));
  if (m.retain) parts.push(t('views.mqtt.sn.msg.retain'));
  if (m.dup) parts.push(t('views.mqtt.sn.msg.dup'));
  if (m.msg_id !== null && m.msg_id !== 0) parts.push(t('views.mqtt.sn.msg.msgId', { id: m.msg_id }));
  if (m.msg_type === 'disconnect' && m.duration !== null) parts.push(t('views.mqtt.sn.msg.sleep', { seconds: m.duration }));
  if (m.msg_type === 'connect' && m.duration !== null) parts.push(t('views.mqtt.sn.msg.keepAlive', { seconds: m.duration }));
  if (m.msg_type === 'pingreq' && m.client_id !== null) parts.push(t('views.mqtt.sn.msg.wake'));
  if (m.payload !== null) parts.push(formatByteCount(m.payload.len));
  else parts.push(formatByteCount(m.size));
  const line = (
    <>
      <span className="text-faint" title={formatTimestamp(m.ts_us)}>
        {offset(t, m, start)}
      </span>{' '}
      <span className="text-muted">{t(`views.mqtt.sn.msg.${m.dir}`)}</span>{' '}
      <span className={m.malformed ? 'font-semibold text-danger' : 'font-semibold'}>{typeName(t, m)}</span>
      {m.topic_type !== 'name' && <TopicParts message={m} />}
      {m.topic_type === 'name' && m.topic !== null && (
        <>
          {' '}
          <span className="text-accent"><CaptureText value={m.topic} /></span>
        </>
      )}
      {parts.length > 0 && <span className="text-muted">{` ${parts.join(', ')}`}</span>}
      {m.return_code !== null && (
        <span className={m.return_code === 0 ? 'text-muted' : 'text-danger'}>{` ${rcLabel(t, m.return_code)}`}</span>
      )}
      <AckText message={m} />
      {m.buffered && <span className="text-muted">{` ${t('views.mqtt.sn.msg.buffered')}`}</span>}
      {m.malformed && <span className="text-danger">{` ${t('views.mqtt.sn.msg.unreadable')}`}</span>}
    </>
  );
  if (m.payload === null || m.msg_type !== 'publish') return <div className="min-w-0 py-0.5 pl-5">{line}</div>;
  return (
    <div className="min-w-0 py-0.5">
      <button
        type="button"
        aria-expanded={open}
        aria-label={t('views.mqtt.sn.msg.expand', { seq: m.seq })}
        onClick={() => {
          setOpen(!open);
        }}
        className="flex w-full min-w-0 items-start gap-1 text-left hover:bg-subtle/50"
      >
        <ChevronRight aria-hidden size={14} strokeWidth={1.75} className={`mt-0.5 shrink-0 text-faint ${open ? 'rotate-90' : ''}`} />
        <span className="min-w-0">{line}</span>
      </button>
      {open && (
        <div className="flex min-w-0 flex-col gap-2 py-2 pl-5 font-sans">
          <PayloadView payload={m.payload} />
        </div>
      )}
    </div>
  );
}

function Transcript({
  sessionId,
  session: s,
  detail: d,
  ranged,
}: {
  sessionId: string;
  session: MqttSnSessionInfo;
  detail: MqttSnSessionDetail;
  ranged: boolean;
}) {
  const { t } = useTranslation();
  const messages = useMqttSnTranscript(sessionId, s.id, true);
  const [all, setAll] = useState(false);
  const loaded = messages.data?.pages.flatMap((p) => p.items) ?? [];
  const items = all ? loaded : loaded.slice(0, FIRST_MESSAGES);
  return (
    <Section title={t('views.mqtt.sn.detail.transcript')}>
      <span className="text-meta text-faint">{ranged ? t('views.mqtt.sn.detail.rangeNote') : t('views.mqtt.sn.detail.transcriptNote')}</span>
      {messages.isPending ? (
        <Skeleton height={120} />
      ) : messages.isError ? (
        <ErrorState
          error={messages.error}
          message={t('views.mqtt.sn.detail.loadError')}
          onRetry={() => {
            void messages.refetch();
          }}
        />
      ) : items.length === 0 ? (
        <p className="text-meta text-muted">{t('views.mqtt.sn.detail.noMessage')}</p>
      ) : (
        <div
          role="log"
          aria-label={t('views.mqtt.sn.detail.transcriptLabel')}
          data-testid="mqtt-sn-transcript"
          className="min-w-0 rounded-md border border-line bg-subtle p-2 font-mono text-meta leading-5 break-words whitespace-pre-wrap [overflow-wrap:anywhere]"
        >
          {items.map((m) => (
            <MessageLine key={m.id} message={m} start={s.first_ts_us} />
          ))}
        </div>
      )}
      {items.length < loaded.length && (
        <div>
          <Button
            variant="secondary"
            onClick={() => {
              setAll(true);
            }}
          >
            {t('views.mqtt.sn.detail.showAll', { count: messages.data?.pages[0]?.total_estimate ?? loaded.length })}
          </Button>
        </div>
      )}
      {all && messages.hasNextPage && (
        <div>
          <Button
            variant="secondary"
            disabled={messages.isFetchingNextPage}
            onClick={() => {
              void messages.fetchNextPage();
            }}
          >
            {t('views.mqtt.sn.detail.loadMore')}
          </Button>
        </div>
      )}
      {d.session.messages_truncated && <p className="text-meta text-warning">{t('views.mqtt.sn.detail.storedNote')}</p>}
      {d.session.malformed > 0 && <p className="text-meta text-danger">{t('views.mqtt.sn.detail.malformed')}</p>}
      {d.state_dropped > 0 && <p className="text-meta text-warning">{t('views.mqtt.sn.detail.stateDropped', { count: d.state_dropped })}</p>}
    </Section>
  );
}
