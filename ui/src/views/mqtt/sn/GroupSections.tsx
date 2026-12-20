import type { ColumnDef } from '@tanstack/react-table';
import type { TFunction } from 'i18next';
import { type ReactNode, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { MQTT_SN_TOPIC_KINDS, type MqttSnTopicKind, type MqttSnTopicParams } from '../../../api/mqttSn';
import { useMqttSnClients, useMqttSnDiscovery, useMqttSnGateways, useMqttSnTopics } from '../../../api/mqttSnQueries';
import type { MqttSnClientInfo } from '../../../api/types/MqttSnClientInfo';
import type { MqttSnDiscoveryInfo } from '../../../api/types/MqttSnDiscoveryInfo';
import type { MqttSnGatewayInfo } from '../../../api/types/MqttSnGatewayInfo';
import type { MqttSnTopicInfo } from '../../../api/types/MqttSnTopicInfo';
import { Badge } from '../../../components/Badge';
import { Button } from '../../../components/Button';
import { Card } from '../../../components/Card';
import { DataTable } from '../../../components/DataTable';
import { Endpoint } from '../../../components/Endpoint';
import { ErrorState } from '../../../components/ErrorState';
import { MiddleTruncate } from '../../../components/MiddleTruncate';
import { SearchInput } from '../../../components/SearchInput';
import { Skeleton } from '../../../components/Skeleton';
import { Timestamp } from '../../../components/Timestamp';
import { wholeSessionHeader } from '../../../components/wholeSessionHeader';
import { formatByteCount, formatCount } from '../../../lib/format';
import { useDebounced } from '../../../lib/useDebounced';
import { MD_QUERY, useMediaQuery } from '../../../lib/useMediaQuery';
import { ClientId } from '../ConnectionsTab';
import { hostPort } from '../filterState';
import { type ColumnSets, PagedTable } from '../GroupTabs';
import { Select } from '../parts';
import { topicText } from './labels';
import { CaptureText } from '../../../components/CaptureText';
import { visibleText } from '../../../lib/visibleText';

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

/** Rows shown without a scroll of their own (cards included). */
const SMALL_LIST = 12;
const MID_QUERY = '(min-width: 1280px)';
const WIDE_QUERY = '(min-width: 1536px)';

/** Columns by width: cards below 768 px show them all; a table shows what fits without scrolling. */
function useShownColumns(sets: ColumnSets): ReadonlySet<string> {
  const table = useMediaQuery(MD_QUERY);
  const mid = useMediaQuery(MID_QUERY);
  const wide = useMediaQuery(WIDE_QUERY);
  const ids = !table || wide ? sets.all : mid ? sets.mid : sets.narrow;
  return useMemo(() => new Set(ids), [ids]);
}

function actions(control: ReactNode, total: number | null | undefined): ReactNode {
  return (
    <>
      {control}
      {total !== null && total !== undefined && <span className="num text-meta text-muted">{formatCount(total)}</span>}
    </>
  );
}

const CLIENT_COLUMNS: ColumnSets = {
  narrow: ['client', 'addresses', 'sessions', 'published', 'received'],
  mid: ['client', 'addresses', 'gateways', 'sessions', 'sleeps', 'published', 'received', 'topics'],
  all: ['client', 'addresses', 'nodes', 'gateways', 'sessions', 'sleeps', 'published', 'received', 'topics', 'subscriptions', 'first', 'last'],
};

/** Clients: sessions grouped by client identifier (or address and node without identifier). */
export function ClientsSection({
  sessionId,
  enabled,
  oneDay,
  ranged,
  control,
  narrowControl,
  onSelect,
}: SectionProps & { onSelect: (c: MqttSnClientInfo) => void }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const query = useMqttSnClients(sessionId, q === '' ? {} : { q }, enabled);
  const shown = useShownColumns(CLIENT_COLUMNS);
  const columns = useMemo<ColumnDef<MqttSnClientInfo>[]>(() => {
    const counter = (label: string) => wholeSessionHeader(label, ranged);
    const num = (id: string, label: string, get: (c: MqttSnClientInfo) => number, size = 100): ColumnDef<MqttSnClientInfo> => ({
      id,
      meta: { align: 'right' },
      accessorFn: get,
      header: counter(label),
      size,
      cell: ({ row }) => <span className="num">{formatCount(get(row.original))}</span>,
    });
    const all: ColumnDef<MqttSnClientInfo>[] = [
      {
        id: 'client',
        meta: { card: 'title' },
        accessorFn: (c) => c.client_id ?? c.key,
        header: t('views.mqtt.sn.clients.col.client'),
        size: 200,
        cell: ({ row }) => (
          <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5">
            {row.original.client_id === null ? (
              <span className="text-muted italic">{t('views.mqtt.sn.sessions.unknownId')}</span>
            ) : (
              <ClientId id={row.original.client_id} className="max-w-full" />
            )}
            {row.original.signals.map((s) => (
              <Badge key={s} tone="warning" title={t(`views.mqtt.sn.signals.kind.${s}`)}>
                {t(`views.mqtt.sn.signals.kind.${s}`)}
              </Badge>
            ))}
          </span>
        ),
      },
      {
        id: 'addresses',
        accessorFn: (c) => c.addresses[0]?.ip ?? '',
        header: t('views.mqtt.sn.clients.col.addresses'),
        size: 170,
        cell: ({ row }) => {
          const c = row.original;
          const first = c.addresses[0];
          return (
            <span className="flex min-w-0 items-center gap-1.5">
              {first !== undefined && <Endpoint endpoint={first} show="address" />}
              {c.address_count > 1 && <span className="num text-muted">{t('views.mqtt.sn.clients.more', { count: c.address_count - 1 })}</span>}
            </span>
          );
        },
      },
      {
        id: 'nodes',
        accessorFn: (c) => c.nodes.join(' '),
        header: t('views.mqtt.sn.clients.col.nodes'),
        size: 150,
        cell: ({ row }) => {
          const nodes = row.original.nodes.join(', ');
          return (
            <span data-testid="truncatable" title={visibleText(nodes)} className="block min-w-0 truncate font-mono text-muted">
              <CaptureText value={nodes} />
            </span>
          );
        },
      },
      {
        id: 'gateways',
        accessorFn: (c) => c.gateways[0]?.ip ?? '',
        header: t('views.mqtt.sn.clients.col.gateways'),
        size: 170,
        cell: ({ row }) => {
          const c = row.original;
          const first = c.gateways[0];
          return (
            <span className="flex min-w-0 items-center gap-1.5">
              {first !== undefined && (
                <span data-testid="truncatable" title={visibleText(hostPort(first.ip, first.port))} className="min-w-0 truncate font-mono">
                  <CaptureText value={hostPort(first.ip, first.port)} />
                </span>
              )}
              {c.gateway_count > 1 && <span className="num text-muted">{t('views.mqtt.sn.clients.more', { count: c.gateway_count - 1 })}</span>}
            </span>
          );
        },
      },
      {
        id: 'sessions',
        meta: { align: 'right' },
        accessorFn: (c) => c.sessions,
        header: counter(t('views.mqtt.sn.clients.col.sessions')),
        size: 130,
        cell: ({ row }) => (
          <span className="num">
            {formatCount(row.original.sessions)}
            {row.original.rejected > 0 && (
              <span className="text-warning">{` (${t('views.mqtt.sn.clients.rejected', { count: row.original.rejected })})`}</span>
            )}
          </span>
        ),
      },
      num('sleeps', t('views.mqtt.sn.clients.col.sleeps'), (c) => c.sleeps, 90),
      num('published', t('views.mqtt.sn.clients.col.published'), (c) => c.publish_c2g),
      num('received', t('views.mqtt.sn.clients.col.received'), (c) => c.publish_g2c),
      num('topics', t('views.mqtt.sn.clients.col.topics'), (c) => c.topics_published, 90),
      num('subscriptions', t('views.mqtt.sn.clients.col.subscriptions'), (c) => c.subscriptions, 120),
      {
        id: 'first',
        accessorFn: (c) => c.first_ts_us,
        header: counter(t('views.mqtt.sn.clients.col.firstSeen')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.first_ts_us} withDate={!oneDay} />,
      },
      {
        id: 'last',
        accessorFn: (c) => c.last_ts_us,
        header: counter(t('views.mqtt.sn.clients.col.lastSeen')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.last_ts_us} withDate={!oneDay} />,
      },
    ];
    return all.filter((c) => c.id === undefined || shown.has(c.id));
  }, [t, oneDay, ranged, shown]);
  return (
    <Card
      title={t('views.mqtt.sn.clients.title')}
      flush
      actions={actions(control, query.data?.pages[0]?.total_estimate)}
      filters={
        <>
          {narrowControl}
        <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.mqtt.sn.clients.search')} />
        </div>
      </>
      }
    >
      <PagedTable query={query}>
        {(items) => (
          <DataTable
            columns={columns}
            data={items}
            getRowId={(c) => c.key}
            ariaLabel={t('views.mqtt.sn.clients.label')}
            cards
            maxHeight={560}
            emptyText={t('views.mqtt.sn.clients.noMatch')}
            onRowClick={onSelect}
          />
        )}
      </PagedTable>
    </Card>
  );
}

const GATEWAY_COLUMNS: ColumnSets = {
  narrow: ['gateway', 'gwIds', 'advertise', 'sessions', 'clients'],
  mid: ['gateway', 'gwIds', 'advertise', 'gwinfo', 'searchgw', 'sessions', 'clients', 'messages'],
  all: ['gateway', 'gwIds', 'advertise', 'gwinfo', 'searchgw', 'sessions', 'clients', 'forwarders', 'messages', 'first', 'last'],
};

/** Gateways: sessions and discovery grouped by gateway endpoint, then the discovery aggregates. */
export function GatewaysSection({
  sessionId,
  enabled,
  oneDay,
  ranged,
  control,
  narrowControl,
  onSelect,
}: SectionProps & { onSelect: (g: MqttSnGatewayInfo) => void }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const query = useMqttSnGateways(sessionId, q === '' ? {} : { q }, enabled);
  const shown = useShownColumns(GATEWAY_COLUMNS);
  const columns = useMemo<ColumnDef<MqttSnGatewayInfo>[]>(() => {
    const counter = (label: string) => wholeSessionHeader(label, ranged);
    const num = (id: string, label: string, get: (g: MqttSnGatewayInfo) => number, size = 100): ColumnDef<MqttSnGatewayInfo> => ({
      id,
      meta: { align: 'right' },
      accessorFn: get,
      header: counter(label),
      size,
      cell: ({ row }) => <span className="num">{formatCount(get(row.original))}</span>,
    });
    const all: ColumnDef<MqttSnGatewayInfo>[] = [
      {
        id: 'gateway',
        meta: { card: 'title' },
        accessorFn: (g) => g.gateway.ip,
        header: t('views.mqtt.sn.gateways.col.gateway'),
        size: 240,
        cell: ({ row }) => {
          const g = row.original;
          return (
            <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5">
              <span className="min-w-0 max-w-full">
                <Endpoint endpoint={g.gateway} port={g.port} show="address" />
              </span>
              {g.public && <Badge tone="warning">{t('views.mqtt.sn.gateways.badge.public')}</Badge>}
              {g.exposed && <Badge tone="warning">{t('views.mqtt.sn.gateways.badge.exposed')}</Badge>}
              {g.id_conflict && <Badge tone="warning">{t('views.mqtt.sn.gateways.badge.conflict')}</Badge>}
              {g.mqtt_client && <Badge>{t('views.mqtt.sn.gateways.mqttClient')}</Badge>}
            </span>
          );
        },
      },
      {
        id: 'gwIds',
        accessorFn: (g) => g.gw_ids.join(' '),
        header: t('views.mqtt.sn.gateways.col.gwIds'),
        size: 110,
        cell: ({ row }) =>
          row.original.gw_ids.length === 0 ? (
            <span className="text-muted">-</span>
          ) : (
            <span className="flex min-w-0 flex-wrap gap-1">
              {row.original.gw_ids.map((id) => (
                <Badge key={id} className="font-mono">
                  {id}
                </Badge>
              ))}
            </span>
          ),
      },
      {
        id: 'advertise',
        meta: { align: 'right' },
        accessorFn: (g) => g.advertise,
        header: counter(t('views.mqtt.sn.gateways.col.advertise')),
        size: 150,
        cell: ({ row }) => {
          const g = row.original;
          return (
            <span className="num">
              {g.advertise_duration === null
                ? formatCount(g.advertise)
                : t('views.mqtt.sn.gateways.advertiseValue', { count: formatCount(g.advertise), seconds: formatCount(g.advertise_duration) })}
            </span>
          );
        },
      },
      num('gwinfo', t('views.mqtt.sn.gateways.col.gwinfo'), (g) => g.gwinfo, 90),
      num('searchgw', t('views.mqtt.sn.gateways.col.searchgw'), (g) => g.searchgw, 100),
      num('sessions', t('views.mqtt.sn.gateways.col.sessions'), (g) => g.sessions, 90),
      num('clients', t('views.mqtt.sn.gateways.col.clients'), (g) => g.clients, 90),
      num('forwarders', t('views.mqtt.sn.gateways.col.forwarders'), (g) => g.forwarders, 100),
      num('messages', t('views.mqtt.sn.gateways.col.messages'), (g) => g.messages, 100),
      {
        id: 'first',
        accessorFn: (g) => g.first_ts_us,
        header: counter(t('views.mqtt.sn.gateways.col.firstSeen')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.first_ts_us} withDate={!oneDay} />,
      },
      {
        id: 'last',
        accessorFn: (g) => g.last_ts_us,
        header: counter(t('views.mqtt.sn.gateways.col.lastSeen')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.last_ts_us} withDate={!oneDay} />,
      },
    ];
    return all.filter((c) => c.id === undefined || shown.has(c.id));
  }, [t, oneDay, ranged, shown]);
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <Card
        title={t('views.mqtt.sn.gateways.title')}
        flush
        actions={actions(control, query.data?.pages[0]?.total_estimate)}
        filters={
          <>
            {narrowControl}
          <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
            <SearchInput value={search} onChange={setSearch} placeholder={t('views.mqtt.sn.gateways.search')} />
          </div>
        </>
        }
      >
        <PagedTable query={query}>
          {(items) => (
            <DataTable
              columns={columns}
              data={items}
              getRowId={(g) => hostPort(g.gateway.ip, g.port)}
              ariaLabel={t('views.mqtt.sn.gateways.label')}
              cards
              // A few gateways: the whole table, without a scroll of its own.
              maxHeight={items.length <= SMALL_LIST ? SMALL_LIST * 120 : 560}
              emptyText={t('views.mqtt.sn.gateways.noMatch')}
              onRowClick={onSelect}
            />
          )}
        </PagedTable>
      </Card>
      <Discovery sessionId={sessionId} enabled={enabled} oneDay={oneDay} />
    </div>
  );
}

/** `ip:port`, `[ipv6]:port` or an address alone, as written by the API; `null` when unreadable. */
function parseAddress(text: string): { ip: string; port: number | null } | null {
  const v6 = /^\[([0-9a-fA-F:.]+)\]:(\d+)$/.exec(text);
  if (v6 !== null) return { ip: v6[1] ?? '', port: Number(v6[2]) };
  const v4 = /^(\d+\.\d+\.\d+\.\d+)(?::(\d+))?$/.exec(text);
  if (v4 !== null) return { ip: v4[1] ?? '', port: v4[2] === undefined ? null : Number(v4[2]) };
  return text.includes(':') && /^[0-9a-fA-F:]+$/.test(text) ? { ip: text, port: null } : null;
}

function DiscoveryLine({ item: d, oneDay }: { item: MqttSnDiscoveryInfo; oneDay: boolean }) {
  const { t } = useTranslation();
  const announced = d.gw_add === null ? null : (parseAddress(d.gw_add) ?? d.gw_add);
  const parts: string[] = [];
  if (d.gw_id !== null) parts.push(t('views.mqtt.sn.signals.gwId', { id: d.gw_id }));
  if (d.duration !== null) parts.push(t('views.mqtt.sn.discovery.duration', { seconds: formatCount(d.duration) }));
  if (d.radius !== null) parts.push(t('views.mqtt.sn.discovery.radius', { radius: d.radius }));
  parts.push(t('views.mqtt.sn.discovery.count', { count: d.messages }));
  return (
    <li className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 border-b border-line py-1.5 text-meta last:border-b-0">
      <Timestamp us={d.first_ts_us} withDate={!oneDay} className="text-muted" />
      <span className="font-medium">{d.msg_type.toUpperCase()}</span>
      <span className="min-w-0 max-w-full">
        <Endpoint endpoint={d.src} port={d.src_port} show="address" className="text-meta" />
      </span>
      {d.broadcast ? (
        <span className="text-muted">{t('views.mqtt.sn.discovery.broadcast')}</span>
      ) : (
        <span className="min-w-0 max-w-full">
          <Endpoint endpoint={d.dst_ip} port={d.dst_port} show="address" className="text-meta" />
        </span>
      )}
      {announced !== null && (
        <span className="flex min-w-0 max-w-full items-center gap-1 text-muted">
          {t('views.mqtt.sn.discovery.announces')}
          {typeof announced === 'string' ? (
            <span className="min-w-0 font-mono break-all"><CaptureText value={announced} /></span>
          ) : (
            <Endpoint endpoint={announced.ip} port={announced.port} show="address" className="text-meta" />
          )}
        </span>
      )}
      <span className="min-w-0 break-words text-muted">{parts.join(', ')}</span>
    </li>
  );
}

/** Folded list of the discovery aggregates (ADVERTISE, SEARCHGW, GWINFO), 50 rows per page. */
function Discovery({ sessionId, enabled, oneDay }: { sessionId: string; enabled: boolean; oneDay: boolean }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const query = useMqttSnDiscovery(sessionId, null, enabled);
  const total = query.data?.pages[0]?.total_estimate ?? 0;
  const items = query.data?.pages.flatMap((p) => p.items) ?? [];
  let body: ReactNode = null;
  if (open) {
    if (query.isError)
      body = (
        <ErrorState
          error={query.error}
          message={t('views.mqtt.sn.loadError')}
          onRetry={() => {
            void query.refetch();
          }}
        />
      );
    else if (query.data === undefined) body = <Skeleton height={80} />;
    else if (items.length === 0) body = <p className="text-meta text-muted">{t('views.mqtt.sn.discovery.empty')}</p>;
    else
      body = (
        <>
          <ul aria-label={t('views.mqtt.sn.discovery.label')} className="flex min-w-0 flex-col" data-testid="mqtt-sn-discovery">
            {items.map((d) => (
              <DiscoveryLine key={`${d.flow_id}-${d.msg_type}-${d.gw_id ?? ''}`} item={d} oneDay={oneDay} />
            ))}
          </ul>
          {query.hasNextPage && (
            <div>
              <Button
                variant="secondary"
                disabled={query.isFetchingNextPage}
                onClick={() => {
                  void query.fetchNextPage();
                }}
              >
                {t('views.mqtt.sn.detail.loadMore')}
              </Button>
            </div>
          )}
        </>
      );
  }
  return (
    <Card title={t('views.mqtt.sn.discovery.title')}>
      <div className="flex min-w-0 flex-col gap-2">
        <div>
          <Button
            variant="secondary"
            data-testid="mqtt-sn-discovery-toggle"
            aria-expanded={open}
            onClick={() => {
              setOpen(!open);
            }}
          >
            {open ? t('views.mqtt.sn.discovery.hide') : t('views.mqtt.sn.discovery.show', { count: total })}
          </Button>
        </div>
        {body}
      </div>
    </Card>
  );
}

const TOPIC_COLUMNS: ColumnSets = {
  narrow: ['topic', 'type', 'c2g', 'g2c', 'sessions'],
  mid: ['topic', 'type', 'c2g', 'g2c', 'sessions', 'clients', 'bytes'],
  all: ['topic', 'type', 'c2g', 'g2c', 'qosM1', 'sessions', 'clients', 'bytes', 'last'],
};

type All<V> = V | 'all';

/** Badge of the type of a topic row. */
function typeBadge(t: TFunction, topic: MqttSnTopicInfo): string {
  if (topic.topic_type === 'normal') return topic.topic === null ? t('views.mqtt.sn.topics.badge.unresolved') : t('views.mqtt.sn.topics.badge.normal');
  return t(`views.mqtt.sn.topics.badge.${topic.topic_type}`);
}

/** Topics: flat list of names (registered and short), predefined ids and unresolved ids. */
export function TopicsSection({
  sessionId,
  enabled,
  oneDay,
  ranged,
  control,
  narrowControl,
  onSelect,
  onShowInMqtt,
}: SectionProps & { onSelect: (topic: MqttSnTopicInfo) => void; onShowInMqtt: (topic: string) => void }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [kind, setKind] = useState<All<MqttSnTopicKind>>('all');
  const params = useMemo<MqttSnTopicParams>(() => {
    const p: MqttSnTopicParams = {};
    if (q !== '') p.q = q;
    if (kind !== 'all') p.type = kind;
    return p;
  }, [q, kind]);
  const query = useMqttSnTopics(sessionId, params, enabled);
  const shown = useShownColumns(TOPIC_COLUMNS);
  const columns = useMemo<ColumnDef<MqttSnTopicInfo>[]>(() => {
    const counter = (label: string) => wholeSessionHeader(label, ranged);
    const num = (id: string, label: string, get: (x: MqttSnTopicInfo) => number, size = 100): ColumnDef<MqttSnTopicInfo> => ({
      id,
      meta: { align: 'right' },
      accessorFn: get,
      header: counter(label),
      size,
      cell: ({ row }) => <span className="num">{formatCount(get(row.original))}</span>,
    });
    const all: ColumnDef<MqttSnTopicInfo>[] = [
      {
        id: 'topic',
        meta: { card: 'title' },
        accessorFn: (x) => topicText(t, x),
        header: t('views.mqtt.sn.topics.col.topic'),
        size: 280,
        cell: ({ row }) => {
          const x = row.original;
          const text = topicText(t, x);
          return (
            <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className={x.topic === null ? 'min-w-0 text-muted italic' : 'min-w-0 max-w-full font-mono'}>
                {x.topic === null ? text : <MiddleTruncate text={text} />}
              </span>
              {x.in_mqtt_tree && x.topic !== null && (
                <button
                  type="button"
                  className="text-meta text-accent hover:underline"
                  onClick={(e) => {
                    e.stopPropagation();
                    onShowInMqtt(x.topic ?? '');
                  }}
                >
                  {t('views.mqtt.sn.topics.inMqtt')}
                </button>
              )}
            </span>
          );
        },
      },
      {
        id: 'type',
        accessorFn: (x) => x.topic_type,
        header: t('views.mqtt.sn.topics.col.type'),
        size: 120,
        cell: ({ row }) => <Badge>{typeBadge(t, row.original)}</Badge>,
      },
      num('c2g', t('views.mqtt.sn.topics.col.c2g'), (x) => x.messages_c2g, 110),
      num('g2c', t('views.mqtt.sn.topics.col.g2c'), (x) => x.messages_g2c, 120),
      num('qosM1', t('views.mqtt.sn.topics.col.qosM1'), (x) => x.qos_m1, 80),
      num('sessions', t('views.mqtt.sn.topics.col.sessions'), (x) => x.sessions, 90),
      num('clients', t('views.mqtt.sn.topics.col.clients'), (x) => x.clients, 80),
      {
        id: 'bytes',
        meta: { align: 'right' },
        accessorFn: (x) => x.payload_bytes,
        header: counter(t('views.mqtt.sn.topics.col.bytes')),
        size: 100,
        cell: ({ row }) => <span className="num">{formatByteCount(row.original.payload_bytes)}</span>,
      },
      {
        id: 'last',
        accessorFn: (x) => x.last_ts_us,
        header: counter(t('views.mqtt.sn.topics.col.lastSeen')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.last_ts_us} withDate={!oneDay} />,
      },
    ];
    return all.filter((c) => c.id === undefined || shown.has(c.id));
  }, [t, oneDay, ranged, shown, onShowInMqtt]);
  return (
    <Card
      title={t('views.mqtt.sn.topics.title')}
      flush
      actions={actions(control, query.data?.pages[0]?.total_estimate)}
      filters={
        <>
          {narrowControl}
        <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.mqtt.sn.topics.search')} />
          <Select
            label={t('views.mqtt.sn.topics.typeLabel')}
            value={kind}
            options={(['all', ...MQTT_SN_TOPIC_KINDS] as const).map((v) => ({ value: v, label: t(`views.mqtt.sn.topics.types.${v}`) }))}
            onChange={setKind}
          />
        </div>
      </>
      }
    >
      <PagedTable query={query}>
        {(items) => (
          <DataTable
            columns={columns}
            data={items}
            getRowId={(x) => `${x.topic_type}:${x.topic ?? ''}:${x.topic_id ?? ''}`}
            ariaLabel={t('views.mqtt.sn.topics.label')}
            cards
            maxHeight={560}
            emptyText={t('views.mqtt.sn.topics.noMatch')}
            onRowClick={onSelect}
          />
        )}
      </PagedTable>
    </Card>
  );
}
