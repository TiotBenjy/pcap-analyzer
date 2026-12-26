import { getRouteApi } from '@tanstack/react-router';
import type { ColumnDef } from '@tanstack/react-table';
import { Cable, Globe2, ListTree, MapPinOff } from 'lucide-react';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useConnectionStats, useConnectionTop, useConversations } from '../../api/connectionQueries';
import {
  CONVERSATION_PROTOCOLS,
  CONVERSATION_SORTS,
  protocolName,
  TOP_SIZES,
  type ConversationSort,
  type TopSize,
} from '../../api/connections';
import type { AddressCategory } from '../../api/types/AddressCategory';
import { useSession } from '../../api/sessionQueries';
import type { ConnectionMatrix } from '../../api/types/ConnectionMatrix';
import type { ConversationInfo } from '../../api/types/ConversationInfo';
import type { CountrySide } from '../../api/types/CountrySide';
import { ADDRESS_CATEGORIES, ADDRESS_CATEGORY_ORDER, OTHER_COLOR } from '../../charts/palette';
import { AddressLegend } from '../../components/AddressLegend';
import { Badge } from '../../components/Badge';
import { BarList } from '../../components/BarList';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { DataTable } from '../../components/DataTable';
import { Endpoint } from '../../components/Endpoint';
import { EmptyState } from '../../components/EmptyState';
import { ErrorState } from '../../components/ErrorState';
import { Flag } from '../../components/Flag';
import { MultiSelect } from '../../components/MultiSelect';
import { PageHeader } from '../../components/PageHeader';
import { WholeFlowsNote } from '../../components/WholeFlowsNote';
import { SearchInput } from '../../components/SearchInput';
import { SegmentedControl } from '../../components/SegmentedControl';
import { Skeleton } from '../../components/Skeleton';
import { Toggle } from '../../components/Toggle';
import { formatBytes, formatCount, formatDuration, formatPercent, labelled } from '../../lib/format';
import { MD_QUERY, useMediaQuery } from '../../lib/useMediaQuery';
import { ChordDiagram, type ChordNodeView } from './ChordDiagram';
import { CountryMap, CountryTable } from './CountryMap';
import { FlowsDialog } from './FlowsDialog';
import { countryName } from '../../lib/countries';
import { MAX_LABEL_CHARS, rankedPairs } from './chordLayout';
import { truncateLabel } from '../../charts/text';
import { LoadMore } from './LoadMore';
import { isViewable } from './session';
import { SessionGate } from './SessionGate';
import { useDebounced } from '../../lib/useDebounced';
import { Timestamp } from '../../components/Timestamp';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

const route = getRouteApi('/sessions/$sessionId');

/** Countries listed next to each other card. */
const TOP_COUNTRIES = 5;
/** Pairs listed by the narrow layout. */
const TOP_PAIRS = 10;

/** Width of an element, followed with a ResizeObserver (0 before layout). */
function useElementWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (el === null) return;
    const ro = new ResizeObserver((entries) => {
      setWidth(Math.round(entries[0]?.contentRect.width ?? 0));
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
    };
  }, []);
  return [ref, width];
}

/** Connections: countries of the traffic, chord diagram of the top endpoints, conversations. */
export default function ConnectionsView() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const session = useSession(sessionId);
  const viewable = isViewable(session.data);
  // Shared with the country cards (same query): a session imported before the view has empty
  // tables created by its upgrade, shown as not analyzed rather than empty (ADR-013).
  const stats = useConnectionStats(sessionId, viewable);
  const analyzed = stats.data?.analyzed !== false;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('nav.items.connections')} subtitle={session.data?.name ?? t('views.connections.subtitle')} />
      <WholeFlowsNote />
      <SessionGate session={session}>
        {analyzed ? (
          <>
            <CountryCards sessionId={sessionId} enabled={viewable} />
            <ChordCard sessionId={sessionId} enabled={viewable} />
            <ConversationsCard sessionId={sessionId} enabled={viewable} />
          </>
        ) : (
          <Card>
            <EmptyState
              icon={Cable}
              title={t('views.connections.notAnalyzedTitle')}
              description={t('views.connections.notAnalyzedText')}
            />
          </Card>
        )}
      </SessionGate>
    </div>
  );
}

function CountryCards({ sessionId, enabled }: { sessionId: string; enabled: boolean }) {
  const { t } = useTranslation();
  const stats = useConnectionStats(sessionId, enabled);
  const sides = [
    { key: 'sources', title: t('views.connections.countries.sources'), hint: t('views.connections.countries.sourcesHint') },
    {
      key: 'destinations',
      title: t('views.connections.countries.destinations'),
      hint: t('views.connections.countries.destinationsHint'),
    },
  ] as const;
  return (
    <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
      {sides.map((s) => (
        <Card key={s.key} title={s.title}>
          <p className="-mt-1 mb-3 text-meta text-muted">{s.hint}</p>
          {stats.isError ? (
            <ErrorState
              error={stats.error}
              message={t('views.connections.countries.loadError')}
              onRetry={() => {
                void stats.refetch();
              }}
            />
          ) : stats.data === undefined ? (
            <Skeleton height={200} />
          ) : (
            <CountryList side={stats.data[s.key]} title={s.title} />
          )}
        </Card>
      ))}
    </div>
  );
}

function CountryList({ side, title }: { side: CountrySide; title: string }) {
  const { t, i18n } = useTranslation();
  const label = t('views.connections.countries.listLabel', { title });
  if (side.total_bytes === 0) return <EmptyState icon={Globe2} title={t('views.connections.countries.empty')} />;
  const top = side.countries.slice(0, TOP_COUNTRIES);
  const share = (bytes: number) => (side.total_bytes > 0 ? bytes / side.total_bytes : 0);
  const pct = (bytes: number) => formatPercent(share(bytes), 1, i18n.language);
  const groups = [
    { key: 'unknown', label: t('views.connections.countries.unknown'), group: side.unknown },
    { key: 'local', label: t('views.connections.countries.local'), group: side.local },
  ].filter((g) => g.group.bytes > 0);
  return (
    <div className="flex flex-col gap-3">
      {top.length > 0 && <CountryMap side={side} title={title} />}
      {top.length === 0 ? (
        <EmptyState
          icon={MapPinOff}
          title={t('views.connections.countries.noCountry')}
          description={t('views.connections.countries.noCountryHint')}
        />
      ) : (
        <BarList
          ariaLabel={label}
          items={top.map((c) => {
            const name = countryName(c.country, i18n.language);
            return {
              key: c.country,
              label: name,
              title: labelled(`${name} (${c.country})`, `${formatBytes(c.bytes)} (${pct(c.bytes)})`, i18n.language),
              lead: <Flag country={c.country} />,
              value: c.bytes,
              valueText: formatBytes(c.bytes),
              detail: t('views.connections.countries.hosts', { count: c.hosts }),
            };
          })}
        />
      )}
      {groups.length > 0 && (
        <dl className="flex flex-col gap-1 border-t border-line pt-2 text-meta">
          {groups.map((g) => (
            <div key={g.key} className="flex min-w-0 items-center justify-between gap-2">
              <dt className="min-w-0 truncate text-muted" data-testid="truncatable" title={visibleText(g.label)}>
                <CaptureText value={g.label} />
              </dt>
              <dd className="num shrink-0">
                {formatBytes(g.group.bytes)}{' '}
                <span className="text-muted">({t('views.connections.countries.hosts', { count: g.group.hosts })})</span>
              </dd>
            </div>
          ))}
        </dl>
      )}
      {top.length > 0 && <CountryTable side={side} title={title} />}
    </div>
  );
}

/** Display data of the matrix nodes: label, category color and tooltip detail. */
function useChordNodes(data: ConnectionMatrix | undefined): ChordNodeView[] {
  const { t } = useTranslation();
  return useMemo(
    () =>
      (data?.nodes ?? []).map((n) =>
        n.endpoint === null
          ? { label: t('views.connections.chord.other'), color: OTHER_COLOR, detail: t('common.other') }
          : {
              label: n.endpoint.names[0] ?? n.endpoint.ip,
              color: ADDRESS_CATEGORIES[n.endpoint.category].color,
              detail: t(`addressCategories.${n.endpoint.category}`),
            },
      ),
    [data, t],
  );
}

function ChordCard({ sessionId, enabled }: { sessionId: string; enabled: boolean }) {
  const { t } = useTranslation();
  const [n, setN] = useState<TopSize>(10);
  const [dns, setDns] = useState(true);
  const top = useConnectionTop(sessionId, n, !dns, enabled);
  const wide = useMediaQuery(MD_QUERY);
  const [ref, width] = useElementWidth<HTMLDivElement>();
  const data = top.data;
  const nodes = useChordNodes(data);

  let body;
  if (top.isError) {
    body = (
      <ErrorState
        error={top.error}
        message={t('views.connections.chord.loadError')}
        onRetry={() => {
          void top.refetch();
        }}
      />
    );
  } else if (data === undefined || !enabled) {
    body = <Skeleton height={320} />;
  } else if (data.nodes.length === 0) {
    body = <EmptyState icon={Cable} title={t('views.connections.chord.empty')} />;
  } else {
    const chart =
      wide && width > 0 ? (
        <ChordDiagram
          matrix={data.matrix}
          nodes={nodes}
          width={width}
          ariaLabel={t('views.connections.chord.chartLabel', { count: data.nodes.length })}
        />
      ) : null;
    body = chart ?? <PairList data={data} nodes={nodes} />;
  }

  return (
    <Card
      title={t('views.connections.chord.title')}
      actions={
        <>
          <SegmentedControl
            hideLabel
            label={t('views.connections.chord.top')}
            value={String(n)}
            options={TOP_SIZES.map((s) => ({ value: String(s), label: t('views.connections.chord.topOption', { n: s }) }))}
            onChange={(v) => {
              setN(Number(v) as TopSize);
            }}
          />
          <Toggle label={t('views.connections.chord.includeDns')} checked={dns} onChange={setDns} />
        </>
      }
    >
      <div className="flex flex-col gap-3">
        {data !== undefined && data.nodes.length > 0 && (
          <p className="text-meta text-muted">
            {t('views.connections.chord.summary', { count: data.conversations, bytes: formatBytes(data.total_bytes) })}
          </p>
        )}
        <div ref={ref} className="min-w-0">
          {body}
        </div>
        <AddressLegend />
      </div>
    </Card>
  );
}

/** Narrow layout of the matrix: pairs of endpoints ranked by bytes, with bars split by direction. */
function PairList({ data, nodes }: { data: ConnectionMatrix; nodes: readonly ChordNodeView[] }) {
  const { t } = useTranslation();
  const pairs = rankedPairs(data.matrix).slice(0, TOP_PAIRS);
  return (
    <BarList
      ariaLabel={t('views.connections.chord.listLabel')}
      items={pairs.map((p) => {
        const a = nodes[p.a];
        const b = nodes[p.b];
        const title = [
          t('views.connections.chord.aToB', { a: a?.label ?? '', b: b?.label ?? '', bytes: formatBytes(p.ab) }),
          ...(p.a === p.b ? [] : [t('views.connections.chord.aToB', { a: b?.label ?? '', b: a?.label ?? '', bytes: formatBytes(p.ba) })]),
        ].join('\n');
        return {
          key: `${p.a}-${p.b}`,
          label: `${truncateLabel(a?.label ?? '', MAX_LABEL_CHARS)} / ${truncateLabel(b?.label ?? '', MAX_LABEL_CHARS)}`,
          title,
          mono: true,
          value: p.ab + p.ba,
          valueText: formatBytes(p.ab + p.ba),
          segments: [
            { value: p.ab, color: a?.color ?? OTHER_COLOR },
            { value: p.ba, color: b?.color ?? OTHER_COLOR },
          ],
        };
      })}
    />
  );
}

const SELECT_CLASS = 'h-8 w-full min-w-0 rounded-md border border-line bg-surface px-2 text-body sm:w-auto sm:max-w-56';

function ConversationsCard({ sessionId, enabled }: { sessionId: string; enabled: boolean }) {
  const { t, i18n } = useTranslation();
  const protocolId = useId();
  const sortId = useId();
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [protocol, setProtocol] = useState('');
  const [categories, setCategories] = useState<ReadonlySet<AddressCategory>>(() => new Set(ADDRESS_CATEGORY_ORDER));
  const allCategories = categories.size === ADDRESS_CATEGORY_ORDER.length;
  const [sort, setSort] = useState<ConversationSort>('bytes');
  const filters = useDebounced(
    useMemo(
      () => ({
        from,
        to,
        ...(protocol === '' ? {} : { protocol }),
        ...(allCategories ? {} : { categories: ADDRESS_CATEGORY_ORDER.filter((c) => categories.has(c)) }),
        ...(sort === 'bytes' ? {} : { sort }),
      }),
      [from, to, protocol, allCategories, categories, sort],
    ),
  );
  const list = useConversations(sessionId, filters, enabled);
  const rows = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const total = list.data?.pages[0]?.total_estimate ?? null;
  const lang = i18n.language;
  const [selected, setSelected] = useState<ConversationInfo | null>(null);

  const columns = useMemo<ColumnDef<ConversationInfo>[]>(
    () => [
      {
        id: 'actions',
        meta: { card: 'action' },
        header: () => <span className="sr-only">{t('views.exportPcap.flows.title')}</span>,
        size: 60,
        enableResizing: false,
        cell: ({ row }) => {
          const c = row.original;
          const label = t('views.exportPcap.flows.actionLabel', { from: c.src.names[0] ?? c.src.ip, to: c.dst.names[0] ?? c.dst.ip });
          return (
            <Button
              variant="ghost"
              icon
              aria-label={label}
              title={label}
              onClick={() => {
                setSelected(c);
              }}
            >
              <ListTree aria-hidden size={16} strokeWidth={1.75} />
            </Button>
          );
        },
      },
      {
        id: 'from',
        meta: { card: 'title' },
        header: t('views.connections.table.from'),
        size: 200,
        cell: ({ row }) => <Endpoint endpoint={row.original.src} />,
      },
      {
        id: 'to',
        header: t('views.connections.table.to'),
        size: 200,
        cell: ({ row }) => <Endpoint endpoint={row.original.dst} />,
      },
      {
        id: 'bytes',
        header: t('views.connections.table.bytes'),
        size: 96,
        meta: { align: 'right' },
        cell: ({ row }) => <span className="num">{formatBytes(row.original.bytes_total, lang)}</span>,
      },
      {
        id: 'sent',
        header: () => <span title={t('views.connections.table.sentTitle')}>{t('views.connections.table.sent')}</span>,
        size: 96,
        meta: { align: 'right', card: 'hidden', label: t('views.connections.table.sent') },
        cell: ({ row }) => <span className="num text-muted">{formatBytes(row.original.bytes_fwd, lang)}</span>,
      },
      {
        id: 'received',
        header: () => <span title={t('views.connections.table.receivedTitle')}>{t('views.connections.table.received')}</span>,
        size: 96,
        meta: { align: 'right', card: 'hidden', label: t('views.connections.table.received') },
        cell: ({ row }) => <span className="num text-muted">{formatBytes(row.original.bytes_rev, lang)}</span>,
      },
      {
        id: 'packets',
        header: t('views.connections.table.packets'),
        size: 88,
        meta: { align: 'right' },
        cell: ({ row }) => <span className="num">{formatCount(row.original.packets_total)}</span>,
      },
      {
        id: 'flows',
        header: t('views.connections.table.flows'),
        size: 64,
        meta: { align: 'right' },
        cell: ({ row }) => <span className="num">{formatCount(row.original.flows)}</span>,
      },
      {
        id: 'protocols',
        header: t('views.connections.table.protocols'),
        size: 150,
        cell: ({ row }) => {
          // Labels of `classify.rs` by their display name (`ibm_mq` -> `IBM MQ`).
          const text = row.original.protocols.map(protocolName).join(', ');
          return (
            <span data-testid="truncatable" title={visibleText(text)} className="block truncate">
              <CaptureText value={text} />
            </span>
          );
        },
      },
      {
        id: 'duration',
        header: t('views.connections.table.duration'),
        size: 100,
        meta: { align: 'right' },
        cell: ({ row }) => <span className="num">{formatDuration(row.original.duration_us / 1e6, lang)}</span>,
      },
      {
        id: 'first',
        header: t('views.connections.table.first'),
        size: 160,
        cell: ({ row }) => <Timestamp us={row.original.first_ts_us} />,
      },
      {
        id: 'last',
        header: t('views.connections.table.last'),
        size: 160,
        cell: ({ row }) => <Timestamp us={row.original.last_ts_us} />,
      },
    ],
    [t, lang],
  );
  // The server sorts (the order selector): client-side sorting of a partial list would mislead.
  const unsorted = useMemo(() => columns.map((c) => ({ ...c, enableSorting: false })), [columns]);
  const filtered = from.trim() !== '' || to.trim() !== '' || protocol !== '' || !allCategories;
  const categoryOptions = ADDRESS_CATEGORY_ORDER.map((c) => ({ value: c, label: t(`addressCategories.${c}`) }));

  return (
    <Card
      title={
        <span className="inline-flex items-center gap-2">
          {t('views.connections.table.title')}
          {total !== null && <Badge>{formatCount(total)}</Badge>}
        </span>
      }
      actions={
        <>
          <label htmlFor={sortId} className="sr-only">
            {t('views.connections.table.sort')}
          </label>
          {/* An order, not a filter: at the right of the title (docs/UI_GUIDELINES.md). */}
          <select
            id={sortId}
            value={sort}
            onChange={(e) => {
              setSort(e.target.value as ConversationSort);
            }}
            className="h-8 min-w-0 rounded-md border border-line bg-surface px-2 text-body"
          >
            {CONVERSATION_SORTS.map((o) => (
              <option key={o} value={o}>
                {t(`views.connections.table.sorts.${o}`)}
              </option>
            ))}
          </select>
        </>
      }
      filters={
        <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput placeholder={t('views.connections.table.fromFilter')} value={from} onChange={setFrom} className="min-w-48 flex-1 basis-48 sm:max-w-56" />
          <SearchInput placeholder={t('views.connections.table.toFilter')} value={to} onChange={setTo} className="min-w-48 flex-1 basis-48 sm:max-w-56" />
          <label htmlFor={protocolId} className="sr-only">
            {t('views.connections.table.protocol')}
          </label>
          <select
            id={protocolId}
            value={protocol}
            onChange={(e) => {
              setProtocol(e.target.value);
            }}
            className={SELECT_CLASS}
          >
            <option value="">{t('views.connections.table.anyProtocol')}</option>
            {CONVERSATION_PROTOCOLS.map((p) => (
              <option key={p} value={p}>
                {protocolName(p)}
              </option>
            ))}
          </select>
          <MultiSelect
            label={t('views.connections.table.categories')}
            options={categoryOptions}
            selected={categories}
            onChange={setCategories}
            className="w-full sm:w-auto"
          />
        </div>
      }
      flush
    >
      {list.isError ? (
        <ErrorState
          error={list.error}
          message={t('views.connections.table.loadError')}
          onRetry={() => {
            void list.refetch();
          }}
        />
      ) : list.data === undefined ? (
        <div className="p-3 sm:p-4">
          <Skeleton height={240} />
        </div>
      ) : (
        <>
          <DataTable
            columns={unsorted}
            data={rows}
            getRowId={(r) => r.id}
            ariaLabel={t('views.connections.table.label')}
          cards
            emptyText={filtered ? t('views.connections.table.noMatch') : t('views.connections.table.empty')}
          />
          <LoadMore
            shown={rows.length}
            total={total}
            hasMore={list.hasNextPage}
            loading={list.isFetchingNextPage}
            onMore={() => {
              void list.fetchNextPage();
            }}
          />
        </>
      )}
      <FlowsDialog
        sessionId={sessionId}
        conversation={selected}
        onClose={() => {
          setSelected(null);
        }}
      />
    </Card>
  );
}
