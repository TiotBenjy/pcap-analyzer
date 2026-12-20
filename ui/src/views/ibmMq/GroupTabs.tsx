import type { ColumnDef } from '@tanstack/react-table';
import { type ReactNode, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useIbmMqQueueManagers, useIbmMqQueues } from '../../api/ibmMqQueries';
import type { MqQueueInfo } from '../../api/types/MqQueueInfo';
import type { MqQueueManagerInfo } from '../../api/types/MqQueueManagerInfo';
import type { Page } from '../../api/types/Page';
import { Badge } from '../../components/Badge';
import { Card } from '../../components/Card';
import { DataTable } from '../../components/DataTable';
import { Endpoint } from '../../components/Endpoint';
import { ErrorState } from '../../components/ErrorState';
import { MiddleTruncate } from '../../components/MiddleTruncate';
import { SearchInput } from '../../components/SearchInput';
import { Skeleton } from '../../components/Skeleton';
import { Timestamp } from '../../components/Timestamp';
import { wholeSessionHeader } from '../../components/wholeSessionHeader';
import { formatByteCount, formatCount } from '../../lib/format';
import { useDebounced } from '../../lib/useDebounced';
import { MD_QUERY, useMediaQuery } from '../../lib/useMediaQuery';
import { LoadMore } from '../connections/LoadMore';
import { objectTypeLabel } from './labels';
import { Select } from './parts';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

interface ListQuery<T> {
  data: { pages: Page<T>[] } | undefined;
  isError: boolean;
  error: unknown;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  fetchNextPage: () => Promise<unknown>;
  refetch: () => Promise<unknown>;
}

/** Body of a keyset table: loading, error, rows and the "load more" footer. */
function PagedTable<T>({ query, children }: { query: ListQuery<T>; children: (items: T[]) => ReactNode }) {
  const { t } = useTranslation();
  if (query.isError)
    return (
      <ErrorState
        error={query.error}
        message={t('views.ibmMq.loadError')}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  if (query.data === undefined)
    return (
      <div className="p-3 sm:p-4">
        <Skeleton height={160} />
      </div>
    );
  const items = query.data.pages.flatMap((p) => p.items);
  return (
    <>
      {children(items)}
      <LoadMore
        shown={items.length}
        total={query.data.pages[0]?.total_estimate ?? null}
        hasMore={query.hasNextPage}
        loading={query.isFetchingNextPage}
        onMore={() => {
          void query.fetchNextPage();
        }}
      />
    </>
  );
}

/** Columns by width: cards below 768 px show them all; a table shows what fits without scrolling. */
interface ColumnSets {
  narrow: readonly string[];
  mid: readonly string[];
  all: readonly string[];
}

const QMGR_COLUMNS: ColumnSets = {
  narrow: ['qmgr', 'endpoint', 'connections', 'rejected', 'messages'],
  mid: ['qmgr', 'endpoint', 'channels', 'connections', 'rejected', 'messages'],
  all: ['qmgr', 'endpoint', 'versions', 'channels', 'clients', 'connections', 'rejected', 'messages', 'first', 'last'],
};

const QUEUE_COLUMNS: ColumnSets = {
  narrow: ['queue', 'qmgr', 'puts', 'gets', 'bytes'],
  mid: ['queue', 'qmgr', 'type', 'puts', 'gets', 'bytes', 'last'],
  all: ['queue', 'qmgr', 'type', 'applications', 'puts', 'gets', 'bytes', 'formats', 'last'],
};

const MID_QUERY = '(min-width: 1280px)';
const WIDE_QUERY = '(min-width: 1536px)';

function useShownColumns(sets: ColumnSets): ReadonlySet<string> {
  const table = useMediaQuery(MD_QUERY);
  const mid = useMediaQuery(MID_QUERY);
  const wide = useMediaQuery(WIDE_QUERY);
  const ids = !table || wide ? sets.all : mid ? sets.mid : sets.narrow;
  return useMemo(() => new Set(ids), [ids]);
}

/** A list cut to its first names, the others counted. */
function Names({ names, total, max }: { names: readonly string[]; total: number; max: number }) {
  const { t } = useTranslation();
  const shown = names.slice(0, max);
  const text = shown.join(', ');
  return (
    <span className="flex min-w-0 items-center gap-1.5">
      <span data-testid="truncatable" title={visibleText(names.join(', '))} className="block min-w-0 truncate font-mono">
        <CaptureText value={text} />
      </span>
      {total > shown.length && (
        <span className="num shrink-0 text-muted">{t('views.ibmMq.queueManagers.more', { count: total - shown.length })}</span>
      )}
    </span>
  );
}

interface TabProps {
  sessionId: string;
  enabled: boolean;
  oneDay: boolean;
  ranged: boolean;
}

/** Queue managers: connections grouped by address, port and name. */
export function QueueManagersTab({
  sessionId,
  enabled,
  oneDay,
  ranged,
  onSelect,
}: TabProps & { onSelect: (q: MqQueueManagerInfo) => void }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const query = useIbmMqQueueManagers(sessionId, q === '' ? {} : { q }, enabled);
  const shown = useShownColumns(QMGR_COLUMNS);
  const columns = useMemo<ColumnDef<MqQueueManagerInfo>[]>(() => {
    const counter = (label: string) => wholeSessionHeader(label, ranged);
    const all: ColumnDef<MqQueueManagerInfo>[] = [
      {
        id: 'qmgr',
        meta: { card: 'title' },
        accessorFn: (m) => m.qmgr,
        header: t('views.ibmMq.queueManagers.col.qmgr'),
        size: 170,
        cell: ({ row }) => (
          <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5">
            {row.original.qmgr === '' ? (
              <span className="text-muted italic">{t('views.ibmMq.queueManagers.unnamed')}</span>
            ) : (
              <span data-testid="truncatable" title={visibleText(row.original.qmgr)} className="min-w-0 truncate font-mono">
                <CaptureText value={row.original.qmgr} />
              </span>
            )}
            {row.original.public && <Badge tone="warning">{t('views.ibmMq.queueManagers.public')}</Badge>}
          </span>
        ),
      },
      {
        id: 'endpoint',
        accessorFn: (m) => m.server.ip,
        header: t('views.ibmMq.queueManagers.col.endpoint'),
        size: 200,
        cell: ({ row }) => <Endpoint endpoint={row.original.server} port={row.original.port} show="address" />,
      },
      {
        id: 'versions',
        accessorFn: (m) => m.versions.join(' '),
        header: t('views.ibmMq.queueManagers.col.versions'),
        size: 110,
        cell: ({ row }) => <span className="font-mono text-muted">{row.original.versions.join(', ')}</span>,
      },
      {
        id: 'channels',
        accessorFn: (m) => m.channel_count,
        meta: { empty: (m) => m.channel_count === 0 },
        header: t('views.ibmMq.queueManagers.col.channels'),
        size: 200,
        cell: ({ row }) => <Names names={row.original.channels} total={row.original.channel_count} max={2} />,
      },
      {
        id: 'clients',
        meta: { align: 'right' },
        accessorFn: (m) => m.clients,
        header: counter(t('views.ibmMq.queueManagers.col.clients')),
        size: 90,
        cell: ({ row }) => <span className="num">{formatCount(row.original.clients)}</span>,
      },
      {
        id: 'connections',
        meta: { align: 'right' },
        accessorFn: (m) => m.connections,
        header: counter(t('views.ibmMq.queueManagers.col.connections')),
        size: 110,
        cell: ({ row }) => <span className="num">{formatCount(row.original.connections)}</span>,
      },
      {
        id: 'rejected',
        meta: { align: 'right' },
        accessorFn: (m) => m.rejected,
        header: counter(t('views.ibmMq.queueManagers.col.rejected')),
        size: 100,
        cell: ({ row }) => (
          <span className={row.original.rejected > 0 ? 'num text-warning' : 'num'}>{formatCount(row.original.rejected)}</span>
        ),
      },
      {
        id: 'messages',
        meta: { align: 'right' },
        accessorFn: (m) => m.messages,
        header: counter(t('views.ibmMq.queueManagers.col.messages')),
        size: 100,
        cell: ({ row }) => <span className="num">{formatCount(row.original.messages)}</span>,
      },
      {
        id: 'first',
        accessorFn: (m) => m.first_ts_us,
        header: counter(t('views.ibmMq.queueManagers.col.first')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.first_ts_us} withDate={!oneDay} />,
      },
      {
        id: 'last',
        accessorFn: (m) => m.last_ts_us,
        header: counter(t('views.ibmMq.queueManagers.col.last')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.last_ts_us} withDate={!oneDay} />,
      },
    ];
    return all.filter((c) => c.id === undefined || shown.has(c.id));
  }, [t, oneDay, ranged, shown]);
  const total = query.data?.pages[0]?.total_estimate;
  return (
    <Card
      title={t('views.ibmMq.queueManagers.title')}
      flush
      {...(total == null
        ? {}
        : {
            actions: <span className="num text-meta text-muted">{formatCount(total)}</span>,
          })}
      filters={
        <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.ibmMq.queueManagers.search')} />
        </div>
      }
    >
      <PagedTable query={query}>
        {(items) => (
          <DataTable
            columns={columns}
            data={items}
            getRowId={(m) => `${m.server.ip} ${m.port} ${m.qmgr}`}
            ariaLabel={t('views.ibmMq.queueManagers.label')}
            cards
            maxHeight={560}
            emptyText={t('views.ibmMq.queueManagers.noMatch')}
            onRowClick={onSelect}
          />
        )}
      </PagedTable>
    </Card>
  );
}

/** Queues: objects grouped by queue manager and name. */
export function QueuesTab({
  sessionId,
  enabled,
  oneDay,
  ranged,
  qmgrs,
  onSelect,
}: TabProps & {
  qmgrs: readonly string[];
  onSelect: (q: MqQueueInfo) => void;
}) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [qmgr, setQmgr] = useState<string>('');
  const params = useMemo(() => ({ ...(q === '' ? {} : { q }), ...(qmgr === '' ? {} : { qmgr }) }), [q, qmgr]);
  const query = useIbmMqQueues(sessionId, params, enabled);
  const shown = useShownColumns(QUEUE_COLUMNS);
  const columns = useMemo<ColumnDef<MqQueueInfo>[]>(() => {
    const counter = (label: string) => wholeSessionHeader(label, ranged);
    const all: ColumnDef<MqQueueInfo>[] = [
      {
        id: 'queue',
        meta: { card: 'title' },
        accessorFn: (r) => r.name,
        header: t('views.ibmMq.queues.col.queue'),
        size: 220,
        cell: ({ row }) => <MiddleTruncate text={row.original.name} className="min-w-0 font-mono" />,
      },
      {
        id: 'qmgr',
        accessorFn: (r) => r.qmgr,
        header: t('views.ibmMq.queues.col.qmgr'),
        size: 130,
        cell: ({ row }) => (
          <span data-testid="truncatable" title={visibleText(row.original.qmgr)} className="block min-w-0 truncate font-mono">
            <CaptureText value={row.original.qmgr} />
          </span>
        ),
      },
      {
        id: 'type',
        accessorFn: (r) => r.object_type ?? 0,
        header: t('views.ibmMq.queues.col.type'),
        size: 110,
        cell: ({ row }) => <span className="text-muted">{objectTypeLabel(t, row.original.object_type)}</span>,
      },
      {
        id: 'applications',
        accessorFn: (r) => r.applications.join(', '),
        header: t('views.ibmMq.queues.col.applications'),
        size: 180,
        cell: ({ row }) => {
          const text = row.original.applications.join(', ');
          return (
            <span data-testid="truncatable" title={visibleText(text)} className="block min-w-0 truncate">
              <CaptureText value={text} />
            </span>
          );
        },
      },
      {
        id: 'puts',
        meta: { align: 'right' },
        accessorFn: (r) => r.puts,
        header: counter(t('views.ibmMq.queues.col.puts')),
        size: 90,
        cell: ({ row }) => <span className="num">{formatCount(row.original.puts)}</span>,
      },
      {
        id: 'gets',
        meta: { align: 'right' },
        accessorFn: (r) => r.gets,
        header: counter(t('views.ibmMq.queues.col.gets')),
        size: 90,
        cell: ({ row }) => <span className="num">{formatCount(row.original.gets)}</span>,
      },
      {
        id: 'bytes',
        meta: { align: 'right' },
        accessorFn: (r) => r.put_bytes + r.get_bytes,
        header: counter(t('views.ibmMq.queues.col.bytes')),
        size: 100,
        cell: ({ row }) => <span className="num">{formatByteCount(row.original.put_bytes + row.original.get_bytes)}</span>,
      },
      {
        id: 'formats',
        accessorFn: (r) => r.formats.map((f) => f.format).join(' '),
        header: t('views.ibmMq.queues.col.formats'),
        size: 130,
        cell: ({ row }) => {
          const text = row.original.formats.map((f) => f.format).join(', ');
          return (
            <span data-testid="truncatable" title={visibleText(text)} className="block min-w-0 truncate font-mono text-muted">
              <CaptureText value={text} />
            </span>
          );
        },
      },
      {
        id: 'last',
        accessorFn: (r) => r.last_ts_us,
        header: counter(t('views.ibmMq.queues.col.last')),
        size: oneDay ? 130 : 170,
        cell: ({ row }) => <Timestamp us={row.original.last_ts_us} withDate={!oneDay} />,
      },
    ];
    return all.filter((c) => c.id === undefined || shown.has(c.id));
  }, [t, oneDay, ranged, shown]);
  const total = query.data?.pages[0]?.total_estimate;
  return (
    <Card
      title={t('views.ibmMq.queues.title')}
      flush
      {...(total == null
        ? {}
        : {
            actions: <span className="num text-meta text-muted">{formatCount(total)}</span>,
          })}
      filters={
        <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.ibmMq.queues.search')} />
          {qmgrs.length > 1 && (
            <Select
              label={t('views.ibmMq.queues.qmgrLabel')}
              value={qmgr}
              options={[
                { value: '', label: t('views.ibmMq.queues.qmgrAll') },
                ...qmgrs.filter((n) => n !== '').map((n) => ({ value: n, label: n })),
              ]}
              onChange={setQmgr}
            />
          )}
        </div>
      }
    >
      <PagedTable query={query}>
        {(items) => (
          <DataTable
            columns={columns}
            data={items}
            getRowId={(r) => `${r.qmgr} ${r.name}`}
            ariaLabel={t('views.ibmMq.queues.label')}
            cards
            maxHeight={560}
            emptyText={t('views.ibmMq.queues.noMatch')}
            onRowClick={onSelect}
          />
        )}
      </PagedTable>
    </Card>
  );
}
