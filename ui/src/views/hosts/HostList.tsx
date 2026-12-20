import { useNavigate, useRouterState } from '@tanstack/react-router';
import type { ColumnDef } from '@tanstack/react-table';
import { Monitor } from 'lucide-react';
import { useEffect, useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useHostListStats, useHosts } from '../../api/hostQueries';
import type { HostListParams } from '../../api/hosts';
import { useSession } from '../../api/sessionQueries';
import type { AddressCategory } from '../../api/types/AddressCategory';
import type { HostItem } from '../../api/types/HostItem';
import type { HostListSort } from '../../api/types/HostListSort';
import { ADDRESS_CATEGORY_ORDER } from '../../charts/palette';
import { Badge } from '../../components/Badge';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { DataTable } from '../../components/DataTable';
import { EmptyState } from '../../components/EmptyState';
import { Endpoint } from '../../components/Endpoint';
import { ErrorState } from '../../components/ErrorState';
import { MacText } from '../../components/MacAddress';
import { MultiSelect } from '../../components/MultiSelect';
import { PageHeader } from '../../components/PageHeader';
import { SearchInput } from '../../components/SearchInput';
import { SegmentedControl } from '../../components/SegmentedControl';
import { Skeleton } from '../../components/Skeleton';
import { Timestamp } from '../../components/Timestamp';
import { countryName } from '../../lib/countries';
import { formatBytes, formatCount } from '../../lib/format';
import { useDebounced } from '../../lib/useDebounced';
import { isViewable } from '../connections/session';
import { SessionGate } from '../connections/SessionGate';
import { hostPath } from './hostPath';

const SELECT_CLASS = 'h-8 w-full min-w-0 rounded-md border border-line bg-surface px-2 text-body sm:w-auto sm:max-w-56';
const SORTS: readonly HostListSort[] = ['bytes', 'last_seen', 'address'];
/** Longest search text of `/hosts` (`netsift_store_traffic::hosts::MAX_QUERY_LEN`). */
const MAX_QUERY_LEN = 256;

/** Filters of the list, kept in the URL (back from a host page finds the list as it was). */
interface ListSearch {
  q: string;
  categories: ReadonlySet<AddressCategory> | null;
  country: string;
  sort: HostListSort;
}

function readSearch(search: Record<string, unknown>): ListSearch {
  const text = (v: unknown) => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '');
  const category = text(search.category);
  const sort = text(search.sort) as HostListSort;
  return {
    q: text(search.q),
    categories:
      category === ''
        ? null
        : new Set(category.split(',').filter((c): c is AddressCategory => (ADDRESS_CATEGORY_ORDER as readonly string[]).includes(c))),
    country: text(search.country),
    sort: SORTS.includes(sort) ? sort : 'bytes',
  };
}

/** List of the hosts of a session: search, category and country filters, sort, then the page of a host. */
export function HostList({ sessionId }: { sessionId: string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const session = useSession(sessionId);
  const viewable = isViewable(session.data);
  const navigate = useNavigate();
  const urlSearch = useRouterState({ select: (s) => s.location.search as Record<string, unknown> });
  const current = readSearch(urlSearch);
  const setSearch = (patch: Record<string, string | undefined>) => {
    void navigate({
      to: '.',
      search: ((prev: Record<string, unknown>) => ({ ...prev, ...patch })) as never,
      replace: true,
    });
  };

  const [text, setText] = useState(current.q);
  const q = useDebounced(text.trim());
  useEffect(() => {
    if (q !== current.q) setSearch({ q: q === '' ? undefined : q });
    // Only the debounced text drives the URL.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);

  const stats = useHostListStats(sessionId, viewable);
  const categoryOptions = (stats.data?.categories ?? []).map((c) => ({
    value: c.category,
    label: `${t(`addressCategories.${c.category}`)} (${formatCount(c.count)})`,
  }));
  const allCategories = new Set(categoryOptions.map((o) => o.value));
  const selectedCategories = current.categories ?? allCategories;

  const params = useMemo<HostListParams>(() => {
    const p: HostListParams = { sort: current.sort };
    if (current.q !== '') p.q = current.q;
    if (current.categories !== null) p.categories = ADDRESS_CATEGORY_ORDER.filter((c) => current.categories?.has(c));
    if (current.country !== '') p.country = current.country;
    return p;
  }, [current.sort, current.q, current.categories, current.country]);
  const list = useHosts(sessionId, params, viewable);
  const rows = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const total = list.data?.pages[0]?.total_estimate ?? null;
  const filtered = current.q !== '' || current.categories !== null || current.country !== '';
  const countryId = useId();

  const columns = useMemo<ColumnDef<HostItem>[]>(
    () => [
      {
        id: 'host',
        meta: { card: 'title' },
        header: t('views.hosts.list.host'),
        size: 260,
        cell: ({ row }) => <Endpoint endpoint={row.original.endpoint} show="stacked" />,
      },
      {
        id: 'category',
        header: t('views.hosts.list.category'),
        size: 110,
        cell: ({ row }) => <Badge>{t(`addressCategories.${row.original.endpoint.category}`)}</Badge>,
      },
      {
        id: 'mac',
        header: t('views.hosts.list.mac'),
        size: 170,
        cell: ({ row }) => {
          const [first, ...rest] = row.original.macs;
          if (first === undefined) return <span className="text-faint">-</span>;
          return (
            <span className="flex min-w-0 items-center gap-1.5">
              <MacText mac={first} className="min-w-0" />
              {rest.length > 0 && (
                <span className="num shrink-0 text-meta text-muted" title={rest.join('\n')}>
                  {t('views.hosts.list.moreMacs', { count: rest.length })}
                </span>
              )}
            </span>
          );
        },
      },
      {
        id: 'sent',
        header: t('views.hosts.list.sent'),
        size: 96,
        meta: { align: 'right' },
        cell: ({ row }) => (
          <span className="num" title={t('views.hosts.list.packets', { count: row.original.packets_sent })}>
            {formatBytes(row.original.bytes_sent, lang)}
          </span>
        ),
      },
      {
        id: 'received',
        header: t('views.hosts.list.received'),
        size: 96,
        meta: { align: 'right' },
        cell: ({ row }) => (
          <span className="num" title={t('views.hosts.list.packets', { count: row.original.packets_received })}>
            {formatBytes(row.original.bytes_received, lang)}
          </span>
        ),
      },
      {
        id: 'last',
        header: t('views.hosts.list.lastSeen'),
        size: 170,
        cell: ({ row }) => <Timestamp us={row.original.last_ts_us} />,
      },
    ],
    [t, lang],
  );
  // The server sorts: a client-side sort of a partial list would mislead.
  const unsorted = useMemo(() => columns.map((c) => ({ ...c, enableSorting: false })), [columns]);

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('nav.items.hosts')}
        subtitle={session.data?.name ?? t('views.hosts.subtitle')}
        {...(total === null ? {} : { count: <Badge>{formatCount(total)}</Badge> })}
      />
      <SessionGate session={session}>
        <Card
          title={t('views.hosts.list.title')}
          actions={
            <SegmentedControl
              label={t('views.hosts.list.sort')}
              hideLabel
              value={current.sort}
              options={[
                { value: 'bytes', label: t('views.hosts.list.sortBytes') },
                { value: 'last_seen', label: t('views.hosts.list.sortRecent') },
                { value: 'address', label: t('views.hosts.list.sortAddress') },
              ]}
              onChange={(sort) => {
                setSearch({ sort: sort === 'bytes' ? undefined : sort });
              }}
            />
          }
          filters={
            <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
              <SearchInput
                value={text}
                onChange={setText}
                placeholder={t('views.hosts.list.search')}
                className="flex-1 basis-48 sm:max-w-72"
                maxLength={MAX_QUERY_LEN}
              />
              {categoryOptions.length > 0 && (
                <MultiSelect
                  label={t('views.hosts.list.categories')}
                  options={categoryOptions}
                  selected={selectedCategories}
                  onChange={(next) => {
                    const all = next.size === allCategories.size;
                    setSearch({ category: all ? undefined : ADDRESS_CATEGORY_ORDER.filter((c) => next.has(c)).join(',') });
                  }}
                />
              )}
              <label htmlFor={countryId} className="sr-only">
                {t('views.hosts.list.country')}
              </label>
              <select
                id={countryId}
                value={current.country}
                onChange={(e) => {
                  setSearch({ country: e.target.value === '' ? undefined : e.target.value });
                }}
                className={SELECT_CLASS}
              >
                <option value="">{t('views.hosts.list.anyCountry')}</option>
                {(stats.data?.countries ?? []).map((c) => (
                  <option key={c.country ?? 'none'} value={c.country ?? 'none'}>
                    {`${c.country === null ? t('views.hosts.list.noCountry') : countryName(c.country, lang)} (${formatCount(c.count)})`}
                  </option>
                ))}
              </select>
              {filtered && (
                <Button
                  variant="ghost"
                  onClick={() => {
                    setText('');
                    setSearch({ q: undefined, category: undefined, country: undefined });
                  }}
                >
                  {t('views.hosts.list.clear')}
                </Button>
              )}
            </div>
          }
          flush
        >
          {list.isError ? (
            <ErrorState
              error={list.error}
              message={t('views.hosts.list.loadError')}
              onRetry={() => {
                void list.refetch();
              }}
            />
          ) : list.data === undefined ? (
            <div className="p-3 sm:p-4" aria-busy="true">
              <span className="sr-only">{t('common.loading')}</span>
              <Skeleton height={240} />
            </div>
          ) : rows.length === 0 ? (
            <EmptyState icon={Monitor} title={t('views.hosts.list.empty')} description={t('views.hosts.list.emptyText')} />
          ) : (
            <>
              <DataTable
                columns={unsorted}
                data={rows}
                getRowId={(r) => r.endpoint.ip}
                ariaLabel={t('views.hosts.list.label')}
                maxHeight={640}
                cards
                onRowClick={(r) => {
                  void navigate({ to: hostPath(sessionId, r.endpoint.ip) } as never);
                }}
              />
              {list.hasNextPage && (
                <div className="flex justify-center border-t border-line p-3">
                  <Button disabled={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>
                    {t('common.loadMore')}
                  </Button>
                </div>
              )}
            </>
          )}
        </Card>
      </SessionGate>
    </div>
  );
}
