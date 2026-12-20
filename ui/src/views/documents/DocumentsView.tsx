import { getRouteApi } from '@tanstack/react-router';
import { AlertTriangle, ArrowLeftRight, FileText, HardDrive } from 'lucide-react';
import { type ReactNode, useCallback, useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useDocuments, useDocumentStats } from '../../api/documentQueries';
import { DOCUMENT_CATEGORIES, SIZE_RANGES, type DocumentCategory, type DocumentFilters, type SizeRange } from '../../api/documents';
import type { ObjectStats } from '../../api/types/ObjectStats';
import { Badge } from '../../components/Badge';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { ErrorState } from '../../components/ErrorState';
import { PageHeader } from '../../components/PageHeader';
import { SearchInput } from '../../components/SearchInput';
import { SegmentedControl } from '../../components/SegmentedControl';
import { StatCard } from '../../components/StatCard';
import { Toggle } from '../../components/Toggle';
import { formatBytes, formatCount } from '../../lib/format';
import { useDebounced } from '../../lib/useDebounced';
import { SessionGate } from '../connections/SessionGate';
import { ListLoading } from '../ftp/parts';
import { useViewableSession } from '../http/state';
import { DocumentList } from './DocumentList';

const route = getRouteApi('/sessions/$sessionId');
const SELECT_CLASS = 'h-8 w-full min-w-0 rounded-md border border-line bg-surface px-2 text-body sm:w-auto sm:max-w-56';
const SIZES = Object.keys(SIZE_RANGES) as SizeRange[];

/** Documents view (docs/specs/documents.md): files other than images, download only. */
export default function DocumentsView() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const { session, viewable, oneDay } = useViewableSession(sessionId);
  const stats = useDocumentStats(sessionId, viewable);

  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<DocumentCategory | ''>('');
  const [source, setSource] = useState('');
  const [size, setSize] = useState<SizeRange | ''>('');
  const [mismatch, setMismatch] = useState(false);
  const [sort, setSort] = useState<'time' | 'size'>('time');
  const q = useDebounced(search.trim(), 250);
  const filters = useMemo<DocumentFilters>(
    () => ({
      q: q === '' ? undefined : q,
      category: category === '' ? undefined : category,
      source: source === '' ? undefined : source,
      size: size === '' ? undefined : size,
      mismatch: mismatch ? true : undefined,
      sort,
    }),
    [q, category, source, size, mismatch, sort],
  );
  const list = useDocuments(sessionId, filters, viewable);
  const items = useMemo(() => list.data?.pages.flatMap((p) => p.items) ?? [], [list.data]);
  const total = list.data?.pages[0]?.total_estimate ?? null;
  const loadMore = useCallback(() => {
    void list.fetchNextPage();
  }, [list]);
  const filtered = search !== '' || category !== '' || source !== '' || size !== '' || mismatch;
  const st = stats.data;

  let body: ReactNode;
  if (list.isError || stats.isError)
    body = (
      <ErrorState
        error={stats.error ?? list.error}
        message={t('views.documents.loadError')}
        onRetry={() => {
          void stats.refetch();
          void list.refetch();
        }}
      />
    );
  else if (list.isPending) body = <ListLoading />;
  else if (items.length === 0)
    body = filtered ? (
      <EmptyState icon={FileText} title={t('views.documents.noMatch')} />
    ) : (
      <EmptyState icon={FileText} title={t('views.documents.empty')} description={t('views.documents.emptyText')} />
    );
  else
    body = (
      <DocumentList
        sessionId={sessionId}
        items={items}
        oneDay={oneDay}
        hasMore={list.hasNextPage}
        loadingMore={list.isFetchingNextPage}
        onLoadMore={loadMore}
      />
    );

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('nav.items.documents')}
        subtitle={session.data?.name ?? t('views.documents.subtitle')}
        {...(st === undefined ? {} : { count: <Badge>{formatCount(st.count)}</Badge> })}
      />
      <SessionGate session={session}>
        <StatBand stats={st} />
        <Card
          title={
            <span className="flex min-w-0 items-baseline gap-2">
              {t('views.documents.list.title')}
              {total !== null && <span className="num text-meta font-normal text-muted">{formatCount(total)}</span>}
            </span>
          }
          flush
          actions={
            <SegmentedControl
                hideLabel
                label={t('views.documents.filters.sort')}
                value={sort}
                options={[
                  { value: 'time', label: t('views.documents.filters.sortTime') },
                  { value: 'size', label: t('views.documents.filters.sortSize') },
                ]}
              onChange={setSort}
            />
          }
          filters={
            <Filters
              stats={st}
              search={search}
              onSearch={setSearch}
              category={category}
              onCategory={setCategory}
              source={source}
              onSource={setSource}
              size={size}
              onSize={setSize}
              mismatch={mismatch}
              onMismatch={setMismatch}
              {...(filtered
                ? {
                    onClear: () => {
                      setSearch('');
                      setCategory('');
                      setSource('');
                      setSize('');
                      setMismatch(false);
                    },
                  }
                : {})}
            />
          }
        >
          {body}
        </Card>
      </SessionGate>
    </div>
  );
}

function StatBand({ stats }: { stats: ObjectStats | undefined }) {
  const { t } = useTranslation();
  const misleading = stats?.mismatches ?? 0;
  return (
    <section aria-label={t('views.documents.stat.label')} data-testid="documents-summary" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <StatCard
        icon={FileText}
        label={t('views.documents.stat.files')}
        value={stats === undefined ? null : formatCount(stats.count)}
        hint={stats === undefined ? ' ' : t('views.documents.stat.filesHint', { count: stats.formats.length })}
      />
      <StatCard icon={HardDrive} label={t('views.documents.stat.size')} value={stats === undefined ? null : formatBytes(stats.bytes)} hint=" " />
      <StatCard
        icon={ArrowLeftRight}
        label={t('views.documents.stat.downloads')}
        value={stats === undefined ? null : formatCount(stats.occurrences)}
        hint={t('views.documents.stat.downloadsHint')}
      />
      <StatCard
        icon={AlertTriangle}
        label={t('views.documents.stat.mismatches')}
        value={stats === undefined ? null : formatCount(misleading)}
        hint={t('views.documents.stat.mismatchesHint')}
        tone={misleading > 0 ? 'warning' : 'neutral'}
      />
    </section>
  );
}

interface FiltersProps {
  stats: ObjectStats | undefined;
  search: string;
  onSearch: (v: string) => void;
  category: DocumentCategory | '';
  onCategory: (v: DocumentCategory | '') => void;
  source: string;
  onSource: (v: string) => void;
  size: SizeRange | '';
  onSize: (v: SizeRange | '') => void;
  mismatch: boolean;
  onMismatch: (v: boolean) => void;
  onClear?: () => void;
}

function Filters(p: FiltersProps) {
  const { t } = useTranslation();
  const categoryId = useId();
  const sourceId = useId();
  const sizeId = useId();
  const countOf = (list: ObjectStats['categories'] | undefined, value: string) => list?.find((c) => c.value === value)?.count ?? 0;
  const categories = DOCUMENT_CATEGORIES.filter((c) => countOf(p.stats?.categories, c) > 0 || c === p.category);
  return (
    <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
      <SearchInput value={p.search} onChange={p.onSearch} placeholder={t('views.documents.filters.search')} />
      <label htmlFor={categoryId} className="sr-only">
        {t('views.documents.filters.category')}
      </label>
      <select
        id={categoryId}
        value={p.category}
        onChange={(e) => {
          p.onCategory(e.target.value as DocumentCategory | '');
        }}
        className={SELECT_CLASS}
      >
        <option value="">{t('views.documents.filters.anyCategory')}</option>
        {categories.map((c) => (
          <option key={c} value={c}>
            {`${t(`views.documents.categories.${c}`)} (${formatCount(countOf(p.stats?.categories, c))})`}
          </option>
        ))}
      </select>
      <label htmlFor={sourceId} className="sr-only">
        {t('views.documents.filters.source')}
      </label>
      <select
        id={sourceId}
        value={p.source}
        onChange={(e) => {
          p.onSource(e.target.value);
        }}
        className={SELECT_CLASS}
      >
        <option value="">{t('views.documents.filters.anySource')}</option>
        {(p.stats?.sources ?? []).map((s) => (
          <option key={s.value} value={s.value}>
            {`${s.value.toUpperCase()} (${formatCount(s.count)})`}
          </option>
        ))}
      </select>
      <label htmlFor={sizeId} className="sr-only">
        {t('views.documents.filters.size')}
      </label>
      <select
        id={sizeId}
        value={p.size}
        onChange={(e) => {
          p.onSize(e.target.value as SizeRange | '');
        }}
        className={SELECT_CLASS}
      >
        <option value="">{t('views.documents.filters.anySize')}</option>
        {SIZES.map((s) => (
          <option key={s} value={s}>
            {t(`views.documents.filters.sizes.${s}`)}
          </option>
        ))}
      </select>
      <Toggle label={t('views.documents.filters.mismatch')} checked={p.mismatch} onChange={p.onMismatch} {...(p.stats === undefined ? {} : { count: p.stats.mismatches })} />
      {p.onClear !== undefined && (
        <Button variant="ghost" onClick={p.onClear}>
          {t('views.documents.filters.clear')}
        </Button>
      )}
    </div>
  );
}
