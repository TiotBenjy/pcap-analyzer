import { type ReactNode, useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { IBM_MQ_DIRS, type IbmMqMessageParams } from '../../api/ibmMq';
import { useIbmMqMessages } from '../../api/ibmMqQueries';
import type { IbmMqMsgDir } from '../../api/types/IbmMqMsgDir';
import type { MqOperationInfo } from '../../api/types/MqOperationInfo';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { ErrorState } from '../../components/ErrorState';
import { ExpandableList } from '../../components/ExpandableList';
import { MiddleTruncate } from '../../components/MiddleTruncate';
import { SearchInput } from '../../components/SearchInput';
import { Timestamp } from '../../components/Timestamp';
import { formatCount, formatTimestamp } from '../../lib/format';
import { useDebounced } from '../../lib/useDebounced';
import { FilterChips } from './filters';
import type { MessageFilters } from './filterState';
import { persistenceLabel } from './labels';
import { messageSize } from './format';
import { MessageInfo } from './MessageInfo';
import { Choice, ListLoading, Pair } from './parts';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/** Column layout of the message rows (wide screens). */
// Fixed widths for the figures: every row gets the same columns, whatever its content.
const ROW_GRID =
  'md:grid md:grid-cols-[4.5rem_minmax(0,1.4fr)_minmax(0,1fr)_8rem] md:items-center md:gap-3 ' +
  'xl:grid-cols-[8.5rem_5.5rem_minmax(0,1.6fr)_minmax(0,1fr)_9rem]';

type DirChoice = IbmMqMsgDir | 'all';

interface MessagesTabProps {
  sessionId: string;
  enabled: boolean;
  oneDay: boolean;
  filters: MessageFilters;
  onFilters: (f: MessageFilters) => void;
  onShowConnection: (m: MqOperationInfo) => void;
}

/** Stored messages (put, got and sent on message channels), with their descriptor and excerpt. */
export function MessagesTab({ sessionId, enabled, oneDay, filters, onFilters, onShowConnection }: MessagesTabProps) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [dir, setDir] = useState<DirChoice>('all');
  const params = useMemo<IbmMqMessageParams>(() => {
    const p: IbmMqMessageParams = {};
    if (q !== '') p.q = q;
    if (dir !== 'all') p.dir = dir;
    if (filters.queue !== null) {
      p.queue = filters.queue.name;
      if (filters.queue.qmgr !== '') p.qmgr = filters.queue.qmgr;
    }
    if (filters.flow !== null) p.flow = filters.flow.id;
    return p;
  }, [q, dir, filters]);
  const query = useIbmMqMessages(sessionId, params, enabled);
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
  else if (items.length === 0) body = <EmptyState title={t('views.ibmMq.messages.noMatch')} />;
  else
    body = (
      <ExpandableList
        items={items}
        getKey={(m) => m.id}
        ariaLabel={t('views.ibmMq.messages.label')}
        header={<RowHeader />}
        renderRow={(m) => <MessageRow op={m} oneDay={oneDay} />}
        renderDetail={(m) => <MessageDetail op={m} onShowConnection={onShowConnection} />}
        rowLabel={(m) =>
          t('views.ibmMq.messages.rowLabel', {
            queue: m.object_name ?? t('views.ibmMq.messages.unknownQueue'),
            time: formatTimestamp(m.ts_us, !oneDay),
          })
        }
        hasMore={query.hasNextPage}
        loadingMore={query.isFetchingNextPage}
        onLoadMore={loadMore}
      />
    );

  return (
    <Card
      title={t('views.ibmMq.messages.title')}
      flush
      {...(total === null
        ? {}
        : {
            actions: <span className="num text-meta text-muted">{formatCount(total)}</span>,
          })}
      filters={
        <>
          <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
            <SearchInput value={search} onChange={setSearch} placeholder={t('views.ibmMq.messages.search')} />
            <Choice
              label={t('views.ibmMq.messages.dirLabel')}
              value={dir}
              options={(['all', ...IBM_MQ_DIRS] as const).map((v) => ({
                value: v,
                label: t(`views.ibmMq.messages.dirs.${v}`),
              }))}
              onChange={setDir}
            />
          </div>
          <FilterChips message={filters} onMessage={onFilters} />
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
        <span>{t('views.ibmMq.messages.col.time')}</span>
        <span className="hidden xl:block">{t('views.ibmMq.messages.col.dir')}</span>
        <span>{t('views.ibmMq.messages.col.queue')}</span>
        <span>{t('views.ibmMq.messages.col.user')}</span>
        <span className="text-right">{t('views.ibmMq.messages.col.size')}</span>
      </div>
    </div>
  );
}

function MessageRow({ op, oneDay }: { op: MqOperationInfo; oneDay: boolean }) {
  const { t } = useTranslation();
  const m = op.message;
  const queue = op.object_name ?? t('views.ibmMq.messages.unknownQueue');
  const who = [m?.user ?? null, m?.put_appl_name ?? op.peer?.appl_name ?? null].filter((v) => v !== null && v !== '').join(', ');
  const size = m === null ? '' : messageSize(m);
  const extra = [m?.format ?? null, m !== null && m.persistence !== null ? persistenceLabel(t, m.persistence) : null].filter(
    (v) => v !== null && v !== '',
  );
  const dir = m === null ? '' : t(`views.ibmMq.messages.dirs.${m.dir}`);
  return (
    <span className={`flex min-w-0 flex-col gap-1 ${ROW_GRID}`}>
      <Timestamp us={op.ts_us} withDate={!oneDay} className="hidden text-meta md:block" />
      <span className="hidden text-meta text-muted xl:block">{dir}</span>
      <span className="flex min-w-0 flex-wrap items-center gap-x-2">
        <MiddleTruncate text={queue} className={`min-w-0 font-mono ${op.object_name === null ? 'text-muted italic' : ''}`} />
        {op.object_qmgr !== null && op.object_qmgr !== '' && (
          <span className="min-w-0 font-mono text-meta text-muted"><CaptureText value={op.object_qmgr} /></span>
        )}
      </span>
      <span data-testid="truncatable" title={visibleText(who)} className="hidden min-w-0 truncate text-meta md:block">
        <CaptureText value={who} />
      </span>
      {/* Narrow screens: time, direction, user, size. */}
      <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-meta text-muted md:hidden">
        <Timestamp us={op.ts_us} withDate={!oneDay} />
        <span>{dir}</span>
        {who !== '' && <span className="min-w-0 break-all"><CaptureText value={who} /></span>}
        <span className="num">{size}</span>
      </span>
      <span className="hidden min-w-0 flex-col items-end text-meta md:flex">
        <span className="num">{size}</span>
        {extra.length > 0 && <span className="min-w-0 truncate text-muted"><CaptureText value={extra.join(', ')} /></span>}
      </span>
    </span>
  );
}

function MessageDetail({ op, onShowConnection }: { op: MqOperationInfo; onShowConnection: (m: MqOperationInfo) => void }) {
  const { t } = useTranslation();
  return (
    <div className="flex min-w-0 flex-col gap-3">
      {op.peer !== null && (
        <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-meta">
          <Pair client={op.peer.client} server={op.peer.server} port={op.peer.server_port} />
          {op.peer.channel !== null && <span className="min-w-0 font-mono break-all text-muted"><CaptureText value={op.peer.channel} /></span>}
        </div>
      )}
      {op.message !== null && <MessageInfo message={op.message} />}
      <div>
        <Button
          variant="secondary"
          onClick={() => {
            onShowConnection(op);
          }}
        >
          {t('views.ibmMq.message.showConnection')}
        </Button>
      </div>
    </div>
  );
}
