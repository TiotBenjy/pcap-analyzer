import { Link } from '@tanstack/react-router';
import type { TFunction } from 'i18next';
import { ChevronRight } from 'lucide-react';
import { type ReactNode, useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { IBM_MQ_KINDS, IBM_MQ_LOGINS, type IbmMqConnectionParams, type IbmMqLoginFilter } from '../../api/ibmMq';
import { useIbmMqConnection, useIbmMqConnections, useIbmMqOperations } from '../../api/ibmMqQueries';
import type { IbmMqKind } from '../../api/types/IbmMqKind';
import type { MqConnectionDetail } from '../../api/types/MqConnectionDetail';
import type { MqConnectionInfo } from '../../api/types/MqConnectionInfo';
import type { MqOperationInfo } from '../../api/types/MqOperationInfo';
import { Badge } from '../../components/Badge';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { ErrorState } from '../../components/ErrorState';
import { ExpandableList } from '../../components/ExpandableList';
import { SearchInput } from '../../components/SearchInput';
import { SecretValue } from '../../components/SecretValue';
import { Skeleton } from '../../components/Skeleton';
import { Timestamp } from '../../components/Timestamp';
import { WholeSessionHeader, WholeSessionValue } from '../../components/WholeSession';
import {
  formatByteCount,
  formatBytes,
  formatCount,
  formatFixedDuration,
  formatLatency,
  formatNumber,
  formatTimestamp,
} from '../../lib/format';
import { useDebounced } from '../../lib/useDebounced';
import { FilterChips } from './filters';
import type { ConnectionFilters } from './filterState';
import { cspLabel, objectTypeLabel, platformLabel, reasonText } from './labels';
import { messageSize, missingBytes } from './format';
import { MessageInfo } from './MessageInfo';
import { DL, Field, ListLoading, Mono, Pair, Section, Select, ShowAll } from './parts';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/** Column layout of the connection rows (wide screens), shared by the header and the rows. */
// Fixed widths for the figures: every row gets the same columns, whatever its content.
const ROW_GRID =
  'md:grid md:grid-cols-[4.5rem_minmax(0,1.1fr)_minmax(0,1fr)_9rem] md:items-start md:gap-3 ' +
  'xl:grid-cols-[7.5rem_minmax(14rem,0.8fr)_minmax(0,1.2fr)_9.5rem_6rem]';

type All<V> = V | 'all';

/** Height of the connection list: room for a connection unfolded on its negotiation and identity. */
const LIST_HEIGHT = 760;
/** Operations of a connection shown before « show all ». */
const FIRST_OPERATIONS = 12;

interface ConnectionsTabProps {
  sessionId: string;
  enabled: boolean;
  oneDay: boolean;
  ranged: boolean;
  filters: ConnectionFilters;
  onFilters: (f: ConnectionFilters) => void;
}

/** Connections: filters, list, and the detail of each connection with its transcript. */
export function ConnectionsTab({ sessionId, enabled, oneDay, ranged, filters, onFilters }: ConnectionsTabProps) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim());
  const [kind, setKind] = useState<All<IbmMqKind>>('all');
  const [login, setLogin] = useState<All<IbmMqLoginFilter>>('all');
  const params = useMemo<IbmMqConnectionParams>(() => {
    const p: IbmMqConnectionParams = {};
    if (q !== '') p.q = q;
    if (kind !== 'all') p.kind = kind;
    if (login !== 'all') p.login = login;
    if (filters.qmgr !== null) {
      p.qmgr = filters.qmgr.name;
      p.server = { ip: filters.qmgr.ip, port: filters.qmgr.port };
    }
    if (filters.signal !== null) p.signal = filters.signal;
    if (filters.flow !== null) p.flow = filters.flow.id;
    return p;
  }, [q, kind, login, filters]);
  const query = useIbmMqConnections(sessionId, params, enabled);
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
  else if (items.length === 0) body = <EmptyState title={t('views.ibmMq.connections.noMatch')} />;
  else
    body = (
      <ExpandableList
        items={items}
        getKey={(c) => c.flow_id}
        ariaLabel={t('views.ibmMq.connections.label')}
        header={<RowHeader ranged={ranged} />}
        renderRow={(c) => <ConnectionRow connection={c} oneDay={oneDay} ranged={ranged} />}
        renderDetail={(c) => <ConnectionDetail sessionId={sessionId} connection={c} ranged={ranged} />}
        rowLabel={(c) =>
          t('views.ibmMq.connections.rowLabel', {
            client: c.client.ip,
            server: c.server.ip,
            time: formatTimestamp(c.first_ts_us, !oneDay),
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
      title={t('views.ibmMq.connections.title')}
      flush
      {...(total === null
        ? {}
        : {
            actions: <span className="num text-meta text-muted">{formatCount(total)}</span>,
          })}
      filters={
        <>
          <div role="search" className="flex min-w-0 flex-wrap items-center gap-2">
            <SearchInput value={search} onChange={setSearch} placeholder={t('views.ibmMq.connections.search')} />
            <Select
              label={t('views.ibmMq.connections.kindLabel')}
              value={kind}
              options={(['all', ...IBM_MQ_KINDS] as const).map((v) => ({
                value: v,
                label: t(`views.ibmMq.connections.kinds.${v}`),
              }))}
              onChange={setKind}
            />
            <Select
              label={t('views.ibmMq.connections.loginLabel')}
              value={login}
              options={(['all', ...IBM_MQ_LOGINS] as const).map((v) => ({
                value: v,
                label: t(`views.ibmMq.connections.logins.${v}`),
              }))}
              onChange={setLogin}
            />
          </div>
          <FilterChips connection={filters} onConnection={onFilters} />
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
        <span>{t('views.ibmMq.connections.col.start')}</span>
        <span>{t('views.ibmMq.connections.col.endpoints')}</span>
        <span>{t('views.ibmMq.connections.col.channel')}</span>
        <span className="text-right xl:hidden">
          <WholeSessionHeader label={t('views.ibmMq.connections.col.messagesDuration')} ranged={ranged} />
        </span>
        <span className="hidden text-right xl:block">
          <WholeSessionHeader label={t('views.ibmMq.connections.col.messages')} ranged={ranged} />
        </span>
        <span className="hidden text-right xl:block">
          <WholeSessionHeader label={t('views.ibmMq.connections.col.duration')} ranged={ranged} />
        </span>
      </div>
    </div>
  );
}

/** Channel of a connection (mono), else a muted mention. */
function Channel({ name }: { name: string | null }) {
  const { t } = useTranslation();
  const text = name ?? t('views.ibmMq.connections.noChannel');
  return (
    <span data-testid="truncatable" title={visibleText(text)} className={`min-w-0 truncate ${name === null ? 'text-muted italic' : 'font-mono'}`}>
      <CaptureText value={text} />
    </span>
  );
}

function StatusBadges({ connection: c }: { connection: MqConnectionInfo }) {
  const { t } = useTranslation();
  return (
    <>
      {c.kind === 'message' && <Badge>{t('views.ibmMq.connections.badge.message')}</Badge>}
      {c.kind === 'unknown' && <Badge>{t('views.ibmMq.connections.badge.unknown')}</Badge>}
      {c.login === 'accepted' && <Badge tone="success">{t('views.ibmMq.connections.badge.accepted')}</Badge>}
      {c.login === 'rejected' && <Badge tone="warning">{t('views.ibmMq.connections.badge.rejected')}</Badge>}
      {c.login === 'rejected' && c.conn_rc !== null && (
        <span className="min-w-0 font-mono text-meta break-all text-warning"><CaptureText value={c.conn_rc_name ?? String(c.conn_rc)} /></span>
      )}
      {c.partial && <Badge>{t('views.ibmMq.connections.badge.partial')}</Badge>}
      {c.by_initial_data && <Badge>{t('views.ibmMq.connections.badge.initialData')}</Badge>}
    </>
  );
}

function ConnectionRow({ connection: c, oneDay, ranged }: { connection: MqConnectionInfo; oneDay: boolean; ranged: boolean }) {
  const { t } = useTranslation();
  const counts = { put: formatCount(c.puts), got: formatCount(c.gets) };
  const messages = t('views.ibmMq.connections.messagesValue', counts);
  const messagesTitle = t('views.ibmMq.connections.messagesTitle', counts);
  const duration = formatFixedDuration(Math.max(0, c.last_ts_us - c.first_ts_us) / 1e6);
  const identity = [c.qmgr, c.user, c.appl_name].filter((v) => v !== null && v !== '');
  return (
    <span className={`flex min-w-0 flex-col gap-1 ${ROW_GRID}`}>
      <Timestamp us={c.first_ts_us} withDate={!oneDay} className="hidden text-meta md:block" />
      <Pair client={c.client} server={c.server} port={c.server_port} />
      <span className="flex min-w-0 flex-col gap-0.5">
        <span className="flex min-w-0 flex-wrap items-center gap-1.5">
          <Channel name={c.channel} />
          <StatusBadges connection={c} />
        </span>
        {identity.length > 0 && (
          <span data-testid="truncatable" title={visibleText(identity.join(', '))} className="min-w-0 truncate text-meta text-muted">
            <CaptureText value={identity.join(', ')} />
          </span>
        )}
      </span>
      {/* Narrow screens: start, then messages and duration (whole connection under a range). */}
      <span className="flex min-w-0 flex-wrap items-center gap-x-2 text-meta text-muted md:hidden">
        <Timestamp us={c.first_ts_us} withDate={!oneDay} />
        <WholeSessionValue ranged={ranged} className="num" title={messagesTitle}>
          {`${messages}, ${duration}`}
        </WholeSessionValue>
      </span>
      <span className="hidden min-w-0 flex-col items-end text-meta md:flex" title={messagesTitle}>
        <span className="num text-right">{messages}</span>
        <span className="num text-right text-muted xl:hidden">{duration}</span>
      </span>
      <span className="num hidden text-right text-meta text-muted xl:block">{duration}</span>
    </span>
  );
}

function ConnectionDetail({ sessionId, connection: c, ranged }: { sessionId: string; connection: MqConnectionInfo; ranged: boolean }) {
  const { t } = useTranslation();
  const detail = useIbmMqConnection(sessionId, c.flow_id, true);
  if (detail.isPending) return <Skeleton height={160} />;
  if (detail.isError)
    return (
      <ErrorState
        error={detail.error}
        message={t('views.ibmMq.detail.loadError')}
        onRetry={() => {
          void detail.refetch();
        }}
      />
    );
  const d = detail.data;
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <div className="grid min-w-0 gap-4 lg:grid-cols-2">
        <Negotiation detail={d} />
        <Identity sessionId={sessionId} detail={d} />
      </div>
      <Objects detail={d} />
      <Transcript sessionId={sessionId} detail={d} ranged={ranged} />
    </div>
  );
}

function Negotiation({ detail: d }: { detail: MqConnectionDetail }) {
  const { t } = useTranslation();
  const c = d.connection;
  const version = (v: string | null) => (v === null ? null : t('views.ibmMq.detail.announced', { version: v }));
  return (
    <Section title={t('views.ibmMq.detail.negotiation')}>
      {c.partial && <p className="text-meta text-muted">{t('views.ibmMq.detail.noInitial')}</p>}
      <dl className={DL}>
        {c.channel !== null && (
          <Field label={t('views.ibmMq.detail.channel')}>
            <Mono>{c.channel}</Mono>
          </Field>
        )}
        {d.qmgr_requested !== null && (
          <Field label={t('views.ibmMq.detail.qmgrRequested')}>
            <Mono>{d.qmgr_requested}</Mono>
          </Field>
        )}
        {d.qmgr_answered !== null && (
          <Field label={t('views.ibmMq.detail.qmgrAnswered')}>
            <Mono>{d.qmgr_answered}</Mono>
          </Field>
        )}
        {d.fap_level !== null && (
          <Field label={t('views.ibmMq.detail.fap')}>
            <span className="num">{d.fap_level}</span>
          </Field>
        )}
        {d.client_version !== null && <Field label={t('views.ibmMq.detail.clientVersion')}>{version(d.client_version)}</Field>}
        {d.server_version !== null && <Field label={t('views.ibmMq.detail.serverVersion')}>{version(d.server_version)}</Field>}
        {d.max_trans_size !== null && (
          <Field label={t('views.ibmMq.detail.maxTrans')}>
            <span className="num">{formatByteCount(d.max_trans_size)}</span>
          </Field>
        )}
        {d.max_msg_size !== null && (
          <Field label={t('views.ibmMq.detail.maxMsg')}>
            <span className="num">{formatBytes(d.max_msg_size)}</span>
          </Field>
        )}
        {d.heartbeat !== null && (
          <Field label={t('views.ibmMq.detail.heartbeat')}>
            <span className="num">{t('views.ibmMq.detail.seconds', { count: d.heartbeat })}</span>
          </Field>
        )}
        {d.sharecnv !== null && (
          <Field label={t('views.ibmMq.detail.sharecnv')}>
            <span className="num">{formatCount(d.sharecnv)}</span>
          </Field>
        )}
        {d.byte_order !== null && (
          <Field label={t('views.ibmMq.detail.byteOrder')}>
            {d.byte_order === 'big' ? t('views.ibmMq.detail.byteOrders.big') : t('views.ibmMq.detail.byteOrders.little')}
          </Field>
        )}
        {d.ccsid !== null && (
          <Field label={t('views.ibmMq.detail.ccsid')}>
            <span className="num">{d.ccsid}</span>
          </Field>
        )}
        {d.negotiation_error !== null && (
          <Field label={t('views.ibmMq.detail.negotiationError')}>
            <span className="font-mono text-warning"><CaptureText value={d.negotiation_error} /></span>
          </Field>
        )}
        <Field label={t('views.ibmMq.detail.traffic')}>
          <span className="num">
            {t('views.ibmMq.detail.trafficValue', {
              client: formatBytes(d.bytes_c2s),
              server: formatBytes(d.bytes_s2c),
            })}
          </span>
        </Field>
        <Field label={t('views.ibmMq.detail.end')}>{t(`views.ibmMq.detail.endKind.${c.end}`)}</Field>
      </dl>
    </Section>
  );
}

function Identity({ sessionId, detail: d }: { sessionId: string; detail: MqConnectionDetail }) {
  const { t } = useTranslation();
  const c = d.connection;
  return (
    <Section title={t('views.ibmMq.detail.identity')}>
      <dl className={DL}>
        {d.user_id !== null && (
          <Field label={t('views.ibmMq.detail.user')}>
            <Mono>{d.user_id}</Mono>
          </Field>
        )}
        {d.long_user_id !== null && d.long_user_id !== d.user_id && (
          <Field label={t('views.ibmMq.detail.longUser')}>
            <Mono>{d.long_user_id}</Mono>
          </Field>
        )}
        {d.password !== null && (
          <Field label={t('views.ibmMq.detail.password')} wide>
            <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
              <SecretValue value={d.password} label={t('views.ibmMq.detail.password')} />
              {d.password_len !== null && (
                <span className="num text-muted">
                  {t('views.ibmMq.detail.passwordLength', {
                    count: d.password_len,
                  })}
                </span>
              )}
              <Link to="/sessions/$sessionId/credentials" params={{ sessionId }} className="text-accent hover:underline">
                {t('views.ibmMq.detail.openCredentials')}
              </Link>
            </span>
          </Field>
        )}
        {d.csp_auth_type !== null && (
          <Field label={t('views.ibmMq.detail.csp')}>
            {t('views.ibmMq.detail.cspValue', {
              type: cspLabel(t, d.csp_auth_type),
            })}
          </Field>
        )}
        {c.appl_name !== null && (
          <Field label={t('views.ibmMq.detail.application')}>
            <CaptureText value={c.appl_name} />
            {d.appl_type_name !== null && <span className="text-muted">{` (${d.appl_type_name})`}</span>}
          </Field>
        )}
        {d.platform !== null && (
          <Field label={t('views.ibmMq.detail.platform')}>
            {t('views.ibmMq.detail.deduced', {
              platform: platformLabel(t, d.platform),
            })}
          </Field>
        )}
        <Field label={t('views.ibmMq.detail.mqconn')}>
          {c.conn_rc === null ? (
            <span className="text-muted">{t('views.ibmMq.detail.noConn')}</span>
          ) : (
            <span className={c.login === 'rejected' ? 'font-mono text-danger' : 'font-mono'}><CaptureText value={reasonText(c.conn_rc, c.conn_rc_name)} /></span>
          )}
        </Field>
        {d.conversations > 1 && (
          <Field label={t('views.ibmMq.detail.conversations')}>
            <span className="num">{formatCount(d.conversations)}</span>
          </Field>
        )}
        {d.alt_users.length > 0 && (
          <Field label={t('views.ibmMq.detail.altUsers')}>
            <Mono>{d.alt_users.join(', ')}</Mono>
          </Field>
        )}
      </dl>
    </Section>
  );
}

function Objects({ detail: d }: { detail: MqConnectionDetail }) {
  const { t } = useTranslation();
  if (d.objects.length === 0) return null;
  return (
    <Section title={t('views.ibmMq.detail.objects')}>
      <ul className="flex min-w-0 flex-col gap-1 text-meta">
        {d.objects.map((o, i) => (
          <li key={i} className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
            {o.name === null ? <span className="text-muted italic">{t('views.ibmMq.detail.object.other')}</span> : <Mono>{o.name}</Mono>}
            {o.qmgr !== '' && <Mono muted>{o.qmgr}</Mono>}
            {o.object_type !== null && <span className="text-muted">{objectTypeLabel(t, o.object_type)}</span>}
            <span className="num text-muted">
              {t('views.ibmMq.detail.object.activityValue', {
                put: formatCount(o.puts),
                got: formatCount(o.gets),
                bytes: formatByteCount(o.put_bytes + o.get_bytes),
              })}
            </span>
            {o.failures > 0 && <span className="num text-warning">{t('views.ibmMq.detail.object.failures', { count: o.failures })}</span>}
          </li>
        ))}
      </ul>
    </Section>
  );
}

/** Offset of an operation from the start of the connection (`+12.345 s`). */
function offset(t: TFunction, op: MqOperationInfo, start: number): string {
  return t('views.ibmMq.operation.offset', {
    seconds: formatNumber(Math.max(0, op.ts_us - start) / 1e6, 3),
  });
}

function OperationLine({ op, start, conversations }: { op: MqOperationInfo; start: number; conversations: boolean }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const failed = op.cc !== null && op.cc >= 2;
  const parts: string[] = [];
  if (op.message !== null) {
    parts.push(messageSize(op.message));
    const missing = missingBytes(op.message);
    if (missing > 0) parts.push(t('views.ibmMq.operation.missing', { count: missing }));
  }
  if (op.reply_ts_us !== null && op.ts_us !== op.reply_ts_us)
    parts.push(
      t('views.ibmMq.operation.delay', {
        delay: formatLatency(Math.max(0, op.reply_ts_us - op.ts_us)),
      }),
    );
  const object =
    op.object_name ??
    (op.object_source === 'unresolved' && op.hobj !== null ? t('views.ibmMq.operation.unresolved', { hobj: op.hobj }) : null);
  const line = (
    <>
      <span className="text-faint" title={formatTimestamp(op.ts_us)}>
        {offset(t, op, start)}
      </span>
      {conversations && <span className="text-muted">{` ${t('views.ibmMq.operation.conversation', { id: op.conversation })}`}</span>}{' '}
      <span className="font-semibold">{op.call_name ?? t('views.ibmMq.operation.message')}</span>
      {object !== null && (
        <>
          {' '}
          <span className={op.object_name === null ? 'text-muted' : 'text-accent'}><CaptureText value={object} /></span>
        </>
      )}
      {op.rc !== null && op.rc !== 0 && (
        <span className={failed ? 'text-danger' : 'text-warning'}>{` ${reasonText(op.rc, op.rc_name)}`}</span>
      )}
      {parts.length > 0 && <span className="text-muted">{` ${parts.join(', ')}`}</span>}
    </>
  );
  if (op.message === null) return <div className="min-w-0 py-0.5 pl-5">{line}</div>;
  return (
    <div className="min-w-0 py-0.5">
      <button
        type="button"
        aria-expanded={open}
        aria-label={t('views.ibmMq.operation.expand', { seq: op.seq })}
        onClick={() => {
          setOpen(!open);
        }}
        className="flex w-full min-w-0 items-start gap-1 text-left hover:bg-subtle/50"
      >
        <ChevronRight aria-hidden size={14} strokeWidth={1.75} className={`mt-0.5 shrink-0 text-faint ${open ? 'rotate-90' : ''}`} />
        <span className="min-w-0">{line}</span>
      </button>
      {open && (
        <div className="py-2 pl-5 font-sans">
          <MessageInfo message={op.message} />
        </div>
      )}
    </div>
  );
}

function Transcript({ sessionId, detail: d, ranged }: { sessionId: string; detail: MqConnectionDetail; ranged: boolean }) {
  const { t } = useTranslation();
  const c = d.connection;
  const operations = useIbmMqOperations(sessionId, c.flow_id, true);
  const [all, setAll] = useState(false);
  const loaded = operations.data?.pages.flatMap((p) => p.items) ?? [];
  const items = all ? loaded : loaded.slice(0, FIRST_OPERATIONS);
  const others = d.other_segments.reduce((n, s) => n + s.count, 0);
  const othersTitle = d.other_segments
    .map((s) =>
      t('views.ibmMq.detail.otherSegmentType', {
        type: s.segment_type,
        count: s.count,
      }),
    )
    .join(', ');
  return (
    <Section title={t('views.ibmMq.detail.transcript')}>
      <span className="text-meta text-faint">{ranged ? t('views.ibmMq.detail.rangeNote') : t('views.ibmMq.detail.transcriptNote')}</span>
      {operations.isPending ? (
        <Skeleton height={120} />
      ) : operations.isError ? (
        <ErrorState
          error={operations.error}
          message={t('views.ibmMq.detail.loadError')}
          onRetry={() => {
            void operations.refetch();
          }}
        />
      ) : items.length === 0 ? (
        <p className="text-meta text-muted">{t('views.ibmMq.detail.noOperation')}</p>
      ) : (
        <div
          role="log"
          aria-label={t('views.ibmMq.detail.transcriptLabel')}
          data-testid="ibm-mq-transcript"
          className="min-w-0 rounded-md border border-line bg-surface p-2 font-mono text-meta leading-5 break-words [overflow-wrap:anywhere]"
        >
          {items.map((op) => (
            <OperationLine key={op.id} op={op} start={c.first_ts_us} conversations={d.conversations > 1} />
          ))}
        </div>
      )}
      {items.length < loaded.length && (
        <ShowAll
          total={operations.data?.pages[0]?.total_estimate ?? loaded.length}
          onShow={() => {
            setAll(true);
          }}
        />
      )}
      {all && operations.hasNextPage && (
        <div>
          <Button
            variant="secondary"
            disabled={operations.isFetchingNextPage}
            onClick={() => {
              void operations.fetchNextPage();
            }}
          >
            {t('views.ibmMq.detail.loadMore')}
          </Button>
        </div>
      )}
      {d.operations_truncated && <p className="text-meta text-warning">{t('views.ibmMq.detail.storedNote')}</p>}
      {others > 0 && (
        <p className="text-meta text-muted" title={othersTitle}>
          {t('views.ibmMq.detail.otherSegments', { count: others })}
        </p>
      )}
      {d.malformed > 0 && <p className="text-meta text-danger">{t('views.ibmMq.detail.malformed', { count: d.malformed })}</p>}
      {d.gaps > 0 && <p className="text-meta text-warning">{t('views.ibmMq.detail.gaps', { count: d.gaps })}</p>}
    </Section>
  );
}
