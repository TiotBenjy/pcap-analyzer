import { getRouteApi, Link } from '@tanstack/react-router';
import type { EChartsCoreOption } from 'echarts/core';
import type { ColumnDef } from '@tanstack/react-table';
import type { TFunction } from 'i18next';
import { ArrowRight, FileText, FolderTree, KeyRound, Lock } from 'lucide-react';
import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useViewRange } from '../../app/timeRange';
import { NAV_ITEMS } from '../../app/nav';
import { useSession } from '../../api/sessionQueries';
import { useSmbAnnounces, useSmbAuth, useSmbStats } from '../../api/smbQueries';
import type { SmbAnnounceInfo } from '../../api/types/SmbAnnounceInfo';
import type { SmbAuthInfo } from '../../api/types/SmbAuthInfo';
import type { SmbStats } from '../../api/types/SmbStats';
import { osParts } from './osParts';
import { filterAnnounces, filterAuth } from './filter';
import { CHART_HEIGHT } from '../../charts/sizes';
import { Badge } from '../../components/Badge';
import { Card } from '../../components/Card';
import { Chart } from '../../components/Chart';
import { DonutTotal } from '../../components/DonutTotal';
import { DataTable } from '../../components/DataTable';
import { Endpoint } from '../../components/Endpoint';
import { ErrorState } from '../../components/ErrorState';
import { PageHeader } from '../../components/PageHeader';
import { SearchInput } from '../../components/SearchInput';
import { SegmentedControl } from '../../components/SegmentedControl';
import { Skeleton } from '../../components/Skeleton';
import { WholeSessionValue } from '../../components/WholeSession';
import { wholeSessionHeader } from '../../components/wholeSessionHeader';
import type { en } from '../../i18n/en';
import { formatCount } from '../../lib/format';
import { MD_QUERY, useMediaQuery } from '../../lib/useMediaQuery';
import { isViewable } from '../connections/session';
import { SessionGate } from '../connections/SessionGate';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

const route = getRouteApi('/sessions/$sessionId');

type Tab = 'announces' | 'auth';
type Smb = (typeof en)['views']['smb'];
type TokenKey<G extends 'roles' | 'kind' | 'signingState' | 'phase'> = `views.smb.${G}.${keyof Smb[G] & string}`;

/** Key of a stable backend token (role, kind, signing, phase) under `views.smb`. */
function tokenKey<G extends 'roles' | 'kind' | 'signingState' | 'phase'>(group: G, value: string): TokenKey<G> {
  return `views.smb.${group}.${value}` as TokenKey<G>;
}

/** Reads the `tab` query parameter from the hash location (`#/.../smb?tab=auth`). */
function initialTab(): string | null {
  if (typeof window === 'undefined') return null;
  const query = window.location.hash.split('?')[1] ?? '';
  return new URLSearchParams(query).get('tab');
}

/** Tab label with its count, once the count is known. */
function tabLabel(label: string, count: number | undefined): string {
  return count === undefined ? label : `${label} (${formatCount(count)})`;
}

/** Container width from which the OS legend sits beside the donut instead of below it. */
const LEGEND_SIDE_MIN_WIDTH = 1024;
/** The Credentials view is navigable only once implemented (task P3.7). */
const CREDENTIALS_ENABLED = NAV_ITEMS.some((i) => i.id === 'credentials' && i.enabled);

/** Width of an element followed with a ResizeObserver (0 before layout). */
function useElementWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (el === null) return;
    const ro = new ResizeObserver((entries) => setWidth(Math.round(entries[0]?.contentRect.width ?? 0)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

/** SMB view: announced-OS donut, host announcements and NTLM authentication sessions. */
export default function SmbView() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const session = useSession(sessionId);
  const viewable = isViewable(session.data);

  const stats = useSmbStats(sessionId, viewable);
  const announces = useSmbAnnounces(sessionId, viewable);
  const auth = useSmbAuth(sessionId, viewable);
  // The active tab is addressable (`?tab=auth`) so it can be linked to and captured.
  const [tab, setTab] = useState<Tab>(() => (initialTab() === 'auth' ? 'auth' : 'announces'));

  const total = stats.data === undefined ? null : stats.data.announce_count + stats.data.session_count;

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('nav.items.smb')}
        subtitle={session.data?.name ?? t('views.smb.subtitle')}
        {...(total === null ? {} : { count: <Badge>{formatCount(total)}</Badge> })}
      />
      <SessionGate session={session}>
        {stats.data !== undefined && <FilesNote stats={stats.data} sessionId={sessionId} />}
        <Card title={t('views.smb.osTitle')}>
          <OsChart query={stats} />
        </Card>
        <div className="flex flex-col gap-3">
          <div className="relative min-w-0 overflow-x-auto">
            <SegmentedControl
              hideLabel
              label={t('nav.items.smb')}
              value={tab}
              options={[
                // Counts once known: a pending query must not read as "(0)".
                {
                  value: 'announces',
                  label: tabLabel(t('views.smb.tabs.announces'), stats.data?.announce_count),
                },
                { value: 'auth', label: tabLabel(t('views.smb.tabs.auth'), stats.data?.auth_count) },
              ]}
              onChange={setTab}
            />
          </div>
          {tab === 'announces' ? (
            <AnnounceTable query={announces} />
          ) : (
            <AuthPanel query={auth} sessionId={sessionId} hasAuth={(stats.data?.auth_count ?? 0) > 0} />
          )}
        </div>
      </SessionGate>
    </div>
  );
}

interface Query<T> {
  isPending: boolean;
  isError: boolean;
  error: unknown;
  data: T | undefined;
  refetch: () => Promise<unknown>;
}
type ListQuery<T> = Query<{ items: T[]; truncated: boolean }>;

function OsChart({ query }: { query: Query<SmbStats> }) {
  const { t } = useTranslation();
  const data = query.data;
  const parts = useMemo(() => osParts(data?.os ?? []), [data]);
  const otherLabel = t('views.smb.osOther');
  const [boxRef, boxWidth] = useElementWidth<HTMLDivElement>();
  const side = boxWidth >= LEGEND_SIDE_MIN_WIDTH;

  const option = useMemo<EChartsCoreOption>(
    () => ({
      tooltip: { trigger: 'item' },
      series: [
        {
          type: 'pie',
          radius: ['45%', '72%'],
          center: ['50%', '50%'],
          avoidLabelOverlap: true,
          label: { show: false },
          data: parts.map((p) => ({
            name: p.label ?? otherLabel,
            value: p.count,
            itemStyle: { color: p.color },
          })),
        },
      ],
    }),
    [parts, otherLabel],
  );

  const empty = data !== undefined && data.os.length === 0;
  // Distinct hosts: one announced under two labels is in two slices but counted once.
  const total = Number(data?.os_hosts ?? 0);
  return (
    <div ref={boxRef} className={`flex min-w-0 flex-col gap-4 ${side ? 'sm:flex-row sm:items-center' : ''}`}>
      <div className={`relative min-w-0 ${side ? 'sm:w-1/2' : ''}`}>
        <Chart
          option={option}
          height={CHART_HEIGHT.donut}
          ariaLabel={t('views.smb.osTitle')}
          loading={query.isPending}
          error={query.isError ? t('views.smb.loadError') : null}
          onRetry={() => void query.refetch()}
          empty={empty}
          emptyText={t('views.smb.osEmpty')}
        />
        {/* Total in the middle of the donut (docs/UI_GUIDELINES.md). */}
        {data !== undefined && !empty && !query.isError && (
          <DonutTotal value={total} unit={t('views.smb.osTotal', { count: total })} top="50%" />
        )}
      </div>
      {!empty && (
        <ul className={`flex min-w-0 flex-col gap-2 ${side ? 'sm:w-1/2' : ''}`} data-testid="os-legend">
          {parts.map((p) => (
            <li key={p.label ?? ''} className="flex min-w-0 items-center gap-2">
              <span aria-hidden className="size-3 shrink-0 rounded-sm" style={{ backgroundColor: p.color }} />
              {p.label === null ? (
                <span className="min-w-0 flex-1 truncate text-muted">{otherLabel}</span>
              ) : (
                <span className="min-w-0 flex-1 truncate" title={visibleText(p.label)}>
                  <CaptureText value={p.label} />
                </span>
              )}
              <span className="num shrink-0 text-muted">{t('views.smb.osServers', { count: p.count })}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Files read or written over SMB and encrypted sessions, when there are any. */
function FilesNote({ stats, sessionId }: { stats: SmbStats; sessionId: string }) {
  const { t } = useTranslation();
  const files = Number(stats.file_count);
  const encrypted = Number(stats.encrypted_session_count);
  if (!stats.files_analyzed)
    return (
      <div role="note" className="flex min-w-0 items-start gap-3 rounded-lg border border-line bg-surface px-3 py-2 text-meta sm:px-4" data-testid="smb-files">
        <FileText aria-hidden size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-muted" />
        <span className="min-w-0 text-muted">{t('views.smb.files.notAnalyzed')}</span>
      </div>
    );
  if (files === 0 && encrypted === 0) return null;
  return (
    <div role="note" className="flex min-w-0 flex-col gap-1.5 rounded-lg border border-line bg-surface px-3 py-2 text-meta sm:px-4" data-testid="smb-files">
      {files > 0 && (
        <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
          <FileText aria-hidden size={16} strokeWidth={1.75} className="shrink-0 text-muted" />
          <span className="min-w-0">{t('views.smb.files.summary', { count: files })}</span>
          <span className="num text-muted">{t('views.smb.files.stored', { count: Number(stats.stored_file_count) })}</span>
          {Number(stats.incomplete_file_count) > 0 && (
            <span className="num text-muted">{t('views.smb.files.incomplete', { count: Number(stats.incomplete_file_count) })}</span>
          )}
          {Number(stats.stored_file_count) > 0 && (
            <span className="flex flex-wrap items-center gap-3">
              <Link to="/sessions/$sessionId/documents" params={{ sessionId }} className="font-medium text-accent hover:underline">
                {t('views.smb.files.toDocuments')}
              </Link>
              <Link to="/sessions/$sessionId/pictures" params={{ sessionId }} className="font-medium text-accent hover:underline">
                {t('views.smb.files.toPictures')}
              </Link>
            </span>
          )}
        </div>
      )}
      {encrypted > 0 && (
        <div className="flex min-w-0 items-start gap-3">
          <Lock aria-hidden size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-muted" />
          <span className="min-w-0 text-muted">{t('views.smb.files.encrypted', { count: encrypted })}</span>
        </div>
      )}
    </div>
  );
}

function Encrypted({ count }: { count: number }) {
  const { t } = useTranslation();
  if (count === 0) return null;
  return (
    <Badge tone="neutral" title={t('views.smb.auth.encryptedTitle')}>
      {t('views.smb.auth.encrypted')}
    </Badge>
  );
}

function Block<T>({ query, children }: { query: ListQuery<T>; children: (items: T[]) => ReactNode }) {
  const { t } = useTranslation();
  if (query.isPending)
    return (
      <div className="flex flex-col gap-2 p-3 sm:p-4" aria-busy="true">
        <span className="sr-only">{t('common.loading')}</span>
        <Skeleton height={32} />
        <Skeleton height={32} />
      </div>
    );
  if (query.isError || query.data === undefined)
    return <ErrorState error={query.error} message={t('views.smb.loadError')} onRetry={() => void query.refetch()} />;
  return <>{children(query.data.items)}</>;
}

function Roles({ roles }: { roles: readonly string[] }) {
  const { t } = useTranslation();
  if (roles.length === 0) return <span className="text-muted">-</span>;
  return (
    <span className="flex min-w-0 flex-wrap gap-1">
      {roles.map((r) => {
        const label = t(tokenKey('roles', r), { defaultValue: r });
        // Contained in its cell: a long role is cut with its full name in the tooltip.
        return (
          <Badge key={r} tone="neutral" title={label} className="max-w-full min-w-0 overflow-hidden">
            <span className="truncate"><CaptureText value={label} /></span>
          </Badge>
        );
      })}
    </span>
  );
}

function Name({ announce }: { announce: SmbAnnounceInfo }) {
  const { t } = useTranslation();
  return (
    <span className="flex min-w-0 items-center gap-1.5">
      <span className="truncate font-mono text-meta"><CaptureText value={announce.server_name} /></span>
      <Badge tone="neutral">{t(tokenKey('kind', announce.kind), { defaultValue: announce.kind })}</Badge>
    </span>
  );
}

/** Columns of the host announcements; a card shows the count on its first line, the roles on a line of their own. */
function announceColumns(t: TFunction, ranged: boolean, wide: boolean): ColumnDef<SmbAnnounceInfo, unknown>[] {
  const times = (a: SmbAnnounceInfo) => t('views.smb.announce.times', { count: Number(a.announce_count) });
  // Under a range the count column widens for "Whole session" (48 px): the name, source, OS and
  // roles give that room, not the comment, which would be cut to a word (990 px in both cases).
  const size = (normal: number, under: number) => (ranged ? under : normal);
  return [
    {
      id: 'name',
      header: t('views.smb.announce.server'),
      accessorFn: (a) => a.server_name,
      size: size(145, 137),
      meta: { card: 'title' },
      cell: ({ row }) => <Name announce={row.original} />,
    },
    {
      id: 'source',
      header: t('views.smb.announce.source'),
      size: size(120, 112),
      cell: ({ row }) => <Endpoint endpoint={row.original.source} />,
    },
    {
      id: 'destination',
      header: t('views.smb.announce.destination'),
      accessorFn: (a) => a.dst_name,
      size: 130,
      cell: ({ row }) => (
        <span data-testid="truncatable" className="block truncate font-mono text-meta" title={visibleText(row.original.dst_name)}>
          <CaptureText value={row.original.dst_name} />
        </span>
      ),
    },
    {
      id: 'os',
      header: t('views.smb.announce.os'),
      accessorFn: (a) => a.os_label,
      size: size(200, 176),
      cell: ({ row }) => {
        const a = row.original;
        return (
          <span data-testid="truncatable" className="block truncate" title={visibleText(`${a.os_label} (${a.os_version})`)}>
            <CaptureText value={a.os_label} />
          </span>
        );
      },
    },
    {
      id: 'roles',
      header: t('views.smb.announce.roles'),
      size: size(170, 162),
      meta: { card: 'block' },
      cell: ({ row }) => <Roles roles={row.original.roles} />,
    },
    {
      id: 'comment',
      header: t('views.smb.announce.comment'),
      accessorFn: (a) => a.comment,
      size: 145,
      cell: ({ row }) =>
        row.original.comment === '' ? null : (
          <span data-testid="truncatable" className="block truncate text-muted" title={visibleText(row.original.comment)}>
            <CaptureText value={row.original.comment} />
          </span>
        ),
    },
    {
      id: 'count',
      // Folded per host: under a range the count stays that of the session.
      header: wholeSessionHeader(t('views.smb.announce.count'), ranged),
      accessorFn: (a) => Number(a.announce_count),
      size: size(80, 128),
      meta: { align: 'right', card: 'action' },
      cell: ({ row }) =>
        wide ? (
          formatCount(row.original.announce_count)
        ) : (
          <WholeSessionValue ranged={ranged} className="num justify-end text-meta text-muted">
            {times(row.original)}
          </WholeSessionValue>
        ),
    },
  ];
}

function AnnounceTable({ query }: { query: ListQuery<SmbAnnounceInfo> }) {
  const { t } = useTranslation();
  const wide = useMediaQuery(MD_QUERY);
  const ranged = useViewRange() !== null;
  const columns = useMemo(() => announceColumns(t, ranged, wide), [t, ranged, wide]);
  const [search, setSearch] = useState('');
  const shown = useMemo(() => filterAnnounces(query.data?.items ?? [], search), [query.data, search]);
  const searched = search.trim() !== '';
  return (
    <Card flush filters={
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.smb.announce.search')} />
        </div>
      }>
      <Block query={query}>
        {(items) => (
          <>
            <TruncatedNote shown={query.data?.truncated === true} text={t('views.smb.announce.truncated', { count: items.length })} />
            <DataTable
            columns={columns}
            data={shown}
            getRowId={(a) => `${a.source.ip}-${a.server_name}-${a.dst_name}`}
            ariaLabel={t('views.smb.announce.label')}
            emptyText={searched ? t('views.smb.announce.noMatch') : t('views.smb.announce.empty')}
            emptyIcon={FolderTree}
            cards
          />
          </>
        )}
      </Block>
    </Card>
  );
}

/**
 * The lists are loaded whole up to a bound (`fetchAll`) and searched in the page: past the bound,
 * say so, or a search would claim that nothing matches.
 */
function TruncatedNote({ shown, text }: { shown: boolean; text: string }) {
  if (!shown) return null;
  return (
    <p role="status" className="border-b border-line px-3 py-2 text-meta text-muted sm:px-4">
      {text}
    </p>
  );
}

function Signing({ value }: { value: string }) {
  const { t } = useTranslation();
  return (
    <Badge tone={value === 'required' ? 'success' : 'neutral'}>{t(tokenKey('signingState', value), { defaultValue: value })}</Badge>
  );
}

function Phase({ value }: { value: string | null }) {
  const { t } = useTranslation();
  if (value === null) return <span className="text-muted">-</span>;
  return <Badge tone="warning">{t(tokenKey('phase', value), { defaultValue: value })}</Badge>;
}

function authColumns(t: TFunction, wide: boolean): ColumnDef<SmbAuthInfo, unknown>[] {
  const accountText = (s: SmbAuthInfo) => [s.domain, s.account].filter((v) => v !== null && v !== '').join(' / ') || '-';
  return [
    {
      id: 'client',
      header: t('views.smb.auth.client'),
      size: 170,
      meta: { card: 'title' },
      // A card reads "client -> server" on its first line; the table has a column for each.
      cell: ({ row }) =>
        wide ? (
          <Endpoint endpoint={row.original.client} port={row.original.client_port} />
        ) : (
          <span className="flex min-w-0 items-center gap-1.5 font-normal">
            <Endpoint endpoint={row.original.client} port={row.original.client_port} />
            <ArrowRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0 text-faint" />
            <Endpoint endpoint={row.original.server} port={row.original.server_port} />
          </span>
        ),
    },
    {
      id: 'server',
      header: t('views.smb.auth.server'),
      size: 170,
      meta: { card: 'hidden' },
      cell: ({ row }) => <Endpoint endpoint={row.original.server} port={row.original.server_port} />,
    },
    {
      id: 'protocol',
      header: t('views.smb.auth.protocol'),
      accessorFn: (s) => s.dialect ?? s.protocol,
      size: 160,
      cell: ({ row }) => {
        const s = row.original;
        return (
          // The badge goes under the dialect rather than cutting it.
          <span className="flex min-w-0 flex-wrap items-center gap-1 text-meta">
            <span data-testid="truncatable" className="max-w-full truncate" title={visibleText(s.dialect ?? s.protocol)}>
              <CaptureText value={s.dialect ?? s.protocol.toUpperCase()} />
            </span>
            <Encrypted count={s.encrypted} />
          </span>
        );
      },
    },
    {
      id: 'domain',
      header: t('views.smb.auth.domain'),
      accessorFn: (s) => s.domain ?? '',
      size: 125,
      meta: { card: 'hidden' },
      cell: ({ row }) => <MonoText value={row.original.domain ?? ''} />,
    },
    {
      id: 'account',
      header: t('views.smb.auth.account'),
      accessorFn: (s) => s.account ?? '',
      size: 125,
      // A card shows "domain / account" under this label.
      cell: ({ row }) => <MonoText value={wide ? (row.original.account ?? '') : accountText(row.original)} />,
    },
    {
      id: 'signing',
      header: t('views.smb.auth.signing'),
      accessorFn: (s) => s.signing,
      size: 110,
      cell: ({ row }) => <Signing value={row.original.signing} />,
    },
    {
      id: 'phase',
      header: t('views.smb.auth.phase'),
      accessorFn: (s) => s.ntlm_phase ?? '',
      size: 130,
      cell: ({ row }) => <Phase value={row.original.ntlm_phase} />,
    },
  ];
}

function MonoText({ value }: { value: string }) {
  return (
    <span data-testid="truncatable" className="block truncate font-mono text-meta" title={visibleText(value)}>
      <CaptureText value={value} />
    </span>
  );
}

function AuthPanel({ query, sessionId, hasAuth }: { query: ListQuery<SmbAuthInfo>; sessionId: string; hasAuth: boolean }) {
  const { t } = useTranslation();
  const wide = useMediaQuery(MD_QUERY);
  const columns = useMemo(() => authColumns(t, wide), [t, wide]);
  const [search, setSearch] = useState('');
  const shown = useMemo(() => filterAuth(query.data?.items ?? [], search), [query.data, search]);
  const searched = search.trim() !== '';
  return (
    <div className="flex flex-col gap-2">
      {hasAuth && (
        <div role="note" className="flex min-w-0 items-start gap-2 rounded-lg border border-line bg-surface px-3 py-2 text-meta sm:px-4">
          <KeyRound aria-hidden size={16} strokeWidth={1.75} className="mt-0.5 shrink-0 text-muted" />
          <p className="min-w-0 flex-1 text-muted">{t('views.smb.auth.note')}</p>
          {CREDENTIALS_ENABLED && (
            <Link to="/sessions/$sessionId/credentials" params={{ sessionId }} className="shrink-0 font-medium text-accent hover:underline">
              {t('views.smb.auth.toCredentials')}
            </Link>
          )}
        </div>
      )}
      <Card flush filters={
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.smb.auth.search')} />
        </div>
      }>
        <Block query={query}>
          {(items) => (
            <>
              <TruncatedNote shown={query.data?.truncated === true} text={t('views.smb.auth.truncated', { count: items.length })} />
              <DataTable
              columns={columns}
              data={shown}
              getRowId={(s) => String(s.flow_id)}
              ariaLabel={t('views.smb.auth.label')}
              emptyText={searched ? t('views.smb.auth.noMatch') : t('views.smb.auth.empty')}
              emptyIcon={KeyRound}
              cards
            />
            </>
          )}
        </Block>
      </Card>
    </div>
  );
}
