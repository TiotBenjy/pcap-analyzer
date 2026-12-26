import { getRouteApi } from '@tanstack/react-router';
import type { ColumnDef } from '@tanstack/react-table';
import { CircleAlert, FileKey, Hourglass, Lock, ShieldAlert, ShieldOff, TriangleAlert } from 'lucide-react';
import { type ReactNode, useDeferredValue, useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSession } from '../../api/sessionQueries';
import type { TlsSessionFilters } from '../../api/tls';
import { useTlsSessions, useTlsStats } from '../../api/tlsQueries';
import type { TlsSessionItem } from '../../api/types/TlsSessionItem';
import type { TlsStats } from '../../api/types/TlsStats';
import type { ChartEvents } from '../../charts/EChartsRenderer';
import { OTHER_COLOR } from '../../charts/palette';
import { CHART_HEIGHT } from '../../charts/sizes';
import { Badge } from '../../components/Badge';
import { type BarItem, BarList } from '../../components/BarList';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { Chart } from '../../components/Chart';
import { DonutTotal } from '../../components/DonutTotal';
import { DataTable } from '../../components/DataTable';
import { EmptyState } from '../../components/EmptyState';
import { Endpoint } from '../../components/Endpoint';
import { ErrorState } from '../../components/ErrorState';
import { SessionProblemCard } from '../../components/SessionProblemCard';
import { FilterBar } from '../../components/FilterBar';
import { PageHeader } from '../../components/PageHeader';
import { SegmentedControl } from '../../components/SegmentedControl';
import { Skeleton } from '../../components/Skeleton';
import { StatCard } from '../../components/StatCard';
import { formatCount, formatPercent, sameLocalDay } from '../../lib/format';
import { MD_QUERY, useMediaQuery } from '../../lib/useMediaQuery';
import { useTheme } from '../../theme/theme';
import { CertificatesPanel } from './CertificatesPanel';
import { IssueBadges, MonoValue, SuiteName, WeakDot } from './parts';
import { SessionDetail } from './SessionDetail';
import {
  buildMatrixOption,
  buildVersionsOption,
  matrixHeight,
  matrixVersions,
  suiteFullName,
  suiteOfRow,
  suiteRowLabel,
  type TlsChartFormat,
  versionOfPie,
  VERSIONS_CENTER_Y,
  versionsTotal,
} from './tlsCharts';
import { isWeakness, suiteLabel, versionLabel, versionTone } from './tlsFormat';
import { Timestamp } from '../../components/Timestamp';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';
import { isViewable } from '../connections/session';

const route = getRouteApi('/sessions/$sessionId');

/** Key of the "other suites" bar. */
const OTHER_SUITES = 'other';
/** Value of the "all versions" segment. */
const ANY = 'any';
/** From this width every column of the sessions table fits; below, secondary ones are hidden. */
const WIDE_TABLE_QUERY = '(min-width: 1800px)';

type Tab = 'sessions' | 'certificates';

/** SSL/TLS view (docs/specs/tls.md): charts, filters, sessions table and certificates. */
export default function TlsView() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const session = useSession(sessionId);
  const state = session.data?.state;
  const viewable = isViewable(session.data);
  const stats = useTlsStats(sessionId, viewable);
  const [tab, setTab] = useState<Tab>('sessions');

  let content: ReactNode;
  if (session.isError || stats.isError) {
    content = (
      <Card>
        <ErrorState
          error={session.error ?? stats.error}
          message={t('views.tls.loadError')}
          onRetry={() => {
            void session.refetch();
            void stats.refetch();
          }}
        />
      </Card>
    );
  } else if (state === 'importing') {
    content = (
      <Card>
        <EmptyState icon={Hourglass} title={t('views.tls.importingTitle')} description={t('views.tls.importingText')} />
      </Card>
    );
  } else if (session.data?.problem !== undefined) {
    content = <SessionProblemCard problem={session.data.problem} onRetry={() => void session.refetch()} />;
  } else if (state === 'failed') {
    content = (
      <Card>
        <EmptyState
          icon={CircleAlert}
          title={t('views.tls.failedTitle')}
          description={session.data?.state_detail ?? t('views.tls.failedText')}
        />
      </Card>
    );
  } else if (stats.data === undefined) {
    content = (
      <div className="flex flex-col gap-4" aria-busy="true">
        <span className="sr-only">{t('common.loading')}</span>
        <Skeleton height={88} />
        <Skeleton height={CHART_HEIGHT.donut} />
      </div>
    );
  } else if (stats.data.sessions === 0) {
    content = (
      <Card>
        <EmptyState icon={Lock} title={t('views.tls.empty')} />
      </Card>
    );
  } else {
    const oneDay =
      session.data?.first_ts_us != null &&
      session.data.last_ts_us != null &&
      sameLocalDay(session.data.first_ts_us, session.data.last_ts_us);
    content = (
      <>
        <StatBand stats={stats.data} />
        <SegmentedControl
          hideLabel
          label={t('views.tls.tabs.label')}
          value={tab}
          options={[
            { value: 'sessions', label: t('views.tls.tabs.sessions') },
            { value: 'certificates', label: t('views.tls.tabs.certificates', { count: stats.data.certificates }) },
          ]}
          onChange={setTab}
        />
        {tab === 'sessions' ? (
          <SessionsPanel sessionId={sessionId} stats={stats.data} oneDay={oneDay} />
        ) : (
          <CertificatesPanel sessionId={sessionId} enabled={viewable} total={stats.data.certificates} />
        )}
      </>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('nav.items.tls')}
        subtitle={session.data?.name ?? t('views.tls.subtitle')}
        {...(stats.data === undefined ? {} : { count: <Badge>{formatCount(stats.data.sessions)}</Badge> })}
      />
      {content}
    </div>
  );
}

function StatBand({ stats }: { stats: TlsStats }) {
  const { t } = useTranslation();
  return (
    <section
      aria-label={t('views.tls.stat.sessions')}
      data-testid="tls-summary"
      className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5"
    >
      <StatCard icon={Lock} label={t('views.tls.stat.sessions')} value={formatCount(stats.sessions)} />
      <StatCard icon={TriangleAlert} label={t('views.tls.stat.weak')} value={formatCount(stats.weak_sessions)} />
      <StatCard icon={ShieldAlert} label={t('views.tls.stat.certIssues')} value={formatCount(stats.cert_issue_sessions)} />
      <StatCard
        icon={ShieldOff}
        label={t('views.tls.stat.encrypted')}
        value={formatCount(stats.encrypted_cert_sessions)}
        hint={t('views.tls.stat.encryptedHint')}
      />
      <StatCard icon={FileKey} label={t('views.tls.stat.certificates')} value={formatCount(stats.certificates)} />
    </section>
  );
}

interface VersionFilterProps {
  value: string;
  options: readonly { value: string; label: string }[];
  onChange: (value: string) => void;
}

/**
 * Version filter: segmented from 768 px; below, a native list on a line of its own, like the suite
 * list (four or five segments do not fit on one line of a phone).
 */
function VersionFilter({ value, options, onChange }: VersionFilterProps) {
  const { t } = useTranslation();
  const wide = useMediaQuery(MD_QUERY);
  const id = useId();
  if (wide) return <SegmentedControl hideLabel label={t('views.tls.filters.version')} value={value} options={options} onChange={onChange} />;
  return (
    <>
      <label htmlFor={id} className="sr-only">
        {t('views.tls.filters.version')}
      </label>
      <select
        id={id}
        data-testid="tls-version-select"
        value={value}
        onChange={(e) => {
          onChange(e.target.value);
        }}
        className="h-8 w-full min-w-0 rounded-md border border-line bg-surface px-2 text-body"
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </>
  );
}

function useChartFormat(): TlsChartFormat {
  const { t, i18n } = useTranslation();
  return useMemo(() => {
    return {
      version: (v) => versionLabel(v) ?? t('views.tls.charts.noServerHello'),
      share: (count, total) => t('views.tls.charts.share', { count, pct: formatPercent(total === 0 ? 0 : count / total, 1, i18n.language) }),
      other: t('common.other'),
      sessions: (count) => t('views.tls.charts.sessions', { count }),
      weak: (w) => (isWeakness(w) ? t(`views.tls.weak.${w}`) : t('views.tls.weak.other')),
      count: (n) => formatCount(n, i18n.language),
    };
  }, [t, i18n.language]);
}

interface PanelProps {
  sessionId: string;
  stats: TlsStats;
  oneDay: boolean;
}

function SessionsPanel({ sessionId, stats, oneDay }: PanelProps) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDeferredValue(search);
  const [version, setVersion] = useState<number | undefined>(undefined);
  const [suite, setSuite] = useState<number | undefined>(undefined);
  const [weak, setWeak] = useState(false);
  const [certIssues, setCertIssues] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const filters: TlsSessionFilters = { version, suite, q, weak, certIssues };
  const list = useTlsSessions(sessionId, filters, true);
  const fmt = useChartFormat();
  const suiteId = useId();
  const { theme } = useTheme();
  const wideTable = useMediaQuery(WIDE_TABLE_QUERY);

  const versionsOption = useMemo(() => buildVersionsOption(stats, fmt), [stats, fmt]);
  const versionCount = versionsTotal(stats);
  const suiteItems = useMemo<BarItem[]>(() => {
    const total = stats.suites.reduce((n, x) => n + x.count, 0);
    return stats.suites.map((x) => {
      const name = suiteFullName(x, fmt.other);
      return {
        key: x.suite === null ? OTHER_SUITES : String(x.suite),
        label: suiteRowLabel(x, fmt.other),
        title: [name, fmt.share(x.count, total), ...(x.weak === null ? [] : [fmt.weak(x.weak)])].join('\n'),
        lead: x.weak === null ? <span aria-hidden className="inline-block size-2 shrink-0" /> : <WeakDot weak={x.weak} />,
        ...(x.weak === null ? {} : { leadLabel: fmt.weak(x.weak) }),
        value: x.count,
        valueText: fmt.count(x.count),
        ...(x.suite === null ? { color: OTHER_COLOR } : {}),
        mono: true,
        truncate: 'middle',
        muted: x.suite === null,
        selectable: x.suite !== null,
        active: x.suite !== null && x.suite === suite,
      };
    });
  }, [stats, fmt, suite]);
  const matrixOption = useMemo(() => buildMatrixOption(stats, fmt, theme === 'dark'), [stats, fmt, theme]);
  const columnsOfMatrix = useMemo(() => matrixVersions(stats), [stats]);

  const pieEvents = useMemo<ChartEvents>(
    () => ({
      click: (params) => {
        const v = versionOfPie(params);
        if (v !== undefined) setVersion((cur) => (cur === v ? undefined : v));
      },
    }),
    [],
  );
  const matrixEvents = useMemo<ChartEvents>(
    () => ({
      click: (params) => {
        const value = (params as { value?: unknown }).value;
        if (!Array.isArray(value)) return;
        const [x, y] = value as [number, number];
        const v = columnsOfMatrix[x];
        const s = suiteOfRow(stats, y);
        setVersion(v ?? undefined);
        setSuite(s);
      },
    }),
    [stats, columnsOfMatrix],
  );

  const columns = useSessionColumns(oneDay, wideTable);
  const filtered = version !== undefined || suite !== undefined || q !== '' || weak || certIssues;
  const selectedItem = list.data?.items.find((s) => s.id === selected);
  const suiteCount = stats.suites.length;

  let table: ReactNode;
  if (list.isPending) table = <Skeleton height={160} />;
  else if (list.isError)
    table = (
      <ErrorState
        error={list.error}
        message={t('views.tls.loadError')}
        onRetry={() => {
          void list.refetch();
        }}
      />
    );
  else
    table = (
      <>
        <DataTable
          columns={columns}
          data={list.data.items}
          getRowId={(s) => s.id}
          ariaLabel={t('views.tls.table.label')}
          cards
          emptyText={t('views.tls.table.empty')}
          onRowClick={(s) => {
            setSelected((cur) => (cur === s.id ? null : s.id));
          }}
        />
        {list.data.truncated && (
          <p className="border-t border-line px-3 py-2 text-meta text-muted sm:px-4">
            {t('views.tls.table.truncated', { count: list.data.items.length })}
          </p>
        )}
      </>
    );

  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr))]">
        <Card title={t('views.tls.charts.versions')}>
          <div className="relative">
            <Chart
              option={versionsOption}
              height={CHART_HEIGHT.donut}
              ariaLabel={t('views.tls.charts.versionsLabel')}
              onEvents={pieEvents}
            />
            {versionCount > 0 && (
              <DonutTotal
                value={versionCount}
                unit={t('views.tls.charts.sessionsUnit', { count: versionCount })}
                top={`${VERSIONS_CENTER_Y}%`}
              />
            )}
          </div>
        </Card>
        <Card title={t('views.tls.charts.suites')}>
          <div className="flex flex-col gap-2">
            <BarList
              items={suiteItems}
              ariaLabel={t('views.tls.charts.suitesLabel')}
              onSelect={(key) => {
                const id = Number(key);
                setSuite((cur) => (cur === id ? undefined : id));
              }}
              selectLabel={(item) => t('views.tls.charts.filterSuite', { suite: item.label })}
            />
            {stats.suites.some((s) => s.weak !== null) && (
              <p className="text-meta text-muted">{t('views.tls.charts.weakNote')}</p>
            )}
          </div>
        </Card>
      </div>

      {suiteCount > 0 && (
        <Card title={t('views.tls.charts.matrix')}>
          <Chart
            option={matrixOption}
            height={matrixHeight(suiteCount)}
            ariaLabel={t('views.tls.charts.matrixLabel')}
            onEvents={matrixEvents}
          />
        </Card>
      )}

      <Card
        title={t('views.tls.table.label')}
        filters={
          <div className="flex min-w-0 flex-wrap items-center gap-2" data-testid="tls-filters">
            <FilterBar
              filters={[
                { id: 'weak', label: t('views.tls.filters.weak'), count: stats.weak_sessions, active: weak },
                {
                  id: 'certIssues',
                  label: t('views.tls.filters.certIssues'),
                  count: stats.cert_issue_sessions,
                  active: certIssues,
                },
              ]}
              onToggle={(id, active) => {
                if (id === 'weak') setWeak(active);
                else setCertIssues(active);
              }}
              search={search}
              onSearch={setSearch}
              searchPlaceholder={t('views.tls.filters.search')}
            />
            <VersionFilter
              value={version === undefined ? ANY : String(version)}
              options={[
                { value: ANY, label: t('views.tls.filters.anyVersion') },
                ...stats.versions
                  .filter((v) => v.version !== null)
                  .map((v) => ({ value: String(v.version), label: versionLabel(v.version) ?? '' })),
              ]}
              onChange={(v) => {
                setVersion(v === ANY ? undefined : Number(v));
              }}
            />
            {/* Up to 15 long names: a native list stays usable on every width. */}
            <label htmlFor={suiteId} className="sr-only">
              {t('views.tls.filters.suite')}
            </label>
            <select
              id={suiteId}
              value={suite ?? ''}
              onChange={(e) => {
                setSuite(e.target.value === '' ? undefined : Number(e.target.value));
              }}
              className="h-8 w-full min-w-0 rounded-md border border-line bg-surface px-2 text-body sm:w-auto sm:max-w-72"
            >
              <option value="">{t('views.tls.filters.anySuite')}</option>
              {stats.suites
                .filter((s) => s.suite !== null)
                .map((s) => (
                  <option key={s.suite} value={s.suite ?? ''}>
                    {`${suiteLabel(s.name, s.suite)} (${formatCount(s.count)})`}
                  </option>
                ))}
            </select>
            {filtered && (
              <Button
                variant="ghost"
                onClick={() => {
                  setSearch('');
                  setVersion(undefined);
                  setSuite(undefined);
                  setWeak(false);
                  setCertIssues(false);
                }}
              >
                {t('views.tls.filters.clear')}
              </Button>
            )}
          </div>
        }
        flush
      >
        {table}
      </Card>

      {selectedItem !== undefined && (
        <SessionDetail
          key={selectedItem.id}
          sessionId={sessionId}
          item={selectedItem}
          onClose={() => {
            setSelected(null);
          }}
        />
      )}
    </div>
  );
}

/**
 * Columns of the sessions table. Below `WIDE_TABLE_QUERY`, client, ALPN and JA3 are hidden (they
 * are in the details; JA4 stays, the newer fingerprint) and the others narrower, so that JA4 and
 * the certificate name stay readable.
 */
function useSessionColumns(oneDay: boolean, wide: boolean): ColumnDef<TlsSessionItem, unknown>[] {
  const { t } = useTranslation();
  return useMemo<ColumnDef<TlsSessionItem, unknown>[]>(() => {
    const all: ColumnDef<TlsSessionItem, unknown>[] = [
      {
        id: 'time',
        accessorFn: (s) => s.ts_us,
        header: t('views.tls.table.col.time'),
        size: oneDay ? 88 : 168,
        cell: ({ row }) => <Timestamp us={row.original.ts_us} withDate={!oneDay} />,
      },
      {
        id: 'client',
        accessorFn: (s) => s.client_ip,
        header: t('views.tls.table.col.client'),
        size: 168,
        cell: ({ row }) => <Endpoint endpoint={row.original.client_ip} port={row.original.client_port} className="text-meta" />,
      },
      {
        id: 'server',
        meta: { card: 'title' },
        accessorFn: (s) => s.server_ip,
        header: t('views.tls.table.col.server'),
        size: 168,
        cell: ({ row }) => <Endpoint endpoint={row.original.server_ip} port={row.original.server_port} className="text-meta" />,
      },
      {
        id: 'sni',
        accessorFn: (s) => s.sni ?? '',
        header: t('views.tls.table.col.sni'),
        size: 160,
        cell: ({ row }) => {
          const sni = row.original.sni ?? '';
          return (
            <span data-testid="truncatable" title={visibleText(sni)} className="block truncate">
              <CaptureText value={sni} />
            </span>
          );
        },
      },
      {
        id: 'version',
        meta: { card: 'title' },
        accessorFn: (s) => s.version ?? 0,
        header: t('views.tls.table.col.version'),
        size: 84,
        cell: ({ row }) => {
          const label = versionLabel(row.original.version);
          return label === null ? null : <Badge tone={versionTone(row.original.version)}>{label}</Badge>;
        },
      },
      {
        id: 'suite',
        accessorFn: (s) => s.cipher_name ?? '',
        header: t('views.tls.table.col.suite'),
        size: 234,
        cell: ({ row }) =>
          row.original.cipher_suite === null ? null : (
            <SuiteName name={row.original.cipher_name} id={row.original.cipher_suite} weak={row.original.cipher_weak} />
          ),
      },
      {
        id: 'alpn',
        accessorFn: (s) => s.alpn ?? '',
        header: t('views.tls.table.col.alpn'),
        size: 80,
        cell: ({ row }) => {
          const alpn = row.original.alpn ?? row.original.alpn_offered.join(', ');
          const offered = row.original.alpn === null && alpn !== '';
          return (
            <span data-testid="truncatable" title={visibleText(alpn)} className={offered ? 'block truncate text-faint' : 'block truncate'}>
              <CaptureText value={alpn} />
            </span>
          );
        },
      },
      {
        id: 'ja3',
        accessorFn: (s) => s.ja3_hash ?? '',
        header: t('views.tls.table.col.ja3'),
        size: 140,
        cell: ({ row }) =>
          row.original.ja3_hash === null ? null : (
            <MonoValue value={row.original.ja3_hash} name={t('views.tls.table.col.ja3')} />
          ),
      },
      {
        id: 'ja4',
        // Truncated with a copy button: 30 px go to the certificate name (P7.7).
        accessorFn: (s) => s.ja4 ?? '',
        header: t('views.tls.table.col.ja4'),
        size: 160,
        cell: ({ row }) =>
          row.original.ja4 === null ? null : <MonoValue value={row.original.ja4} name={t('views.tls.table.col.ja4')} />,
      },
      {
        id: 'certificate',
        accessorFn: (s) => s.leaf_subject_cn ?? '',
        header: t('views.tls.table.col.certificate'),
        size: 250,
        cell: ({ row }) => <CertificateCell item={row.original} />,
      },
    ];
    return all
      .filter((c) => wide || (c.id !== 'client' && c.id !== 'alpn' && c.id !== 'ja3'))
      .map((c) => {
        const narrow = c.id === undefined ? undefined : NARROW_SIZES[c.id];
        return wide || narrow === undefined ? c : { ...c, size: narrow };
      });
  }, [t, oneDay, wide]);
}

/**
 * Column widths below `WIDE_TABLE_QUERY`: 970 px in all with the time of a one-day capture, so that
 * the table fits a 1280 px window beside the sidebar, last cell padding included, and the
 * certificate keeps room for a host name beside an issue badge ("Self-signed", "Auto-signé"). A
 * JA3 hash cut to two characters told nothing: its column gives its room to the SNI and the
 * certificate (P7.7).
 */
const NARROW_SIZES: Readonly<Record<string, number>> = {
  server: 150,
  sni: 132,
  // Room for a whole "DTLS 1.2" badge.
  version: 88,
  suite: 150,
  // A hash is truncated with a copy button anyway.
  ja4: 112,
  certificate: 250,
};

function CertificateCell({ item }: { item: TlsSessionItem }) {
  const { t } = useTranslation();
  if (item.cert_status === 'encrypted') return <span className="text-muted">{t('views.tls.cert.encrypted')}</span>;
  if (item.cert_count === 0) return <span className="text-faint">{t('views.tls.cert.none')}</span>;
  const cn = item.leaf_subject_cn ?? item.leaf_sha256?.slice(0, 12) ?? '';
  return (
    <span className="flex min-w-0 items-center gap-1.5 overflow-hidden">
      <span data-testid="truncatable" title={visibleText(cn)} className="min-w-0 truncate">
        <CaptureText value={cn} />
      </span>
      <IssueBadges issues={item.cert_issues} max={1} />
    </span>
  );
}
