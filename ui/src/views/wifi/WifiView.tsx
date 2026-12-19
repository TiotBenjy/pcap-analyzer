import { getRouteApi } from '@tanstack/react-router';
import type { ColumnDef } from '@tanstack/react-table';
import { Wifi } from 'lucide-react';
import { useDeferredValue, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSession } from '../../api/sessionQueries';
import type { WifiAccessPoint } from '../../api/types/WifiAccessPoint';
import type { WifiBroadcast } from '../../api/types/WifiBroadcast';
import type { WifiClientLink } from '../../api/types/WifiClientLink';
import type { WifiEncryption } from '../../api/types/WifiEncryption';
import type { WifiProbeRequest } from '../../api/types/WifiProbeRequest';
import {
  useWifiAccessPoints,
  useWifiBroadcast,
  useWifiClientLinks,
  useWifiCounts,
  useWifiProbeRequests,
} from '../../api/wifiQueries';
import { WIFI_ENCRYPTIONS, type WifiSort } from '../../api/wifi';
import { useViewRange } from '../../app/timeRange';
import { Badge, type BadgeTone } from '../../components/Badge';
import { CaptureText } from '../../components/CaptureText';
import { Card } from '../../components/Card';
import { DataTable } from '../../components/DataTable';
import { EmptyState } from '../../components/EmptyState';
import { ErrorState } from '../../components/ErrorState';
import { MacAddress } from '../../components/MacAddress';
import { PageHeader } from '../../components/PageHeader';
import { SearchInput } from '../../components/SearchInput';
import { SegmentedControl } from '../../components/SegmentedControl';
import { Skeleton } from '../../components/Skeleton';
import { Timestamp } from '../../components/Timestamp';
import { wholeSessionHeader } from '../../components/wholeSessionHeader';
import { formatCount } from '../../lib/format';
import { visibleText } from '../../lib/visibleText';
import { SessionGate } from '../connections/SessionGate';
import { useViewableSession } from '../http/state';

const route = getRouteApi('/sessions/$sessionId');

const TABS = ['access-points', 'broadcast', 'client-links', 'probe-requests'] as const;
type Tab = (typeof TABS)[number];

/** The `tab` search parameter, validated (the active sub-tab is addressable and shareable). */
function searchTab(search: Record<string, unknown>): Tab {
  return TABS.find((t) => t === search['tab']) ?? 'access-points';
}

/** Wi-Fi view (docs/specs/wifi.md): 802.11 management inventory in four sub-tabs. */
export default function WifiView() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const session = useSession(sessionId);
  const { viewable, oneDay } = useViewableSession(sessionId);
  const counts = useWifiCounts(sessionId, viewable);
  const ranged = useViewRange() !== null;
  const search = route.useSearch() as Record<string, unknown>;
  const navigate = route.useNavigate();
  const tab = searchTab(search);
  const setTab = (next: Tab) => {
    void navigate({ search: (prev) => ({ ...prev, tab: next }) as typeof prev, replace: true });
  };

  const c = counts.data;
  const total = c === undefined ? undefined : c.access_points + c.broadcast + c.client_links + c.probe_requests;

  let content;
  if (counts.isError)
    content = (
      <Card>
        <ErrorState message={t('views.wifi.loadError')} onRetry={() => void counts.refetch()} />
      </Card>
    );
  else if (c === undefined)
    content = (
      <div className="flex flex-col gap-4" aria-busy="true">
        <span className="sr-only">{t('common.loading')}</span>
        <Skeleton height={56} />
        <Skeleton height={240} />
      </div>
    );
  else if (total === 0)
    content = (
      <Card>
        <EmptyState icon={Wifi} title={ranged ? t('timeRange.emptyTitle') : t('views.wifi.empty')} />
      </Card>
    );
  else {
    const options = [
      { value: 'access-points' as const, label: `${t('views.wifi.tabs.accessPoints')} (${formatCount(c.access_points)})` },
      { value: 'broadcast' as const, label: `${t('views.wifi.tabs.broadcast')} (${formatCount(c.broadcast)})` },
      { value: 'client-links' as const, label: `${t('views.wifi.tabs.clientLinks')} (${formatCount(c.client_links)})` },
      { value: 'probe-requests' as const, label: `${t('views.wifi.tabs.probeRequests')} (${formatCount(c.probe_requests)})` },
    ];
    const props = { sessionId, enabled: viewable, oneDay, ranged };
    content = (
      <div className="flex min-w-0 flex-col gap-4" data-testid="wifi-tabs">
        <SegmentedControl label={t('views.wifi.tabs.label')} hideLabel value={tab} options={options} onChange={setTab} />
        {tab === 'access-points' && <AccessPointsCard {...props} />}
        {tab === 'broadcast' && <BroadcastCard {...props} />}
        {tab === 'client-links' && <ClientLinksCard {...props} />}
        {tab === 'probe-requests' && <ProbeRequestsCard {...props} />}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('nav.items.wifi')}
        subtitle={session.data?.name ?? t('views.wifi.subtitle')}
        {...(total === undefined ? {} : { count: <Badge>{formatCount(total)}</Badge> })}
      />
      <SessionGate session={session}>{content}</SessionGate>
    </div>
  );
}

interface TabProps {
  sessionId: string;
  enabled: boolean;
  oneDay: boolean;
  ranged: boolean;
}

/** Sort control shared by every sub-tab (server-side, keeps the strongest rows when truncated). */
function SortControl({ value, onChange }: { value: WifiSort; onChange: (v: WifiSort) => void }) {
  const { t } = useTranslation();
  return (
    <SegmentedControl
      label={t('views.wifi.sort.label')}
      hideLabel
      value={value}
      options={[
        { value: 'frames', label: t('views.wifi.sort.frames') },
        { value: 'first_seen', label: t('views.wifi.sort.firstSeen') },
        { value: 'last_seen', label: t('views.wifi.sort.lastSeen') },
      ]}
      onChange={onChange}
    />
  );
}

const ENCRYPTION_TONE: Record<WifiEncryption, BadgeTone> = {
  open: 'danger',
  wep: 'warning',
  wpa: 'warning',
  wpa2: 'neutral',
  wpa3: 'success',
};

function EncryptionBadge({ encryption }: { encryption: WifiEncryption }) {
  const { t } = useTranslation();
  return <Badge tone={ENCRYPTION_TONE[encryption]}>{t(`views.wifi.encryption.${encryption}`)}</Badge>;
}

/** Common timestamp columns (folded rows: counters and span stay those of the session). */
function timeColumns<T extends { first_ts_us: number; last_ts_us: number }>(
  firstLabel: string,
  lastLabel: string,
  oneDay: boolean,
  ranged: boolean,
): ColumnDef<T, unknown>[] {
  return [
    {
      id: 'first',
      accessorFn: (r) => r.first_ts_us,
      header: wholeSessionHeader(firstLabel, ranged),
      size: oneDay ? 120 : 168,
      cell: ({ row }) => <Timestamp us={row.original.first_ts_us} withDate={!oneDay} />,
    },
    {
      id: 'last',
      accessorFn: (r) => r.last_ts_us,
      header: wholeSessionHeader(lastLabel, ranged),
      size: oneDay ? 120 : 168,
      cell: ({ row }) => <Timestamp us={row.original.last_ts_us} withDate={!oneDay} />,
    },
  ];
}

function AccessPointsCard({ sessionId, enabled, oneDay, ranged }: TabProps) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDeferredValue(search);
  const [encryption, setEncryption] = useState<WifiEncryption | 'all'>('all');
  const [sort, setSort] = useState<WifiSort>('frames');
  const filters = useMemo(() => ({ q, ...(encryption === 'all' ? {} : { encryption }) }), [q, encryption]);
  const list = useWifiAccessPoints(sessionId, filters, sort, enabled);

  const columns = useMemo<ColumnDef<WifiAccessPoint, unknown>[]>(() => {
    const cols: ColumnDef<WifiAccessPoint, unknown>[] = [
      {
        id: 'bssid',
        meta: { card: 'title' },
        accessorFn: (a) => a.bssid.mac,
        header: t('views.wifi.accessPoints.col.bssid'),
        size: 240,
        cell: ({ row }) => <MacAddress address={row.original.bssid} withVendor />,
      },
      {
        id: 'ssid',
        accessorFn: (a) => a.ssid ?? '',
        header: t('views.wifi.accessPoints.col.ssid'),
        size: 200,
        cell: ({ row }) =>
          row.original.ssid === null || row.original.ssid === '' ? (
            <span className="text-faint">{t('views.wifi.accessPoints.noSsid')}</span>
          ) : (
            <span data-testid="truncatable" className="block min-w-0 truncate" title={visibleText(row.original.ssid)}>
              <CaptureText value={row.original.ssid} />
            </span>
          ),
      },
      {
        id: 'channel',
        meta: { align: 'right' },
        accessorFn: (a) => a.channel ?? -1,
        header: t('views.wifi.accessPoints.col.channel'),
        size: 96,
        cell: ({ row }) =>
          row.original.channel === null ? <span className="text-faint">{'—'}</span> : <span className="num">{row.original.channel}</span>,
      },
      {
        id: 'encryption',
        meta: { card: 'action' },
        accessorFn: (a) => a.encryption,
        header: t('views.wifi.accessPoints.col.encryption'),
        size: 112,
        cell: ({ row }) => <EncryptionBadge encryption={row.original.encryption} />,
      },
      {
        id: 'frames',
        meta: { align: 'right' },
        accessorFn: (a) => a.beacons + a.probe_responses,
        header: t('views.wifi.accessPoints.col.frames'),
        size: ranged ? 116 : 104,
        cell: ({ row }) => (
          <span
            className="num"
            title={t('views.wifi.accessPoints.beaconsHint', {
              beacons: formatCount(row.original.beacons),
              responses: formatCount(row.original.probe_responses),
            })}
          >
            {formatCount(row.original.beacons + row.original.probe_responses)}
          </span>
        ),
      },
      ...timeColumns<WifiAccessPoint>(t('views.wifi.accessPoints.col.first'), t('views.wifi.accessPoints.col.last'), oneDay, ranged),
    ];
    return cols;
  }, [t, oneDay, ranged]);

  return (
    <Card
      title={t('views.wifi.accessPoints.title')}
      flush
      filters={
        <div className="flex min-w-0 flex-wrap items-center gap-2" data-testid="wifi-ap-filters">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.wifi.accessPoints.search')} />
          <SegmentedControl
            label={t('views.wifi.encryption.label')}
            hideLabel
            value={encryption}
            options={[
              { value: 'all' as const, label: t('views.wifi.encryption.all') },
              ...WIFI_ENCRYPTIONS.map((e) => ({ value: e, label: t(`views.wifi.encryption.${e}`) })),
            ]}
            onChange={setEncryption}
          />
          <SortControl value={sort} onChange={setSort} />
        </div>
      }
    >
      <ListBody
        list={list}
        columns={columns}
        getRowId={(a) => a.bssid.mac}
        ariaLabel={t('views.wifi.accessPoints.label')}
        emptyText={q !== '' || encryption !== 'all' ? t('views.wifi.accessPoints.noMatch') : t('views.wifi.accessPoints.empty')}
        truncated={t('views.wifi.accessPoints.truncated', { count: list.data?.items.length ?? 0 })}
      />
    </Card>
  );
}

function BroadcastCard({ sessionId, enabled, oneDay, ranged }: TabProps) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDeferredValue(search);
  const [sort, setSort] = useState<WifiSort>('frames');
  const filters = useMemo(() => ({ q }), [q]);
  const list = useWifiBroadcast(sessionId, filters, sort, enabled);

  const columns = useMemo<ColumnDef<WifiBroadcast, unknown>[]>(
    () => [
      {
        id: 'sender',
        meta: { card: 'title' },
        accessorFn: (b) => b.address.mac,
        header: t('views.wifi.broadcast.col.sender'),
        size: 280,
        cell: ({ row }) => <MacAddress address={row.original.address} withVendor />,
      },
      {
        id: 'frames',
        meta: { align: 'right' },
        accessorFn: (b) => b.frames,
        header: t('views.wifi.broadcast.col.frames'),
        size: ranged ? 116 : 104,
        cell: ({ row }) => <span className="num">{formatCount(row.original.frames)}</span>,
      },
      ...timeColumns<WifiBroadcast>(t('views.wifi.broadcast.col.first'), t('views.wifi.broadcast.col.last'), oneDay, ranged),
    ],
    [t, oneDay, ranged],
  );

  return (
    <Card
      title={t('views.wifi.broadcast.title')}
      flush
      filters={
        <div className="flex min-w-0 flex-wrap items-center gap-2" data-testid="wifi-broadcast-filters">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.wifi.broadcast.search')} />
          <SortControl value={sort} onChange={setSort} />
        </div>
      }
    >
      <ListBody
        list={list}
        columns={columns}
        getRowId={(b) => b.address.mac}
        ariaLabel={t('views.wifi.broadcast.label')}
        emptyText={q !== '' ? t('views.wifi.broadcast.noMatch') : t('views.wifi.broadcast.empty')}
        truncated={t('views.wifi.broadcast.truncated', { count: list.data?.items.length ?? 0 })}
      />
    </Card>
  );
}

function ClientLinksCard({ sessionId, enabled, oneDay, ranged }: TabProps) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDeferredValue(search);
  const [sort, setSort] = useState<WifiSort>('frames');
  const filters = useMemo(() => ({ q }), [q]);
  const list = useWifiClientLinks(sessionId, filters, sort, enabled);

  const columns = useMemo<ColumnDef<WifiClientLink, unknown>[]>(
    () => [
      {
        id: 'source',
        meta: { card: 'title' },
        accessorFn: (l) => l.source.mac,
        header: t('views.wifi.clientLinks.col.source'),
        size: 180,
        cell: ({ row }) => <MacAddress address={row.original.source} withVendor />,
      },
      {
        id: 'destination',
        accessorFn: (l) => l.destination.mac,
        header: t('views.wifi.clientLinks.col.destination'),
        size: 180,
        cell: ({ row }) => <MacAddress address={row.original.destination} withVendor />,
      },
      {
        id: 'frames',
        meta: { align: 'right' },
        accessorFn: (l) => l.frames,
        header: t('views.wifi.clientLinks.col.frames'),
        size: ranged ? 116 : 104,
        cell: ({ row }) => <span className="num">{formatCount(row.original.frames)}</span>,
      },
      ...timeColumns<WifiClientLink>(t('views.wifi.clientLinks.col.first'), t('views.wifi.clientLinks.col.last'), oneDay, ranged),
    ],
    [t, oneDay, ranged],
  );

  return (
    <Card
      title={t('views.wifi.clientLinks.title')}
      flush
      filters={
        <div className="flex min-w-0 flex-wrap items-center gap-2" data-testid="wifi-links-filters">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.wifi.clientLinks.search')} />
          <SortControl value={sort} onChange={setSort} />
        </div>
      }
    >
      <ListBody
        list={list}
        columns={columns}
        getRowId={(l) => `${l.source.mac} ${l.destination.mac}`}
        ariaLabel={t('views.wifi.clientLinks.label')}
        emptyText={q !== '' ? t('views.wifi.clientLinks.noMatch') : t('views.wifi.clientLinks.empty')}
        truncated={t('views.wifi.clientLinks.truncated', { count: list.data?.items.length ?? 0 })}
      />
    </Card>
  );
}

function ProbeRequestsCard({ sessionId, enabled, oneDay, ranged }: TabProps) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const q = useDeferredValue(search);
  const [sort, setSort] = useState<WifiSort>('frames');
  const filters = useMemo(() => ({ q }), [q]);
  const list = useWifiProbeRequests(sessionId, filters, sort, enabled);

  const columns = useMemo<ColumnDef<WifiProbeRequest, unknown>[]>(
    () => [
      {
        id: 'station',
        meta: { card: 'title' },
        accessorFn: (p) => p.station.mac,
        header: t('views.wifi.probeRequests.col.station'),
        size: 200,
        cell: ({ row }) => <MacAddress address={row.original.station} withVendor />,
      },
      {
        id: 'ssid',
        accessorFn: (p) => p.ssid,
        header: t('views.wifi.probeRequests.col.ssid'),
        size: 160,
        cell: ({ row }) =>
          row.original.wildcard ? (
            <Badge>{t('views.wifi.probeRequests.wildcard')}</Badge>
          ) : (
            <span data-testid="truncatable" className="block min-w-0 truncate" title={visibleText(row.original.ssid)}>
              <CaptureText value={row.original.ssid} />
            </span>
          ),
      },
      {
        id: 'count',
        meta: { align: 'right' },
        accessorFn: (p) => p.count,
        header: t('views.wifi.probeRequests.col.count'),
        size: ranged ? 116 : 104,
        cell: ({ row }) => <span className="num">{formatCount(row.original.count)}</span>,
      },
      ...timeColumns<WifiProbeRequest>(t('views.wifi.probeRequests.col.first'), t('views.wifi.probeRequests.col.last'), oneDay, ranged),
    ],
    [t, oneDay, ranged],
  );

  return (
    <Card
      title={t('views.wifi.probeRequests.title')}
      flush
      filters={
        <div className="flex min-w-0 flex-wrap items-center gap-2" data-testid="wifi-probe-filters">
          <SearchInput value={search} onChange={setSearch} placeholder={t('views.wifi.probeRequests.search')} />
          <SortControl value={sort} onChange={setSort} />
        </div>
      }
    >
      <ListBody
        list={list}
        columns={columns}
        getRowId={(p) => `${p.station.mac} ${p.ssid}`}
        ariaLabel={t('views.wifi.probeRequests.label')}
        emptyText={q !== '' ? t('views.wifi.probeRequests.noMatch') : t('views.wifi.probeRequests.empty')}
        truncated={t('views.wifi.probeRequests.truncated', { count: list.data?.items.length ?? 0 })}
      />
    </Card>
  );
}

interface ListBodyProps<T> {
  /** Any of the four sub-tab query results (only the shared fields are read). */
  list: {
    isError: boolean;
    refetch: () => void;
    data: { items: readonly T[]; truncated: boolean } | undefined;
  };
  columns: ColumnDef<T, unknown>[];
  getRowId: (row: T) => string;
  ariaLabel: string;
  emptyText: string;
  truncated: string;
}

/** Table body shared by the four sub-tabs: skeleton, error, then a card-collapsing data table. */
function ListBody<T>({ list, columns, getRowId, ariaLabel, emptyText, truncated }: ListBodyProps<T>) {
  const { t } = useTranslation();
  if (list.data === undefined) {
    if (list.isError) return <ErrorState message={t('views.wifi.loadError')} onRetry={() => list.refetch()} />;
    return <Skeleton height={200} />;
  }
  return (
    <>
      <DataTable columns={columns} data={list.data.items} getRowId={getRowId} ariaLabel={ariaLabel} cards maxHeight={520} emptyText={emptyText} />
      {list.data.truncated && <p className="border-t border-line px-3 py-2 text-meta text-muted sm:px-4">{truncated}</p>}
    </>
  );
}
