import { Link, getRouteApi } from '@tanstack/react-router';
import { ArrowRight, Ban, Inbox, Layers, MessageSquare, Server, Waypoints } from 'lucide-react';
import { type ReactNode, useCallback, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useIbmMqSignals, useIbmMqStats } from '../../api/ibmMqQueries';
import { useOverviewSummary } from '../../api/overviewQueries';
import type { IbmMqSignalKind } from '../../api/types/IbmMqSignalKind';
import type { IbmMqStats } from '../../api/types/IbmMqStats';
import type { MqOperationInfo } from '../../api/types/MqOperationInfo';
import type { MqSignal } from '../../api/types/MqSignal';
import type { MqSignalItem } from '../../api/types/MqSignalItem';
import { useViewRange } from '../../app/timeRange';
import { Badge } from '../../components/Badge';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { Endpoint } from '../../components/Endpoint';
import { ErrorState } from '../../components/ErrorState';
import { PageHeader } from '../../components/PageHeader';
import { Skeleton } from '../../components/Skeleton';
import { StatCard } from '../../components/StatCard';
import { formatBytes, formatCount } from '../../lib/format';
import { SessionGate } from '../connections/SessionGate';
import { useViewableSession } from '../http/state';
import { ConnectionsTab } from './ConnectionsTab';
import { type ConnectionFilters, type MessageFilters, NO_CONNECTION_FILTERS, NO_MESSAGE_FILTERS } from './filterState';
import { QueueManagersTab, QueuesTab } from './GroupTabs';
import { MessagesTab } from './MessagesTab';
import { Choice } from './parts';
import { TlsTab } from './TlsTab';
import { CaptureText } from '../../components/CaptureText';

const route = getRouteApi('/sessions/$sessionId');

const TABS = ['connections', 'queue-managers', 'queues', 'messages', 'tls'] as const;
type Tab = (typeof TABS)[number];

/** Dictionary key of each tab. */
const TAB_KEYS = {
  connections: 'connections',
  'queue-managers': 'queueManagers',
  queues: 'queues',
  messages: 'messages',
  tls: 'tls',
} as const satisfies Record<Tab, string>;

/** Reads the `tab` query parameter from the hash location (`#/.../ibm-mq?tab=queues`). */
function initialTab(): Tab {
  const hash = window.location.hash;
  const query = hash.includes('?') ? hash.slice(hash.indexOf('?') + 1) : '';
  const tab = new URLSearchParams(query).get('tab');
  return TABS.find((t) => t === tab) ?? 'connections';
}

/** Items of a signal shown in its row; the others are counted. */
const SIGNAL_ITEMS = 3;

/** Counter of a tab in the section control. */
function tabCount(s: IbmMqStats, tab: Tab): number {
  switch (tab) {
    case 'connections':
      return s.connections;
    case 'queue-managers':
      return s.queue_managers;
    case 'queues':
      return s.queues;
    case 'messages':
      return s.messages_put + s.messages_get + s.messages_transmit;
    case 'tls':
      return s.encrypted;
  }
}

/** IBM MQ view (docs/specs/ibm-mq.md): figures, signals, then connections, queue managers, queues, messages and TLS sessions. */
export default function IbmMqView() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const { session, viewable, oneDay } = useViewableSession(sessionId);
  const stats = useIbmMqStats(sessionId, viewable);
  const ranged = useViewRange() !== null;
  // The active tab is addressable (`?tab=queues`) so it can be linked to and captured.
  const [tab, setTab] = useState<Tab>(initialTab);
  const [connectionFilters, setConnectionFilters] = useState<ConnectionFilters>(NO_CONNECTION_FILTERS);
  const [messageFilters, setMessageFilters] = useState<MessageFilters>(NO_MESSAGE_FILTERS);
  const tabsRef = useRef<HTMLDivElement>(null);

  const show = useCallback((next: Tab) => {
    setTab(next);
    tabsRef.current?.scrollIntoView?.({ block: 'start' });
  }, []);
  const showConnections = useCallback(
    (f: Partial<ConnectionFilters>) => {
      setConnectionFilters({ ...NO_CONNECTION_FILTERS, ...f });
      show('connections');
    },
    [show],
  );
  const showMessages = useCallback(
    (f: Partial<MessageFilters>) => {
      setMessageFilters({ ...NO_MESSAGE_FILTERS, ...f });
      show('messages');
    },
    [show],
  );

  const s = stats.data;
  const empty = s !== undefined && s.connections === 0 && s.encrypted === 0;
  let content: ReactNode;
  if (stats.isError)
    content = (
      <Card>
        <ErrorState
          error={stats.error}
          message={t('views.ibmMq.loadError')}
          onRetry={() => {
            void stats.refetch();
          }}
        />
      </Card>
    );
  else if (s === undefined)
    content = (
      <div className="flex flex-col gap-4" aria-busy="true">
        <span className="sr-only">{t('common.loading')}</span>
        <Skeleton height={88} />
        <Skeleton height={240} />
      </div>
    );
  else if (empty)
    content = (
      <Card>
        <EmptyState icon={Inbox} title={ranged ? t('timeRange.emptyTitle') : t('views.ibmMq.empty')} />
      </Card>
    );
  else {
    const props = { sessionId, enabled: viewable, oneDay, ranged };
    let panel: ReactNode;
    switch (tab) {
      case 'connections':
        panel = <ConnectionsTab {...props} filters={connectionFilters} onFilters={setConnectionFilters} />;
        break;
      case 'queue-managers':
        panel = (
          <QueueManagersTab
            {...props}
            onSelect={(m) => {
              showConnections({
                qmgr: { name: m.qmgr, ip: m.server.ip, port: m.port },
              });
            }}
          />
        );
        break;
      case 'queues':
        panel = (
          <QueuesTab
            {...props}
            qmgrs={s.object_qmgrs}
            onSelect={(q) => {
              showMessages({ queue: { name: q.name, qmgr: q.qmgr } });
            }}
          />
        );
        break;
      case 'messages':
        panel = (
          <MessagesTab
            {...props}
            filters={messageFilters}
            onFilters={setMessageFilters}
            onShowConnection={(m: MqOperationInfo) => {
              showConnections({
                flow: {
                  id: m.flow_id,
                  label: m.peer?.client.ip ?? String(m.flow_id),
                },
              });
            }}
          />
        );
        break;
      case 'tls':
        panel = <TlsTab sessionId={sessionId} enabled={viewable} oneDay={oneDay} />;
        break;
    }
    content = (
      <>
        <StatBand stats={s} />
        {s.unfollowed > 0 && (
          <p className="text-meta text-warning" data-testid="ibm-mq-unfollowed">
            {t('views.ibmMq.unfollowed', { count: s.unfollowed })}
          </p>
        )}
        <SignalsCard
          sessionId={sessionId}
          enabled={viewable}
          onShow={(signal) => {
            showConnections({ signal });
          }}
        />
        <div ref={tabsRef} className="flex min-w-0 scroll-mt-4 flex-col gap-4">
          <Choice
            label={t('views.ibmMq.tabs.label')}
            value={tab}
            options={TABS.map((v) => ({
              value: v,
              label: t('views.ibmMq.tabs.count', {
                label: t(`views.ibmMq.tabs.${TAB_KEYS[v]}`),
                count: formatCount(tabCount(s, v)),
              }),
            }))}
            onChange={setTab}
          />
          {panel}
        </div>
      </>
    );
  }

  const name = session.data?.name;
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('nav.items.ibmMq')}
        subtitle={name === undefined ? t('views.ibmMq.partialAlone') : t('views.ibmMq.partial', { name })}
        {...(s === undefined ? {} : { count: <Badge>{formatCount(s.connections)}</Badge> })}
        actions={<SeeAlso sessionId={sessionId} enabled={viewable} />}
      />
      <SessionGate session={session}>{content}</SessionGate>
    </div>
  );
}

/** Discreet link to the MQTT view when the session also holds MQTT. */
function SeeAlso({ sessionId, enabled }: { sessionId: string; enabled: boolean }) {
  const { t } = useTranslation();
  const summary = useOverviewSummary(sessionId, enabled);
  const mqtt = summary.data?.modules.find((m) => m.id === 'mqtt');
  if (mqtt === undefined || mqtt.count === 0) return null;
  return (
    <Link
      to="/sessions/$sessionId/mqtt"
      params={{ sessionId }}
      className="text-meta text-accent hover:underline"
      data-testid="ibm-mq-see-mqtt"
    >
      {t('views.ibmMq.seeAlso')}
    </Link>
  );
}

function StatBand({ stats: s }: { stats: IbmMqStats }) {
  const { t } = useTranslation();
  const messages = s.messages_put + s.messages_get + s.messages_transmit;
  return (
    <section
      aria-label={t('views.ibmMq.stat.label')}
      data-testid="ibm-mq-summary"
      className="grid grid-cols-2 gap-3 sm:grid-cols-3 2xl:grid-cols-6"
    >
      <StatCard
        icon={Waypoints}
        label={t('views.ibmMq.stat.connections')}
        value={formatCount(s.connections)}
        hint={t('views.ibmMq.stat.connectionsHint', {
          clients: formatCount(s.client_connections),
          channels: formatCount(s.message_connections),
        })}
      />
      <StatCard icon={Server} label={t('views.ibmMq.stat.qmgrs')} value={formatCount(s.queue_managers)} hint=" " />
      <StatCard icon={Layers} label={t('views.ibmMq.stat.channels')} value={formatCount(s.channels)} hint=" " />
      <StatCard icon={Inbox} label={t('views.ibmMq.stat.queues')} value={formatCount(s.queues)} hint=" " />
      <StatCard
        icon={MessageSquare}
        label={t('views.ibmMq.stat.messages')}
        value={formatCount(messages)}
        hint={t('views.ibmMq.stat.messagesHint', {
          bytes: formatBytes(s.message_bytes),
        })}
      />
      <StatCard
        icon={Ban}
        label={t('views.ibmMq.stat.refusals')}
        value={formatCount(s.rejected)}
        hint={t('views.ibmMq.stat.refusalsHint', {
          accepted: formatCount(s.accepted),
        })}
        {...(s.rejected > 0 ? { tone: 'warning' as const } : {})}
      />
    </section>
  );
}

function ItemText({ item }: { item: MqSignalItem }) {
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta">
      {item.client !== null && (
        <>
          <span className="min-w-0 max-w-full">
            <Endpoint endpoint={item.client} show="address" className="text-meta" />
          </span>
          <ArrowRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0 text-faint" />
        </>
      )}
      <span className="min-w-0 max-w-full">
        <Endpoint endpoint={item.server} port={item.server_port} show="address" className="text-meta" />
      </span>
      {item.qmgr !== '' && <span className="min-w-0 font-mono break-all"><CaptureText value={item.qmgr} /></span>}
      {item.channel !== null && <span className="min-w-0 font-mono break-all text-muted"><CaptureText value={item.channel} /></span>}
      {item.user !== null && <span className="min-w-0 font-mono break-all"><CaptureText value={item.user} /></span>}
      <span className="num text-muted">{formatCount(item.connections)}</span>
    </span>
  );
}

function SignalRow({ sessionId, signal: g, onShow }: { sessionId: string; signal: MqSignal; onShow: (k: IbmMqSignalKind) => void }) {
  const { t } = useTranslation();
  const label = t(`views.ibmMq.signals.kind.${g.kind}`);
  const shown = g.items.slice(0, SIGNAL_ITEMS);
  const rest = g.items.length - shown.length;
  return (
    <li className="flex min-w-0 flex-col gap-1.5 border-b border-line py-3 last:border-b-0 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
      <div className="flex min-w-0 flex-col gap-1">
        <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
          <span className="font-medium text-warning">{label}</span>
          <span className="num text-meta text-muted">{t('views.ibmMq.signals.connections', { count: g.connections })}</span>
        </span>
        <p className="max-w-[80ch] text-meta text-muted">{t(`views.ibmMq.signals.why.${g.kind}`)}</p>
        <ul className="flex min-w-0 flex-col gap-0.5">
          {shown.map((item, i) => (
            <li key={i} className="min-w-0">
              <ItemText item={item} />
            </li>
          ))}
          {rest > 0 && <li className="text-meta text-muted">{t('views.ibmMq.signals.more', { count: rest })}</li>}
        </ul>
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-2">
        <Button
          variant="secondary"
          aria-label={t('views.ibmMq.signals.showLabel', { label })}
          onClick={() => {
            onShow(g.kind);
          }}
        >
          {t('views.ibmMq.signals.show')}
        </Button>
        {g.kind === 'cleartext-password' && (
          <Link to="/sessions/$sessionId/credentials" params={{ sessionId }} className="text-meta text-accent hover:underline">
            {t('views.ibmMq.signals.credentials')}
          </Link>
        )}
      </div>
    </li>
  );
}

/** Signals of the traffic, each explained, with a shortcut to its connections. Absent without any. */
function SignalsCard({ sessionId, enabled, onShow }: { sessionId: string; enabled: boolean; onShow: (k: IbmMqSignalKind) => void }) {
  const { t } = useTranslation();
  const signals = useIbmMqSignals(sessionId, enabled);
  if (signals.isError)
    return (
      <Card title={t('views.ibmMq.signals.title')}>
        <ErrorState
          error={signals.error}
          message={t('views.ibmMq.loadError')}
          onRetry={() => {
            void signals.refetch();
          }}
        />
      </Card>
    );
  if (signals.data === undefined) return <Skeleton height={120} />;
  if (signals.data.length === 0) return null;
  return (
    <Card title={t('views.ibmMq.signals.title')}>
      <ul aria-label={t('views.ibmMq.signals.label')} data-testid="ibm-mq-signals" className="-my-3 flex min-w-0 flex-col">
        {signals.data.map((g) => (
          <SignalRow key={g.kind} sessionId={sessionId} signal={g} onShow={onShow} />
        ))}
      </ul>
    </Card>
  );
}
