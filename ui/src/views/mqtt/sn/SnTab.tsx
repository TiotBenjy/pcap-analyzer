import { Clock, MessageSquare, Monitor, RadioTower, Server, Waypoints } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { MqttSnClientInfo } from '../../../api/types/MqttSnClientInfo';
import type { MqttSnGatewayInfo } from '../../../api/types/MqttSnGatewayInfo';
import type { MqttSnMessageInfo } from '../../../api/types/MqttSnMessageInfo';
import type { MqttSnStats } from '../../../api/types/MqttSnStats';
import type { MqttSnTopicInfo } from '../../../api/types/MqttSnTopicInfo';
import { StatCard } from '../../../components/StatCard';
import { formatBytes, formatCount } from '../../../lib/format';
import { Choice } from '../parts';
import { SN_SECTIONS, type SnMessageFilters, type SnSection, type SnSessionFilters } from './filterState';
import { ClientsSection, GatewaysSection, TopicsSection } from './GroupSections';
import { MessagesSection } from './MessagesSection';
import { SessionsSection } from './SessionsSection';
import { topicText } from './labels';

interface SnTabProps {
  sessionId: string;
  enabled: boolean;
  oneDay: boolean;
  ranged: boolean;
  stats: MqttSnStats;
  section: SnSection;
  onSection: (s: SnSection) => void;
  sessionFilters: SnSessionFilters;
  onSessionFilters: (f: SnSessionFilters) => void;
  messageFilters: SnMessageFilters;
  onMessageFilters: (f: SnMessageFilters) => void;
  /** Shows the MQTT messages of a topic also relayed in MQTT. */
  onShowInMqtt: (topic: string) => void;
}

/** MQTT-SN sub-tab (docs/specs/mqtt-sn.md): figures, notes, then sessions, clients, gateways, topics and messages. */
export function SnTab({
  sessionId,
  enabled,
  oneDay,
  ranged,
  stats: s,
  section,
  onSection,
  sessionFilters,
  onSessionFilters,
  messageFilters,
  onMessageFilters,
  onShowInMqtt,
}: SnTabProps) {
  const { t } = useTranslation();
  const choice = (only: 'wide' | 'narrow') => (
    <Choice
      only={only}
      label={t('views.mqtt.sn.sections.label')}
      value={section}
      options={SN_SECTIONS.map((v) => ({ value: v, label: t(`views.mqtt.sn.sections.${v}`) }))}
      onChange={onSection}
    />
  );
  // From `sm`, the sections in the header of the card; below, a list at the top of its filters
  // (the counter stays at the right of the title).
  const props = { sessionId, enabled, oneDay, ranged, control: choice('wide'), narrowControl: choice('narrow') };
  const showSessions = (f: Partial<SnSessionFilters>) => {
    onSessionFilters({ client: null, gateway: null, signal: null, session: null, ...f });
    onSection('sessions');
  };
  const showMessages = (f: Partial<SnMessageFilters>) => {
    onMessageFilters({ topic: null, session: null, client: null, gateway: null, ...f });
    onSection('messages');
  };
  let panel;
  switch (section) {
    case 'sessions':
      panel = <SessionsSection {...props} filters={sessionFilters} onFilters={onSessionFilters} />;
      break;
    case 'clients':
      panel = (
        <ClientsSection
          {...props}
          onSelect={(c: MqttSnClientInfo) => {
            showSessions({ client: { key: c.key, label: c.client_id ?? c.addresses[0]?.ip ?? c.key } });
          }}
        />
      );
      break;
    case 'gateways':
      panel = (
        <GatewaysSection
          {...props}
          onSelect={(g: MqttSnGatewayInfo) => {
            showSessions({ gateway: { ip: g.gateway.ip, port: g.port } });
          }}
        />
      );
      break;
    case 'topics':
      panel = (
        <TopicsSection
          {...props}
          onSelect={(x: MqttSnTopicInfo) => {
            const label = topicText(t, x);
            showMessages({
              topic:
                x.topic === null
                  ? { label, topicType: x.topic_type, ...(x.topic_id === null ? {} : { topicId: x.topic_id }) }
                  : { label, topic: x.topic },
            });
          }}
          onShowInMqtt={onShowInMqtt}
        />
      );
      break;
    case 'messages':
      panel = (
        <MessagesSection
          {...props}
          filters={messageFilters}
          onFilters={onMessageFilters}
          onShowSession={(m: MqttSnMessageInfo) => {
            showSessions({ session: { id: m.session_id, label: m.peer?.client_id ?? m.peer?.client.ip ?? String(m.session_id) } });
          }}
        />
      );
      break;
  }
  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="mqtt-sn">
      <StatBand stats={s} />
      <div className="flex min-w-0 flex-col gap-1">
        <p className="text-meta text-muted" data-testid="mqtt-sn-noauth">
          {t('views.mqtt.sn.noAuth')}
        </p>
        {s.unfollowed > 0 && (
          <p className="text-meta text-warning" data-testid="mqtt-sn-unfollowed">
            {t('views.mqtt.sn.unfollowed', { count: s.unfollowed })}
          </p>
        )}
      </div>
      {panel}
    </div>
  );
}

function StatBand({ stats: s }: { stats: MqttSnStats }) {
  const { t } = useTranslation();
  return (
    <section aria-label={t('views.mqtt.sn.stat.label')} data-testid="mqtt-sn-summary" className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
      <StatCard
        icon={Waypoints}
        label={t('views.mqtt.sn.stat.sessions')}
        value={formatCount(s.sessions)}
        hint={t('views.mqtt.sn.stat.sessionsHint', { count: s.connectionless })}
      />
      <StatCard
        icon={Monitor}
        label={t('views.mqtt.sn.stat.clients')}
        value={formatCount(s.clients)}
        hint={t('views.mqtt.sn.stat.clientsHint', { count: s.forwarded_clients })}
      />
      <StatCard
        icon={Server}
        label={t('views.mqtt.sn.stat.gateways')}
        value={formatCount(Math.max(s.gateways, s.gateways_announced))}
        hint={s.public_gateways > 0 ? t('views.mqtt.sn.stat.gatewaysHint', { count: s.public_gateways }) : ' '}
        {...(s.public_gateways > 0 ? { tone: 'warning' as const } : {})}
      />
      <StatCard
        icon={MessageSquare}
        label={t('views.mqtt.sn.stat.published')}
        value={formatCount(s.publish_c2g + s.publish_g2c)}
        hint={t('views.mqtt.sn.stat.publishedHint', { bytes: formatBytes(s.payload_bytes) })}
      />
      <StatCard
        icon={RadioTower}
        label={t('views.mqtt.sn.stat.topics')}
        value={formatCount(s.topics)}
        hint={t('views.mqtt.sn.stat.topicsHint', { count: s.unresolved })}
      />
      <StatCard
        icon={Clock}
        label={t('views.mqtt.sn.stat.sleep')}
        value={formatCount(s.sleeps)}
        hint={t('views.mqtt.sn.stat.sleepHint', { count: s.wakeups })}
      />
    </section>
  );
}
