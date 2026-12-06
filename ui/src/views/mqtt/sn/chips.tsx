import { useTranslation } from 'react-i18next';
import { FilterChip } from '../../../components/FilterChip';
import { hostPort } from '../filterState';
import type { SnMessageFilters, SnSessionFilters } from './filterState';

interface Chip {
  key: string;
  label: string;
  clear: () => void;
}

/** Removable chips of the active filters of one MQTT-SN list. */
export function SnChips(
  props:
    | { session: SnSessionFilters; onSession: (f: SnSessionFilters) => void }
    | { message: SnMessageFilters; onMessage: (f: SnMessageFilters) => void },
) {
  const { t } = useTranslation();
  const chips: Chip[] = [];
  const gateway = (g: { ip: string; port: number }) => t('views.mqtt.sn.filter.gateway', { gateway: hostPort(g.ip, g.port) });
  if ('session' in props) {
    const f = props.session;
    const set = (next: Partial<SnSessionFilters>) => {
      props.onSession({ ...f, ...next });
    };
    if (f.client !== null)
      chips.push({ key: 'client', label: t('views.mqtt.sn.filter.client', { client: f.client.label }), clear: () => set({ client: null }) });
    if (f.gateway !== null) chips.push({ key: 'gateway', label: gateway(f.gateway), clear: () => set({ gateway: null }) });
    if (f.signal !== null)
      chips.push({
        key: 'signal',
        label: t('views.mqtt.sn.filter.signal', { signal: t(`views.mqtt.sn.signals.kind.${f.signal}`) }),
        clear: () => set({ signal: null }),
      });
    if (f.session !== null)
      chips.push({ key: 'session', label: t('views.mqtt.sn.filter.session', { client: f.session.label }), clear: () => set({ session: null }) });
  } else {
    const f = props.message;
    const set = (next: Partial<SnMessageFilters>) => {
      props.onMessage({ ...f, ...next });
    };
    if (f.topic !== null)
      chips.push({ key: 'topic', label: t('views.mqtt.sn.filter.topic', { topic: f.topic.label }), clear: () => set({ topic: null }) });
    if (f.session !== null)
      chips.push({ key: 'session', label: t('views.mqtt.sn.filter.session', { client: f.session.label }), clear: () => set({ session: null }) });
    if (f.client !== null)
      chips.push({ key: 'client', label: t('views.mqtt.sn.filter.client', { client: f.client.label }), clear: () => set({ client: null }) });
    if (f.gateway !== null) chips.push({ key: 'gateway', label: gateway(f.gateway), clear: () => set({ gateway: null }) });
  }
  if (chips.length === 0) return null;
  return (
    <div className="flex min-w-0 flex-wrap gap-2">
      {chips.map((c) => (
        <FilterChip key={c.key} label={c.label} removeLabel={t('views.mqtt.filter.remove', { label: c.label })} onRemove={c.clear} />
      ))}
    </div>
  );
}
