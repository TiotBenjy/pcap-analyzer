import { useTranslation } from 'react-i18next';
import { FilterChip } from '../../components/FilterChip';
import { type ConnectionFilters, type MessageFilters, hostPort } from './filterState';

interface Chip {
  key: string;
  label: string;
  clear: () => void;
}

function Chips({ chips }: { chips: Chip[] }) {
  const { t } = useTranslation();
  if (chips.length === 0) return null;
  return (
    <div className="flex min-w-0 flex-wrap gap-2">
      {chips.map((c) => (
        <FilterChip key={c.key} label={c.label} removeLabel={t('views.ibmMq.filter.remove', { label: c.label })} onRemove={c.clear} />
      ))}
    </div>
  );
}

/** Removable chips of the active filters of one list. */
export function FilterChips(
  props:
    | {
        connection: ConnectionFilters;
        onConnection: (f: ConnectionFilters) => void;
      }
    | { message: MessageFilters; onMessage: (f: MessageFilters) => void },
) {
  const { t } = useTranslation();
  const chips: Chip[] = [];
  if ('connection' in props) {
    const f = props.connection;
    const set = (next: Partial<ConnectionFilters>) => {
      props.onConnection({ ...f, ...next });
    };
    if (f.qmgr !== null) {
      const name = f.qmgr.name === '' ? hostPort(f.qmgr.ip, f.qmgr.port) : `${f.qmgr.name} ${hostPort(f.qmgr.ip, f.qmgr.port)}`;
      chips.push({
        key: 'qmgr',
        label: t('views.ibmMq.filter.qmgr', { qmgr: name }),
        clear: () => set({ qmgr: null }),
      });
    }
    if (f.signal !== null)
      chips.push({
        key: 'signal',
        label: t('views.ibmMq.filter.signal', {
          signal: t(`views.ibmMq.signals.kind.${f.signal}`),
        }),
        clear: () => set({ signal: null }),
      });
    if (f.flow !== null)
      chips.push({
        key: 'flow',
        label: t('views.ibmMq.filter.connection', { client: f.flow.label }),
        clear: () => set({ flow: null }),
      });
  } else {
    const f = props.message;
    const set = (next: Partial<MessageFilters>) => {
      props.onMessage({ ...f, ...next });
    };
    if (f.queue !== null)
      chips.push({
        key: 'queue',
        label: t('views.ibmMq.filter.queue', {
          queue: f.queue.qmgr === '' ? f.queue.name : `${f.queue.name} (${f.queue.qmgr})`,
        }),
        clear: () => set({ queue: null }),
      });
    if (f.flow !== null)
      chips.push({
        key: 'flow',
        label: t('views.ibmMq.filter.connection', { client: f.flow.label }),
        clear: () => set({ flow: null }),
      });
  }
  return <Chips chips={chips} />;
}
