import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import type { HostActivity } from '../../api/types/HostActivity';
import { EmptyState } from '../../components/EmptyState';
import { Skeleton } from '../../components/Skeleton';
import { formatPeriod } from '../../lib/format';
import { HostSection, SectionError } from './HostSection';
import { ViewLink } from './parts';
import { hostLabel, isNavId, type SectionProps } from './sections';

/** Protocol names as written in their specifications (not translated); upper case otherwise. */
const PROTOCOL_LABELS: Record<string, string> = {
  ibm_mq: 'IBM MQ',
  mqtt_sn: 'MQTT-SN',
  netbios: 'NetBIOS',
  telnet: 'Telnet',
};

const protocolLabel = (p: string) => PROTOCOL_LABELS[p] ?? p.toUpperCase();

/**
 * Section « Autres protocoles »: what the other tabs counted about the host (DNS, HTTP, TLS, ARP,
 * SSDP, SMB, FTP, MQTT, MQTT-SN, SIP, Telnet, IBM MQ), one row per protocol and role, with a link to the tab.
 * Assembled from the sections of four groups (ADR-043).
 */
export function OtherSection({ sessionId, ip, host, enabled, folded, onToggle }: SectionProps) {
  const { t } = useTranslation();
  const open = !folded.has('other');
  const on = enabled && open;
  const queries = [
    useHostSection(sessionId, ip, 'web', on),
    useHostSection(sessionId, ip, 'local', on),
    useHostSection(sessionId, ip, 'files', on),
    useHostSection(sessionId, ip, 'messaging', on),
  ];
  const pending = queries.some((q) => q.isPending);
  const failed = queries.filter((q) => q.isError);
  const rows: HostActivity[] = queries.flatMap((q) => q.data?.activity ?? []);

  let body;
  if (pending) body = <Skeleton height={120} />;
  else if (failed.length > 0)
    body = (
      <SectionError
        onRetry={() => {
          for (const q of failed) void q.refetch();
        }}
      />
    );
  else if (rows.length === 0) body = <EmptyState title={t('views.hosts.other.empty')} />;
  else
    body = (
      <ul aria-label={t('views.hosts.other.label', { host: hostLabel(host) })} className="flex min-w-0 flex-col divide-y divide-line">
        {rows.map((a) => (
          <li key={`${a.protocol} ${a.role}`} className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5 py-2">
            <span className="w-20 shrink-0 font-medium">{protocolLabel(a.protocol)}</span>
            <span className="w-20 shrink-0 text-muted">{t(`views.hosts.other.roles.${a.role}`)}</span>
            <span className="num min-w-0">{t(`views.hosts.other.units.${a.unit}`, { count: a.count })}</span>
            <span className="num min-w-0 text-muted">{t('views.hosts.other.peersCount', { count: a.peers })}</span>
            <span className="min-w-0 basis-full text-meta text-muted sm:basis-auto">{formatPeriod(a.first_ts_us, a.last_ts_us)}</span>
            <span className="ml-auto shrink-0">{isNavId(a.view) && <ViewLink sessionId={sessionId} view={a.view} />}</span>
          </li>
        ))}
      </ul>
    );

  return (
    <HostSection id="other" folded={!open} onToggle={onToggle}>
      {body}
    </HostSection>
  );
}
