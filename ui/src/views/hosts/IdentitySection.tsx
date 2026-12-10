import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import type { HostSummary } from '../../api/types/HostSummary';
import { Button } from '../../components/Button';
import { Endpoint } from '../../components/Endpoint';
import { MacAddress, MacText, VendorName } from '../../components/MacAddress';
import { Skeleton } from '../../components/Skeleton';
import { StatCard } from '../../components/StatCard';
import { Timestamp } from '../../components/Timestamp';
import { WholeSessionLine } from '../../components/WholeSession';
import { formatBytes, formatCount } from '../../lib/format';
import { HostSection } from './HostSection';
import { Item } from './parts';
import { type SectionProps } from './sections';
import { CaptureText } from '../../components/CaptureText';

/** Names shown before « Show more ». */
const NAMES_SHOWN = 5;

/** Section « Identité »: key figures, then names, MAC addresses and activity span. */
export function IdentitySection({ summary, ...props }: SectionProps & { summary: HostSummary }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const { sessionId, ip, enabled, folded, onToggle, ranged } = props;
  const open = !folded.has('identity');
  const local = useHostSection(sessionId, ip, 'local', enabled && open);
  const [allNames, setAllNames] = useState(false);
  const h = summary.host;
  const names = h.endpoint.names;
  const shownNames = allNames ? names : names.slice(0, NAMES_SHOWN);
  const flows = summary.flows_initiated + summary.flows_received;

  return (
    <HostSection id="identity" folded={!open} onToggle={onToggle}>
      <div className="flex flex-col gap-4">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <StatCard
            label={t('views.hosts.identity.sent')}
            value={formatBytes(h.bytes_sent, lang)}
            hint={t('views.hosts.identity.packets', { count: h.packets_sent })}
          />
          <StatCard
            label={t('views.hosts.identity.received')}
            value={formatBytes(h.bytes_received, lang)}
            hint={t('views.hosts.identity.packets', { count: h.packets_received })}
          />
          <StatCard label={t('views.hosts.identity.peers')} value={formatCount(summary.peers, lang)} hint=" " />
          <StatCard
            label={t('views.hosts.identity.flows')}
            value={formatCount(flows, lang)}
            hint={t('views.hosts.identity.flowsHint', { initiated: summary.flows_initiated, received: summary.flows_received })}
          />
        </div>
        <dl className="flex flex-col gap-2">
          <Item label={t('views.hosts.identity.address')}>
            <Endpoint endpoint={h.endpoint} show="address" copy link={false} />
          </Item>
          <Item label={t('views.hosts.identity.names')}>
            {names.length === 0 ? (
              <span className="text-faint">{t('views.hosts.identity.noName')}</span>
            ) : (
              <span className="flex min-w-0 flex-col items-start gap-0.5">
                <ul className="flex min-w-0 flex-col">
                  {shownNames.map((n) => (
                    <li key={n} className="min-w-0 [overflow-wrap:anywhere]">
                      <CaptureText value={n} />
                    </li>
                  ))}
                </ul>
                {names.length > NAMES_SHOWN && (
                  <Button
                    variant="ghost"
                    className="-ml-3"
                    aria-expanded={allNames}
                    onClick={() => {
                      setAllNames((v) => !v);
                    }}
                  >
                    {allNames
                      ? t('views.hosts.identity.lessNames')
                      : t('views.hosts.identity.moreNames', { count: names.length - NAMES_SHOWN })}
                  </Button>
                )}
              </span>
            )}
          </Item>
          <Item label={t('views.hosts.identity.macs')}>
            {local.isPending && local.fetchStatus !== 'idle' ? (
              <Skeleton height={20} className="w-48" />
            ) : local.data !== undefined && local.data.macs.length > 0 ? (
              <ul className="flex min-w-0 flex-col gap-1.5">
                {local.data.macs.map((m) => (
                  <li key={m.address.mac} className="flex max-w-full min-w-0 flex-col items-start">
                    <MacAddress address={m.address} copy />
                    <span className="flex min-w-0 flex-wrap items-baseline gap-x-2 text-meta text-muted">
                      <VendorName address={m.address} registry={m.registry} small />
                      {m.in_arp && <span className="shrink-0">{t('views.hosts.identity.inArp')}</span>}
                    </span>
                  </li>
                ))}
              </ul>
            ) : h.macs.length > 0 ? (
              <ul className="flex min-w-0 flex-col gap-1">
                {h.macs.map((m) => (
                  <li key={m}>
                    <MacText mac={m} copy />
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-faint">{t('views.hosts.identity.noMac')}</span>
            )}
          </Item>
          <Item
            label={
              <>
                {t('views.hosts.identity.firstSeen')}
                {ranged && <WholeSessionLine />}
              </>
            }
          >
            <Timestamp us={h.first_ts_us} />
          </Item>
          <Item
            label={
              <>
                {t('views.hosts.identity.lastSeen')}
                {ranged && <WholeSessionLine />}
              </>
            }
          >
            <Timestamp us={h.last_ts_us} />
          </Item>
        </dl>
      </div>
    </HostSection>
  );
}
