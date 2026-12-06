import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useHostSection } from '../../api/hostQueries';
import { CHART_HEIGHT } from '../../charts/sizes';
import { Chart } from '../../components/Chart';
import { formatBytes, formatDuration, formatTimestamp, sameLocalDay } from '../../lib/format';
import { useElementWidth } from '../../lib/useElementWidth';
import { buildHostChart, type HostChartFormat, isEmptyTimeline } from './hostChart';
import { HostSection } from './HostSection';
import { hostLabel, type SectionProps } from './sections';

/** From this container width the legend goes to the right of the chart (docs/UI_GUIDELINES.md). */
const LEGEND_SIDE_MIN_WIDTH = 1024;
const COMPACT_WIDTH = 640;

/** Section « Activité dans le temps »: bytes sent and received per bucket. */
export function ActivitySection({ sessionId, ip, host, enabled, folded, onToggle }: SectionProps) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const open = !folded.has('activity');
  const query = useHostSection(sessionId, ip, 'timeline', enabled && open);
  const data = query.data;
  const [boxRef, width] = useElementWidth();

  const format = useMemo<HostChartFormat>(() => {
    const first = data?.start_us ?? 0;
    const last = data === undefined ? 0 : data.start_us + data.sent.length * data.bucket_us;
    const oneDay = sameLocalDay(first, last);
    const step = (data?.bucket_us ?? 0) / 1e6;
    return {
      sent: t('views.hosts.activity.sent'),
      received: t('views.hosts.activity.received'),
      total: t('views.hosts.activity.total'),
      value: (v) => formatBytes(v, lang),
      axis: (v) => formatBytes(v, lang, true),
      bucket: (ms) => t('views.overview.traffic.bucket', { time: formatTimestamp(ms * 1000, !oneDay), step: formatDuration(step, lang) }),
    };
  }, [t, lang, data]);
  const legend = width >= LEGEND_SIDE_MIN_WIDTH ? 'right' : 'bottom';
  const compact = width > 0 && width < COMPACT_WIDTH;
  const option = useMemo(() => (data === undefined ? {} : buildHostChart(data, format, legend, compact)), [data, format, legend, compact]);

  return (
    <HostSection id="activity" folded={!open} onToggle={onToggle}>
      <div ref={boxRef} className="flex min-w-0 flex-col gap-2">
        <Chart
          option={option}
          height={CHART_HEIGHT.timeseries}
          ariaLabel={t('views.hosts.activity.label', { host: hostLabel(host) })}
          loading={query.isPending}
          error={query.isError ? t('views.hosts.page.sectionError') : null}
          onRetry={() => void query.refetch()}
          empty={data !== undefined && isEmptyTimeline(data)}
          emptyText={t('views.hosts.activity.empty')}
        />
        <p className="text-meta text-muted">{t('views.hosts.activity.note')}</p>
      </div>
    </HostSection>
  );
}
