import type { EChartsCoreOption } from 'echarts/core';
import type { HostTimeline } from '../../api/types/HostTimeline';
import { CATEGORICAL } from '../../charts/palette';
import { byteAxis, tooltipHtml, type TrafficFormat } from '../overview/trafficChart';

// ECharts option of the « Activité dans le temps » chart of the host page (pure: unit-tested
// without ECharts): bytes sent and received per bucket, stacked areas.

/** Colors of the two directions (the first two hues of the palette). */
export const SENT_COLOR = CATEGORICAL[0];
export const RECEIVED_COLOR = CATEGORICAL[1];

export interface HostChartFormat extends Pick<TrafficFormat, 'value' | 'axis' | 'bucket' | 'total'> {
  sent: string;
  received: string;
}

/** Width reserved on the right for a vertical legend. */
const LEGEND_WIDTH = 112;

/** Bucket start times, in milliseconds. */
export function hostBucketTimes(data: HostTimeline): number[] {
  return data.sent.map((_, i) => (data.start_us + i * data.bucket_us) / 1000);
}

/** True when the host moved no byte in the period. */
export function isEmptyTimeline(data: HostTimeline): boolean {
  return data.sent.every((v) => v === 0) && data.received.every((v) => v === 0);
}

export function buildHostChart(data: HostTimeline, format: HostChartFormat, legend: 'bottom' | 'right', compact: boolean): EChartsCoreOption {
  const times = hostBucketTimes(data);
  const peak = Math.max(0, ...data.sent.map((v, i) => v + (data.received[i] ?? 0)));
  const series = [
    { name: format.sent, color: SENT_COLOR, values: data.sent },
    { name: format.received, color: RECEIVED_COLOR, values: data.received },
  ].map((s) => ({
    type: 'line',
    name: s.name,
    color: s.color,
    stack: 'bytes',
    areaStyle: { opacity: 0.85 },
    lineStyle: { width: 1 },
    showSymbol: false,
    symbol: 'none',
    emphasis: { disabled: true },
    data: times.map((t, i) => [t, s.values[i] ?? 0]),
  }));
  const first = times[0] ?? data.start_us / 1000;
  const last = (times[times.length - 1] ?? first) + data.bucket_us / 1000;
  const trafficFormat: TrafficFormat = { ...format, protocol: (p) => p };
  return {
    grid: { left: 4, right: legend === 'right' ? LEGEND_WIDTH : 12, top: 12, bottom: legend === 'bottom' ? 32 : 8, containLabel: true },
    legend: {
      data: series.map((s) => s.name),
      selectedMode: false,
      icon: 'roundRect',
      itemWidth: 10,
      itemHeight: 10,
      ...(legend === 'right'
        ? { orient: 'vertical', right: 0, top: 'middle', width: LEGEND_WIDTH - 16 }
        : { orient: 'horizontal', left: 'center', bottom: 0 }),
    },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'line' },
      formatter: (params: unknown) => tooltipHtml(Array.isArray(params) ? (params as Parameters<typeof tooltipHtml>[0]) : [], trafficFormat),
    },
    xAxis: {
      type: 'time',
      min: first,
      max: last,
      ...(compact ? { splitNumber: 2 } : {}),
      axisLabel: {
        showMinLabel: false,
        formatter: {
          year: '{yyyy}',
          month: '{yyyy}-{MM}',
          day: '{MM}-{dd}',
          hour: '{HH}:{mm}',
          minute: '{HH}:{mm}',
          second: '{HH}:{mm}:{ss}',
          millisecond: '{HH}:{mm}:{ss}',
        },
      },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'value',
      min: 0,
      ...(byteAxis(peak) ?? {}),
      splitNumber: 4,
      axisLabel: { formatter: (v: number) => format.axis(v) },
      splitLine: { show: true },
    },
    series,
  };
}
