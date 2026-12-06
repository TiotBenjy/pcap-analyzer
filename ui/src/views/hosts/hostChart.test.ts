import { describe, expect, it } from 'vitest';
import { buildHostChart, hostBucketTimes, isEmptyTimeline } from './hostChart';

const data = { start_us: 1_000_000, bucket_us: 500_000, sent: [10, 0, 30], received: [5, 0, 0] };
const format = { value: String, axis: String, bucket: (ms: number) => `t${ms}`, total: 'Total', sent: 'Sent', received: 'Received' };

describe('host chart', () => {
  it('puts both directions on the buckets of the period', () => {
    expect(hostBucketTimes(data)).toEqual([1000, 1500, 2000]);
    const option = buildHostChart(data, format, 'bottom', false) as {
      series: { name: string; data: [number, number][] }[];
      xAxis: { min: number; max: number };
      legend: { orient: string };
    };
    expect(option.series.map((s) => s.name)).toEqual(['Sent', 'Received']);
    expect(option.series[0]?.data).toEqual([
      [1000, 10],
      [1500, 0],
      [2000, 30],
    ]);
    expect(option.xAxis).toMatchObject({ min: 1000, max: 2500 });
    expect(option.legend.orient).toBe('horizontal');
    expect((buildHostChart(data, format, 'right', true) as { legend: { orient: string } }).legend.orient).toBe('vertical');
  });

  it('knows an empty period', () => {
    expect(isEmptyTimeline(data)).toBe(false);
    expect(isEmptyTimeline({ ...data, sent: [0, 0], received: [0, 0] })).toBe(true);
    expect(isEmptyTimeline({ ...data, sent: [], received: [] })).toBe(true);
  });
});
