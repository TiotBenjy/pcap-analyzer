import { formatCount } from '../lib/format';

interface DonutTotalProps {
  /** Total of the parts. */
  value: number;
  /** What is counted, agreed with the value ("host", "requests"). */
  unit: string;
  /** Vertical center of the donut (CSS length: `42%`, `104px`). */
  top: string;
}

/**
 * Total in the hole of a donut (docs/UI_GUIDELINES.md): the number, then what it counts. Placed over
 * the chart by the view, inside a `relative` wrapper; hidden from assistive technology, the chart
 * label and its legend say it.
 */
export function DonutTotal({ value, unit, top }: DonutTotalProps) {
  return (
    <div
      aria-hidden
      data-testid="donut-total"
      className="pointer-events-none absolute left-1/2 flex -translate-x-1/2 -translate-y-1/2 flex-col items-center"
      style={{ top }}
    >
      <span className="num text-card font-semibold">{formatCount(value)}</span>
      <span className="text-meta text-muted">{unit}</span>
    </div>
  );
}
