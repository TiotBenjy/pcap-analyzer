import { CircleAlert, CircleCheck, LoaderCircle, Unplug } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { importFraction, isActive, isFinalizing, reopenImportProgress, stepNumber, useImportState } from '../app/importTracker';
import { cn } from '../lib/cn';
import { formatPercent, labelled } from '../lib/format';
import { SM_QUERY, useMediaQuery } from '../lib/useMediaQuery';

/**
 * Discreet header indicator of the tracked import: percentage while it runs, final state once it
 * ends. Clicking it reopens the import progress. Below 640 px, beside the time range chip, it
 * keeps its icon and a figure only (percentage, finalization step), the full text on hover.
 */
export function ImportIndicator() {
  const { t, i18n } = useTranslation();
  const { current } = useImportState();
  const wide = useMediaQuery(SM_QUERY);
  if (current === null) return null;

  const active = isActive(current);
  const failed = current.status === 'failed';
  const lost = current.status === 'lost';
  const fraction = importFraction(current.progress?.bytes_done ?? 0, current.progress?.bytes_total ?? 0);
  const percent = formatPercent(fraction, 0, i18n.language);
  // A re-analysis (ADR-069) says so: its session is not new, and a cancellation changes nothing.
  const re = current.kind === 'reanalyze';
  let text: string = re ? t('views.reanalyze.indicator.done') : t('views.import.indicatorDone');
  let short: string | null = null;
  let Icon = CircleCheck;
  const progress = current.progress;
  if (active && re && current.status === 'cancelling') {
    text = t('views.reanalyze.indicator.cancelling');
    short = percent;
    Icon = LoaderCircle;
  } else if (active && progress !== null && isFinalizing(progress)) {
    text = t('views.import.indicatorFinalizing', { n: stepNumber(progress), total: progress.steps_total });
    short = `${stepNumber(progress)}/${progress.steps_total}`;
    Icon = LoaderCircle;
  } else if (active) {
    text = re ? t('views.reanalyze.indicator.running', { percent }) : t('views.import.indicator', { percent });
    short = percent;
    Icon = LoaderCircle;
  } else if (lost) {
    text = t('views.import.indicatorLost');
    Icon = Unplug;
  } else if (failed) {
    text = re
      ? current.cancelled
        ? t('views.reanalyze.indicator.cancelled')
        : t('views.reanalyze.indicator.failed')
      : t('views.import.indicatorFailed');
    Icon = CircleAlert;
  }

  const title = re ? t('views.reanalyze.indicator.label') : t('views.import.indicatorLabel');
  const label = labelled(title, text, i18n.language);
  const shown = wide ? text : short;
  return (
    <button
      type="button"
      onClick={reopenImportProgress}
      aria-label={label}
      title={wide ? title : label}
      data-testid="import-indicator"
      // Compact, the figure is never cut: the view name of the header gives way instead.
      className={cn(
        'inline-flex h-8 items-center gap-1.5 rounded-md px-2 text-meta font-medium text-muted hover:bg-subtle hover:text-fg',
        wide ? 'min-w-0 shrink' : 'shrink-0',
      )}
    >
      <Icon
        aria-hidden
        size={16}
        strokeWidth={1.75}
        className={cn(
          'shrink-0',
          active && 'text-accent motion-safe:animate-spin',
          failed && 'text-danger',
          lost && 'text-warning',
          !active && !failed && !lost && 'text-success',
        )}
      />
      {shown !== null && <span className="num truncate">{shown}</span>}
    </button>
  );
}
