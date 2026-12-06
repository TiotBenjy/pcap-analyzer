import { useId } from 'react';
import { useTranslation } from 'react-i18next';

/** Default minimal delay between two appends of a folder watch (ADR-041). */
export const DEFAULT_WATCH_INTERVAL_S = 60;
const CHOICES = [30, 60, 300, 900] as const;

interface Props {
  value: number;
  onChange: (seconds: number) => void;
}

/** Minimal delay between two appends of a folder watch. */
export function WatchIntervalSelect({ value, onChange }: Props) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
      <label htmlFor={id} className="text-meta font-medium text-muted">
        {t('views.import.watchInterval')}
      </label>
      <select
        id={id}
        value={value}
        onChange={(e) => {
          onChange(Number(e.target.value));
        }}
        className="h-8 min-w-0 rounded-md border border-line bg-surface px-2"
      >
        {CHOICES.map((s) => (
          <option key={s} value={s}>
            {s < 60 ? t('views.import.everySeconds', { count: s }) : t('views.import.everyMinutes', { count: s / 60 })}
          </option>
        ))}
      </select>
    </div>
  );
}
