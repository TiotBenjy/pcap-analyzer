import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { CountrySide } from '../../api/types/CountrySide';
import { escapeHtml } from '../../charts/text';
import { noDataStyle } from '../../charts/worldMapOption';
import { Flag } from '../../components/Flag';
import { WorldMap } from '../../components/WorldMap';
import { countryName } from '../../lib/countries';
import { formatBytes, formatCount, formatPercent, labelled } from '../../lib/format';
import { cn } from '../../lib/cn';
import { MD_QUERY, useMediaQuery } from '../../lib/useMediaQuery';
import { useTheme } from '../../theme/theme';
import { legendSteps } from './countryScale';

// Choropleth of the bytes per country of one side of the Connections view (docs/specs/connections.md):
// four blue steps on a logarithmic scale from the smallest to the largest country, a legend of their bounds, a
// distinct fill for the countries without traffic, a tooltip per country and, as its text
// equivalent, the table of every country (`CountryTable`).

export function CountryMap({ side, title }: { side: CountrySide; title: string }) {
  const { t, i18n } = useTranslation();
  const { theme } = useTheme();
  const dark = theme === 'dark';
  const lang = i18n.language;
  const values = useMemo(() => new Map(side.countries.map((c) => [c.country, c.bytes])), [side.countries]);
  const byCode = useMemo(() => new Map(side.countries.map((c) => [c.country, c])), [side.countries]);
  const tooltip = useMemo(
    () => (code: string) => {
      const name = escapeHtml(countryName(code, lang));
      const c = byCode.get(code);
      if (c === undefined) return labelled(`<b>${name}</b>`, escapeHtml(t('views.connections.countries.noData')), lang);
      const pct = formatPercent(side.total_bytes > 0 ? c.bytes / side.total_bytes : 0, 1, lang);
      return [
        `<b>${name}</b>`,
        escapeHtml(`${formatBytes(c.bytes)} (${pct})`),
        escapeHtml(t('views.connections.countries.hosts', { count: c.hosts })),
      ].join('<br/>');
    },
    [byCode, lang, side.total_bytes, t],
  );
  const traffic = side.countries.map((c) => c.bytes).filter((b) => b > 0);
  const max = Math.max(0, ...traffic);
  const steps = legendSteps(Math.min(max, ...traffic), max, dark);
  const noData = noDataStyle(dark);
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <WorldMap
        values={values}
        points={false}
        scale="full"
        dark={dark}
        tooltip={tooltip}
        ariaLabel={t('views.connections.countries.mapLabel', { title })}
        errorText={t('views.connections.countries.loadError')}
      />
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-meta text-muted" data-testid="country-legend">
        <span className="sr-only">{t('views.connections.countries.legendLabel')}</span>
        {steps.map((s) => (
          <span key={s.from} className="inline-flex items-center gap-1.5">
            <span aria-hidden className="inline-block size-3 shrink-0 rounded-sm" style={{ background: s.color }} />
            <span className="num">{t('views.connections.countries.from', { value: formatBytes(s.from) })}</span>
          </span>
        ))}
        <span className="inline-flex items-center gap-1.5">
          <span
            aria-hidden
            className="inline-block size-3 shrink-0 rounded-sm border"
            style={{ background: noData.fill, borderColor: noData.border }}
          />
          <span>{t('views.connections.countries.noData')}</span>
        </span>
      </div>
    </div>
  );
}

/** Smallest share written as a number; a smaller non-zero share reads "< 0.1 %", never "0 %". */
const SMALLEST_SHARE = 0.001;

/**
 * Text equivalent of the map: every country with its bytes, share and hosts, folded by default.
 * From 768 px the table scrolls in its own box under a sticky header; below, it flows in the page
 * (no nested scrolling).
 */
export function CountryTable({ side, title }: { side: CountrySide; title: string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const wide = useMediaQuery(MD_QUERY);
  const share = (bytes: number) => {
    const fraction = side.total_bytes > 0 ? bytes / side.total_bytes : 0;
    if (fraction > 0 && fraction < SMALLEST_SHARE) {
      return t('views.connections.countries.belowShare', { share: formatPercent(SMALLEST_SHARE, 1, lang) });
    }
    return formatPercent(fraction, 1, lang);
  };
  return (
    <details className="min-w-0 text-meta">
      <summary className="cursor-pointer text-muted hover:text-fg">
        {t('views.connections.countries.tableSummary', { count: side.countries.length })}
      </summary>
      <div className={cn('relative mt-2 min-w-0', wide && 'max-h-64 overflow-auto')} data-testid="country-table-scroll">
        <table className="w-full border-collapse text-table">
          <caption className="sr-only">{t('views.connections.countries.tableCaption', { title })}</caption>
          <thead className="sticky top-0 z-[1] bg-surface shadow-[inset_0_-1px_0_var(--color-line)]">
            <tr className="text-muted">
              <th scope="col" className="py-1 pr-2 text-left font-medium">
                {t('views.connections.countries.col.country')}
              </th>
              <th scope="col" className="w-px px-2 py-1 text-right font-medium whitespace-nowrap">
                {t('views.connections.countries.col.bytes')}
              </th>
              <th scope="col" className="w-px px-2 py-1 text-right font-medium whitespace-nowrap">
                {t('views.connections.countries.col.share')}
              </th>
              <th scope="col" className="w-px py-1 pl-2 text-right font-medium whitespace-nowrap">
                {t('views.connections.countries.col.hosts')}
              </th>
            </tr>
          </thead>
          <tbody>
            {side.countries.map((c) => (
              <tr key={c.country} className="border-b border-line last:border-b-0">
                <th scope="row" className="max-w-0 py-1 pr-2 text-left font-normal">
                  <span className="flex min-w-0 items-center gap-1.5">
                    <Flag country={c.country} />
                    <span className="truncate" data-testid="truncatable" title={countryName(c.country, lang)}>
                      {countryName(c.country, lang)}
                    </span>
                  </span>
                </th>
                <td className="num px-2 py-1 text-right whitespace-nowrap">{formatBytes(c.bytes)}</td>
                <td className="num px-2 py-1 text-right whitespace-nowrap">{share(c.bytes)}</td>
                <td className="num py-1 pl-2 text-right whitespace-nowrap">{formatCount(c.hosts)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}
