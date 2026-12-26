import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { CountrySide } from '../../api/types/CountrySide';
import { escapeHtml } from '../../charts/text';
import { NO_DATA_FILL } from '../../charts/worldMapOption';
import { Flag } from '../../components/Flag';
import { WorldMap } from '../../components/WorldMap';
import { countryName } from '../../lib/countries';
import { formatBytes, formatCount, formatPercent, labelled } from '../../lib/format';
import { useTheme } from '../../theme/theme';
import { legendSteps } from './countryScale';

// Choropleth of the bytes per country of one side of the Connections view (docs/specs/connections.md):
// the five steps of the sequential scale on a logarithmic scale, a legend of their bounds, a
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
  const max = side.countries.reduce((m, c) => Math.max(m, c.bytes), 0);
  const steps = legendSteps(max, dark);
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
          <span aria-hidden className="inline-block size-3 shrink-0 rounded-sm border border-line" style={{ background: NO_DATA_FILL }} />
          <span>{t('views.connections.countries.noData')}</span>
        </span>
      </div>
    </div>
  );
}

/** Text equivalent of the map: every country with its bytes, share and hosts, folded by default. */
export function CountryTable({ side, title }: { side: CountrySide; title: string }) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const share = (bytes: number) => formatPercent(side.total_bytes > 0 ? bytes / side.total_bytes : 0, 1, lang);
  return (
    <details className="min-w-0 text-meta">
      <summary className="cursor-pointer text-muted hover:text-fg">
        {t('views.connections.countries.tableSummary', { count: side.countries.length })}
      </summary>
      <div className="relative mt-2 max-h-64 min-w-0 overflow-auto">
        <table className="w-full border-collapse text-table">
          <caption className="sr-only">{t('views.connections.countries.tableCaption', { title })}</caption>
          <thead>
            <tr className="border-b border-line text-muted">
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
                    <span className="truncate">{countryName(c.country, lang)}</span>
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
