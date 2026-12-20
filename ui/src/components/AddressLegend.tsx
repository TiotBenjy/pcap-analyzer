import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ADDRESS_CATEGORIES, LEGEND_CATEGORIES, OTHER_COLOR } from '../charts/palette';

/**
 * The one legend of the address categories (Connections, Network): the same entries, swatches and
 * labels in every view, then "Other" for the grey (reserved and unspecified addresses, folded
 * hosts, countries). `extra`: a hint of the view at the end of the line.
 */
export function AddressLegend({ extra }: { extra?: ReactNode }) {
  const { t } = useTranslation();
  return (
    <ul aria-label={t('addressLegend.label')} className="flex flex-wrap gap-x-4 gap-y-1 text-meta text-muted">
      {LEGEND_CATEGORIES.map((c) => (
        <li key={c} className="inline-flex items-center gap-1.5">
          <span aria-hidden className="size-2.5 rounded-full" style={{ background: ADDRESS_CATEGORIES[c].color }} />
          {t(`addressCategories.${c}`)}
        </li>
      ))}
      <li className="inline-flex items-center gap-1.5">
        <span aria-hidden className="size-2.5 rounded-full" style={{ background: OTHER_COLOR }} />
        {t('addressLegend.other')}
      </li>
      {extra !== undefined && <li>{extra}</li>}
    </ul>
  );
}
