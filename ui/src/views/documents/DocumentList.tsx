import { AlertTriangle, ArrowRight, Download } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { downloadObject } from '../../api/objects';
import type { ObjectItem } from '../../api/types/ObjectItem';
import { Badge } from '../../components/Badge';
import { Button } from '../../components/Button';
import { CopyButton } from '../../components/CopyButton';
import { Endpoint } from '../../components/Endpoint';
import { ErrorNote } from '../../components/ErrorNote';
import { ExpandableList } from '../../components/ExpandableList';
import { MiddleTruncate } from '../../components/MiddleTruncate';
import { Timestamp } from '../../components/Timestamp';
import { formatByteCount, formatBytes, formatCount, formatTimestamp } from '../../lib/format';
import { displayName, formatLabel } from './format';
import { CaptureText } from '../../components/CaptureText';

/** One labelled value of the detail: label on the baseline of its value, one line height for all. */
function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5 sm:flex-row sm:items-baseline sm:gap-3">
      <dt className="shrink-0 text-meta leading-5 text-muted sm:w-40">{label}</dt>
      <dd className="min-w-0 flex-1 text-meta leading-5">{children}</dd>
    </div>
  );
}

/** Column layout of the rows on wide screens. */
const GRID =
  'md:grid md:grid-cols-[72px_minmax(0,1fr)_80px_56px_minmax(8.5rem,auto)] md:items-center md:gap-3 ' +
  'xl:grid-cols-[64px_minmax(0,1fr)_80px_48px_minmax(0,1.7fr)_minmax(8.5rem,auto)]';

interface DocumentListProps {
  sessionId: string;
  items: readonly ObjectItem[];
  oneDay: boolean;
  hasMore: boolean;
  loadingMore: boolean;
  onLoadMore: () => void;
}

export function DocumentList({ sessionId, items, oneDay, hasMore, loadingMore, onLoadMore }: DocumentListProps) {
  const { t } = useTranslation();
  return (
    <ExpandableList
      items={items}
      getKey={(x) => x.sha256}
      ariaLabel={t('views.documents.list.label')}
      header={<Header />}
      renderRow={(x) => <Row item={x} oneDay={oneDay} />}
      renderDetail={(x) => <Detail sessionId={sessionId} item={x} oneDay={oneDay} />}
      rowLabel={(x) =>
        t('views.documents.list.rowLabel', {
          name: displayName(x) ?? t('views.documents.list.noName'),
          format: formatLabel(x.format),
          size: formatBytes(x.size),
        }) + `, ${formatTimestamp(x.first_ts_us, !oneDay)}`
      }
      hasMore={hasMore}
      loadingMore={loadingMore}
      onLoadMore={onLoadMore}
    />
  );
}

function Header() {
  const { t } = useTranslation();
  return (
    <div aria-hidden className="hidden border-b border-line py-2 pr-3 pl-9 text-meta font-medium text-muted md:block">
      <div className={GRID}>
        <span>{t('views.documents.list.col.type')}</span>
        <span>{t('views.documents.list.col.name')}</span>
        <span className="text-right">{t('views.documents.list.col.size')}</span>
        <span>{t('views.documents.list.col.protocol')}</span>
        <span className="hidden xl:block">{t('views.documents.list.col.endpoints')}</span>
        <span className="text-right">{t('views.documents.list.col.time')}</span>
      </div>
    </div>
  );
}

function FormatBadge({ item }: { item: ObjectItem }) {
  const { t } = useTranslation();
  return (
    <Badge title={t(`views.documents.category.${categoryKey(item.category)}`)} className="max-w-full min-w-0 overflow-hidden">
      <span className="truncate font-mono">{formatLabel(item.format)}</span>
    </Badge>
  );
}

type CategoryKey = 'image' | 'document' | 'archive' | 'executable' | 'text' | 'media' | 'other';
const CATEGORY_KEYS = new Set<string>(['image', 'document', 'archive', 'executable', 'text', 'media', 'other']);

function categoryKey(category: string): CategoryKey {
  return CATEGORY_KEYS.has(category) ? (category as CategoryKey) : 'other';
}

function MismatchBadge() {
  const { t } = useTranslation();
  return (
    <Badge tone="warning" className="shrink-0">
      <span className="inline-flex items-center gap-1">
        <AlertTriangle aria-hidden size={12} strokeWidth={1.75} />
        {t('views.documents.list.misleading')}
      </span>
    </Badge>
  );
}

function Row({ item: x, oneDay }: { item: ObjectItem; oneDay: boolean }) {
  const { t } = useTranslation();
  const name = displayName(x);
  return (
    <span className={`flex min-w-0 flex-col gap-1 ${GRID}`}>
      <span className="hidden min-w-0 md:block">
        <FormatBadge item={x} />
      </span>
      <span className="flex min-w-0 items-center gap-2">
        {name === null ? (
          <span className="truncate text-meta text-muted">{t('views.documents.list.noName')}</span>
        ) : (
          <MiddleTruncate text={name} {...(x.uri === null ? {} : { title: x.uri })} className="font-mono text-meta" />
        )}
        {x.mismatch && <MismatchBadge />}
      </span>
      {/* Narrow screens: format, size, protocol and time share a line. */}
      <span className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 md:contents">
        <span className="min-w-0 md:hidden">
          <FormatBadge item={x} />
        </span>
        <span className="num shrink-0 text-meta md:text-right">{formatBytes(x.size)}</span>
        <span className="shrink-0 text-meta text-muted uppercase">{x.source}</span>
        <span className="hidden min-w-0 items-center gap-1.5 text-meta xl:flex">
          <span className="min-w-0 shrink">
            <Endpoint endpoint={x.client} show="address" className="text-meta" />
          </span>
          <ArrowRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0 text-faint" />
          <span className="min-w-0 shrink">
            <Endpoint endpoint={x.server} port={x.server_port} show="address" className="text-meta" />
          </span>
        </span>
        <Timestamp us={x.first_ts_us} withDate={!oneDay} className="shrink-0 text-meta text-muted md:text-right" />
      </span>
    </span>
  );
}

/** Label of the URL or path of an object, by origin. */
function locationLabel(source: string) {
  if (source === 'http') return 'views.documents.detail.url' as const;
  return source === 'smb' ? ('views.documents.detail.smbPath' as const) : ('views.documents.detail.path' as const);
}

function Detail({ sessionId, item: x, oneDay }: { sessionId: string; item: ObjectItem; oneDay: boolean }) {
  const { t } = useTranslation();
  const [error, setError] = useState<unknown>(null);
  const location = x.source === 'http' ? (x.url ?? x.uri) : x.uri;
  return (
    <div className="flex min-w-0 flex-col gap-3">
      {x.mismatch && (
        <p role="note" className="flex min-w-0 items-start gap-2 text-meta text-warning">
          <AlertTriangle aria-hidden size={16} strokeWidth={1.75} className="mt-0.5 shrink-0" />
          <span className="min-w-0">{t('views.documents.detail.mismatchNote', { format: formatLabel(x.format) })}</span>
        </p>
      )}
      <dl className="flex min-w-0 flex-col gap-2">
        <Field label={t('views.documents.detail.category')}>
          <span className="flex min-w-0 flex-wrap items-center gap-2 text-meta">
            <FormatBadge item={x} />
            <span>{t(`views.documents.category.${categoryKey(x.category)}`)}</span>
            <span className="num text-muted">{formatByteCount(x.size)}</span>
          </span>
        </Field>
        <Field label={t('views.documents.detail.type')}>
          <span className="font-mono text-meta [overflow-wrap:anywhere]">{x.mime}</span>
        </Field>
        {x.declared_type !== null && (
          <Field label={t('views.documents.detail.declared')}>
            <span className="font-mono text-meta [overflow-wrap:anywhere]">
              <CaptureText value={x.declared_type} />
            </span>
          </Field>
        )}
        {x.share !== null && (
          <Field label={t('views.documents.detail.share')}>
            <span className="font-mono text-meta [overflow-wrap:anywhere]"><CaptureText value={x.share} /></span>
          </Field>
        )}
        {location !== null && (
          <Field label={t(locationLabel(x.source))}>
            {/* Text only, never a link: nothing from the capture is fetched or opened. */}
            <span className="font-mono text-meta [overflow-wrap:anywhere]"><CaptureText value={location} /></span>
          </Field>
        )}
        <Field label={t('views.documents.detail.client')}>
          <Endpoint endpoint={x.client} show="both" className="text-meta" />
        </Field>
        <Field label={t('views.documents.detail.server')}>
          <Endpoint endpoint={x.server} port={x.server_port} show="both" className="text-meta" />
        </Field>
        <Field label={t('views.documents.detail.flow')}>
          <span className="num font-mono text-meta">{x.flow_id}</span>
        </Field>
        <Field label={t('views.documents.detail.occurrences')}>
          <span className="num text-meta">{formatCount(x.occurrences)}</span>
        </Field>
        <Field label={t('views.documents.detail.firstSeen')}>
          <Timestamp us={x.first_ts_us} withDate={!oneDay} className="text-meta" />
        </Field>
        {x.last_ts_us !== x.first_ts_us && (
          <Field label={t('views.documents.detail.lastSeen')}>
            <Timestamp us={x.last_ts_us} withDate={!oneDay} className="text-meta" />
          </Field>
        )}
        <Field label={t('views.documents.detail.sha256')}>
          <span className="flex min-w-0 items-center gap-1">
            <span className="min-w-0 font-mono text-meta [overflow-wrap:anywhere]">{x.sha256}</span>
            <CopyButton value={x.sha256} name={t('views.documents.detail.sha256')} />
          </span>
        </Field>
      </dl>
      <div className="flex min-w-0 flex-col gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Button
            onClick={() => {
              setError(null);
              downloadObject(sessionId, x).catch((e: unknown) => {
                setError(e);
              });
            }}
          >
            <Download aria-hidden size={16} strokeWidth={1.75} />
            {t('views.documents.detail.download')}
          </Button>
          <span className="min-w-0 text-meta text-muted">{t('views.documents.detail.downloadNote')}</span>
        </div>
        {error !== null && <ErrorNote error={error} format={(message) => t('views.documents.detail.downloadError', { message })} />}
      </div>
    </div>
  );
}
