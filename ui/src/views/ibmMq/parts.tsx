import { ArrowRight } from 'lucide-react';
import { type ReactNode, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { Endpoint as EndpointValue } from '../../api/types/Endpoint';
import type { MqExcerpt } from '../../api/types/MqExcerpt';
import { Button } from '../../components/Button';
import { Endpoint } from '../../components/Endpoint';
import { SegmentedControl } from '../../components/SegmentedControl';
import { Skeleton } from '../../components/Skeleton';
import { formatByteCount } from '../../lib/format';
import { useMediaQuery } from '../../lib/useMediaQuery';
import { hexDump } from './format';
import { CaptureText } from '../../components/CaptureText';

export const SELECT_CLASS = 'h-8 w-full min-w-0 rounded-md border border-line bg-surface px-2 text-body sm:w-auto sm:max-w-60';

/** Grid of labelled values: as many columns as fit. */
export const DL = 'grid min-w-0 gap-3 [grid-template-columns:repeat(auto-fill,minmax(min(100%,11rem),1fr))]';

/** A segmented control from `sm`, a list below (long labels do not fit 375 px). */
export function Choice<V extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: V;
  options: readonly { value: V; label: string }[];
  onChange: (v: V) => void;
}) {
  const id = useId();
  return (
    <>
      <div className="hidden sm:block">
        <SegmentedControl hideLabel label={label} value={value} options={options} onChange={onChange} />
      </div>
      <div className="w-full sm:hidden">
        <label htmlFor={id} className="sr-only">
          {label}
        </label>
        <select
          id={id}
          value={value}
          onChange={(e) => {
            onChange(e.target.value as V);
          }}
          className={SELECT_CLASS}
        >
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </div>
    </>
  );
}

/** A labelled select of a filter band. */
export function Select<V extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: V;
  options: readonly { value: V; label: string }[];
  onChange: (v: V) => void;
}) {
  const id = useId();
  return (
    <>
      <label htmlFor={id} className="sr-only">
        {label}
      </label>
      <select
        id={id}
        value={value}
        onChange={(e) => {
          onChange(e.target.value as V);
        }}
        className={SELECT_CLASS}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </>
  );
}

/** One labelled value of a detail list. */
export function Field({ label, children, wide = false }: { label: string; children: ReactNode; wide?: boolean }) {
  return (
    <div className={wide ? 'flex min-w-0 flex-col gap-0.5 [grid-column:1/-1]' : 'flex min-w-0 flex-col gap-0.5'}>
      <dt className="text-meta text-muted">{label}</dt>
      <dd className="min-w-0 text-meta break-words">{children}</dd>
    </div>
  );
}

/** A titled block of a detail. */
export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-2">
      <h4 className="text-meta font-medium">{title}</h4>
      {children}
    </section>
  );
}

/** A name in a fixed-width font that breaks anywhere (queue, channel, queue manager names). */
export function Mono({ children, muted = false }: { children: ReactNode; muted?: boolean }) {
  return (
    <span className={`min-w-0 font-mono break-all ${muted ? 'text-muted' : ''}`}>
      {typeof children === 'string' ? <CaptureText value={children} /> : children}
    </span>
  );
}

/** Client, then arrow and server together: on one line when there is room, never an arrow at a line end. */
export function Pair({ client, server, port }: { client: EndpointValue; server: EndpointValue; port: number }) {
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta">
      <span className="min-w-0 max-w-full">
        <Endpoint endpoint={client} show="address" className="text-meta" />
      </span>
      <span className="flex min-w-0 items-center gap-1.5">
        <ArrowRight aria-hidden size={14} strokeWidth={1.75} className="shrink-0 text-faint" />
        <span className="min-w-0 max-w-full">
          <Endpoint endpoint={server} port={port} show="address" className="text-meta" />
        </span>
      </span>
    </span>
  );
}

export function ListLoading() {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-2 p-3 sm:p-4" aria-busy="true">
      <span className="sr-only">{t('common.loading')}</span>
      {[0, 1, 2, 3].map((i) => (
        <Skeleton key={i} height={32} />
      ))}
    </div>
  );
}

/** « Show all n » under a list cut to its first rows. */
export function ShowAll({ total, onShow }: { total: number; onShow: () => void }) {
  const { t } = useTranslation();
  return (
    <div>
      <Button variant="secondary" onClick={onShow}>
        {t('views.ibmMq.detail.showAll', { count: total })}
      </Button>
    </div>
  );
}

const SM_QUERY = '(min-width: 640px)';

type ExcerptMode = 'text' | 'hex';

/**
 * A message excerpt rendered by the server: text decoded at import (control characters escaped)
 * or a hexadecimal dump on 16 bytes (8 below `sm`), always as React text, never interpreted.
 * Wraps, never scrolls horizontally, no scroll of its own.
 */
export function ExcerptView({ excerpt, lead }: { excerpt: MqExcerpt; lead?: ReactNode }) {
  const { t } = useTranslation();
  const [mode, setMode] = useState<ExcerptMode>(excerpt.text === null ? 'hex' : 'text');
  const wide = useMediaQuery(SM_QUERY);
  if (excerpt.len === 0) return <p className="text-meta text-muted">{t('views.ibmMq.payload.empty')}</p>;
  const shown = formatByteCount(excerpt.excerpt_len);
  const size =
    excerpt.len === null
      ? t('views.ibmMq.payload.unknown', { shown })
      : excerpt.truncated
        ? t('views.ibmMq.payload.excerpt', {
            shown,
            total: formatByteCount(excerpt.len),
          })
        : t('views.ibmMq.payload.whole', {
            total: formatByteCount(excerpt.len),
          });
  const body = mode === 'text' && excerpt.text !== null ? excerpt.text : hexDump(excerpt.hex, wide ? 16 : 8);
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
        {lead}
        {excerpt.text !== null && (
          <SegmentedControl
            hideLabel
            label={t('views.ibmMq.payload.label')}
            value={mode}
            options={[
              { value: 'text', label: t('views.ibmMq.payload.text') },
              { value: 'hex', label: t('views.ibmMq.payload.hex') },
            ]}
            onChange={setMode}
          />
        )}
        <span className="num text-meta text-muted">{size}</span>
      </div>
      <pre
        data-testid="ibm-mq-excerpt"
        className="max-w-[100ch] min-w-0 rounded-md border border-line bg-surface p-2 font-mono text-meta leading-5 whitespace-pre-wrap [overflow-wrap:anywhere]"
      >
        <CaptureText multiline value={body} />
      </pre>
    </div>
  );
}
