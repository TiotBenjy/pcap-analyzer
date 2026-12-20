import { getRouteApi } from '@tanstack/react-router';
import { FileChartColumn, TriangleAlert } from 'lucide-react';
import { type ReactNode, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useViewRange } from '../../app/timeRange';
import { ApiError } from '../../api/client';
import { useServerInfo } from '../../api/queries';
import { useSessionReports, useStartReport } from '../../api/reportQueries';
import { TOO_MANY_REPORTS } from '../../api/reports';
import { useSession } from '../../api/sessionQueries';
import { SessionProblemCard } from '../../components/SessionProblemCard';
import type { ReportFormat } from '../../api/types/ReportFormat';
import type { ReportJob } from '../../api/types/ReportJob';
import type { ReportKind } from '../../api/types/ReportKind';
import type { ReportLang } from '../../api/types/ReportLang';
import type { ReportRequest } from '../../api/types/ReportRequest';
import type { ReportSection } from '../../api/types/ReportSection';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { EmptyState } from '../../components/EmptyState';
import { ErrorNote } from '../../components/ErrorNote';
import { ErrorState } from '../../components/ErrorState';
import { PageHeader } from '../../components/PageHeader';
import { SegmentedControl } from '../../components/SegmentedControl';
import { Skeleton } from '../../components/Skeleton';
import { Toggle } from '../../components/Toggle';
import { formatPeriod, formatTimestamp, timeZoneLabel } from '../../lib/format';
import { ReportStatus } from './ReportStatus';

const route = getRouteApi('/sessions/$sessionId');

/** Sections of the technical report, in document order (`netsift_report::Section`). */
const SECTIONS: readonly ReportSection[] = [
  'findings',
  'sources',
  'traffic',
  'web',
  'files',
  'messaging',
  'local',
  'indicators',
  'credentials',
  'appendix',
];

type Period = 'session' | 'range';

/** Reports view: choose a report and its options, then follow and open the files written. */
export default function ReportsView() {
  const { t } = useTranslation();
  const { sessionId } = route.useParams();
  const session = useSession(sessionId);
  const range = useViewRange();
  // No report of a session this server cannot read: its reason instead of the form.
  const problem = session.data?.problem;
  const reports = useSessionReports(sessionId, session.data !== undefined && problem === undefined);

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('nav.items.reports')} subtitle={session.data?.name ?? t('views.reports.subtitle')} />
      {problem !== undefined ? (
        <SessionProblemCard problem={problem} onRetry={() => void session.refetch()} />
      ) : (
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <ReportForm
          sessionId={sessionId}
          range={range}
          firstUs={session.data?.first_ts_us ?? null}
          lastUs={session.data?.last_ts_us ?? null}
        />
        <Card title={t('views.reports.list.title')}>
          {reports.isPending ? (
            <div className="flex flex-col gap-2" aria-busy="true">
              <Skeleton height={56} />
              <Skeleton height={56} />
            </div>
          ) : reports.isError ? (
            <ErrorState
              error={reports.error}
              message={t('views.reports.list.loadError')}
              onRetry={() => {
                void reports.refetch();
              }}
            />
          ) : reports.data.length === 0 ? (
            <EmptyState icon={FileChartColumn} title={t('views.reports.list.empty')} description={t('views.reports.list.emptyText')} />
          ) : (
            <ul aria-label={t('views.reports.list.label')} className="flex flex-col divide-y divide-line">
              {reports.data.map((job) => (
                <ReportItem key={job.id} job={job} sessionId={sessionId} />
              ))}
            </ul>
          )}
        </Card>
      </div>
      )}
    </div>
  );
}

const ITEM_KEYS = {
  summary: { en: 'summaryEn', fr: 'summaryFr' },
  technical: { en: 'technicalEn', fr: 'technicalFr' },
} as const;

function ReportItem({ job, sessionId }: { job: ReportJob; sessionId: string }) {
  const { t } = useTranslation();
  const title = t(`views.reports.list.item.${ITEM_KEYS[job.kind][job.lang]}`);
  const tags = [
    t(`views.reports.list.format.${job.format}`),
    job.from_us !== null || job.to_us !== null ? t('views.reports.list.rangeTag') : null,
    job.show_credentials ? t('views.reports.list.credentialsTag') : null,
  ].filter((x): x is string => x !== null);
  return (
    <li className="flex min-w-0 flex-col gap-2 py-3 first:pt-0 last:pb-0">
      <div className="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <h3 className="min-w-0 truncate font-medium">{title}</h3>
        <span className="num text-meta text-muted">
          {t('views.reports.list.created', { time: formatTimestamp(job.created_at_us), zone: timeZoneLabel() })}
        </span>
      </div>
      {tags.length > 0 && (
        <p className="flex flex-wrap gap-1.5">
          {tags.map((tag) => (
            <span key={tag} className="rounded border border-line px-1.5 text-meta text-muted">
              {tag}
            </span>
          ))}
        </p>
      )}
      <ReportStatus job={job} sessionId={sessionId} />
    </li>
  );
}

interface ReportFormProps {
  sessionId: string;
  range: { fromUs: number; toUs: number } | null;
  firstUs: number | null;
  lastUs: number | null;
}

function ReportForm({ sessionId, range, firstUs, lastUs }: ReportFormProps) {
  const { t, i18n } = useTranslation();
  const [kind, setKind] = useState<ReportKind>('summary');
  const [lang, setLang] = useState<ReportLang>(i18n.language.startsWith('fr') ? 'fr' : 'en');
  const [format, setFormat] = useState<ReportFormat>('html');
  const [period, setPeriod] = useState<Period>('range');
  const [sections, setSections] = useState<ReadonlySet<ReportSection>>(new Set(SECTIONS));
  const [showCredentials, setShowCredentials] = useState(false);
  const start = useStartReport(sessionId);
  const readOnly = useServerInfo().data?.read_only === true;
  const formId = useId();
  const sectionsId = useId();
  const rangeChosen = range !== null && period === 'range';
  const noSection = kind === 'technical' && sections.size === 0;

  const submit = () => {
    const request: ReportRequest = { kind, lang, format, show_credentials: showCredentials };
    if (kind === 'technical' && sections.size < SECTIONS.length) {
      request.sections = SECTIONS.filter((s) => sections.has(s));
    }
    if (rangeChosen) {
      request.from_us = range.fromUs;
      request.to_us = range.toUs;
    }
    start.mutate(request);
  };

  const toggleSection = (s: ReportSection, on: boolean) => {
    const next = new Set(sections);
    if (on) next.add(s);
    else next.delete(s);
    setSections(next);
  };

  const startError = start.error;
  const tooMany = startError instanceof ApiError && startError.kind === TOO_MANY_REPORTS;

  // The scope control already names the choice: the hint only gives the period it covers.
  const span = rangeChosen ? formatPeriod(range.fromUs, range.toUs) : formatPeriod(firstUs, lastUs);
  const periodText = span === '' ? undefined : t('views.reports.form.periodValue', { period: span, zone: timeZoneLabel() });

  return (
    <Card title={t('views.reports.form.title')}>
      <form
        id={formId}
        className="flex min-w-0 flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Field label={t('views.reports.form.kind')} hint={kind === 'summary' ? t('views.reports.form.summaryHint') : t('views.reports.form.technicalHint')}>
          <SegmentedControl
            hideLabel
            label={t('views.reports.form.kind')}
            value={kind}
            options={[
              { value: 'summary', label: t('views.reports.form.summary') },
              { value: 'technical', label: t('views.reports.form.technical') },
            ]}
            onChange={setKind}
          />
        </Field>
        <Field label={t('views.reports.form.lang')}>
          <SegmentedControl
            hideLabel
            label={t('views.reports.form.lang')}
            value={lang}
            options={[
              { value: 'en', label: t('views.reports.form.en') },
              { value: 'fr', label: t('views.reports.form.fr') },
            ]}
            onChange={setLang}
          />
        </Field>
        <Field label={t('views.reports.form.format')} hint={format === 'html' ? t('views.reports.form.htmlHint') : t('views.reports.form.pdfHint')}>
          <SegmentedControl
            hideLabel
            label={t('views.reports.form.format')}
            value={format}
            options={[
              { value: 'html', label: t('views.reports.form.html') },
              { value: 'pdf', label: t('views.reports.form.pdf') },
            ]}
            onChange={setFormat}
          />
        </Field>
        <Field label={t('views.exportPcap.dialog.scope')} hint={periodText}>
          {range === null ? (
            <p className="py-1">{t('views.exportPcap.dialog.session')}</p>
          ) : (
            <SegmentedControl
              hideLabel
              label={t('views.exportPcap.dialog.scope')}
              value={period}
              options={[
                { value: 'session', label: t('views.exportPcap.dialog.session') },
                { value: 'range', label: t('views.exportPcap.dialog.range') },
              ]}
              onChange={setPeriod}
            />
          )}
        </Field>
        {kind === 'technical' && (
          <fieldset aria-describedby={noSection ? sectionsId : undefined} className="flex min-w-0 flex-col gap-2">
            <legend className="flex w-full flex-wrap items-center justify-between gap-2">
              <span className="text-muted">{t('views.reports.form.sections')}</span>
              <span className="flex gap-1">
                <Button
                  variant="ghost"
                  onClick={() => {
                    setSections(new Set(SECTIONS));
                  }}
                >
                  {t('views.reports.form.allSections')}
                </Button>
                <Button
                  variant="ghost"
                  onClick={() => {
                    setSections(new Set());
                  }}
                >
                  {t('views.reports.form.noSections')}
                </Button>
              </span>
            </legend>
            <div className="grid grid-cols-1 gap-x-4 gap-y-1.5 sm:grid-cols-2">
              {SECTIONS.map((s) => (
                <label key={s} className="inline-flex min-w-0 items-center gap-2 text-body">
                  <input
                    type="checkbox"
                    checked={sections.has(s)}
                    onChange={(e) => {
                      toggleSection(s, e.target.checked);
                    }}
                  />
                  <span className="min-w-0 truncate" data-testid="truncatable" title={t(`views.reports.section.${s}`)}>
                    {t(`views.reports.section.${s}`)}
                  </span>
                </label>
              ))}
            </div>
            {noSection && (
              <p id={sectionsId} role="alert" className="text-meta text-danger">
                {t('views.reports.form.sectionsHint')}
              </p>
            )}
          </fieldset>
        )}
        <div className="flex flex-col gap-1.5">
          <div>
            <Toggle label={t('views.reports.form.credentials')} checked={showCredentials} onChange={setShowCredentials} />
          </div>
          {showCredentials ? (
            <p role="note" className="flex items-start gap-1.5 text-meta text-warning">
              <TriangleAlert aria-hidden size={16} strokeWidth={1.75} className="mt-px shrink-0" />
              {t('views.reports.form.credentialsWarning')}
            </p>
          ) : (
            <p className="text-meta text-muted">{t('views.reports.form.credentialsHint')}</p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="submit"
            variant="primary"
            disabled={readOnly || start.isPending || noSection}
            title={readOnly ? t('views.reports.form.readOnly') : undefined}
          >
            {t('views.reports.form.start')}
          </Button>
          {readOnly && <p className="text-meta text-muted">{t('views.reports.form.readOnly')}</p>}
        </div>
        {start.isError &&
          (tooMany ? (
            <p role="alert" className="text-meta text-danger">
              {t('views.reports.form.tooMany')}
            </p>
          ) : (
            <ErrorNote error={startError} format={(message) => t('views.reports.form.failed', { message: lowerFirst(message) })} />
          ))}
      </form>
    </Card>
  );
}

/** `Message` -> `message`, after a colon (French and English typography). */
function lowerFirst(message: string): string {
  return message.charAt(0).toLocaleLowerCase() + message.slice(1);
}

/** A labelled row of the form: label above under 640 px, at the left from 640 px; hint below. */
function Field({ label, hint, children }: { label: string; hint?: string | undefined; children: ReactNode }) {
  return (
    <div className="grid min-w-0 grid-cols-1 gap-x-4 gap-y-1.5 sm:grid-cols-[7rem_minmax(0,1fr)] sm:items-center">
      <span aria-hidden className="text-muted">
        {label}
      </span>
      <div className="min-w-0">{children}</div>
      {hint !== undefined && <p className="num text-meta text-muted [overflow-wrap:anywhere] sm:col-span-2">{hint}</p>}
    </div>
  );
}
