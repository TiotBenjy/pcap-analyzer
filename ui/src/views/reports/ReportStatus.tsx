import { Download, ExternalLink, FolderOpen, X } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useCancelReport } from '../../api/reportQueries';
import { deliversByFolder, openExportFolder } from '../../api/exports';
import { openReportFile, reportFileUrl } from '../../api/reports';
import type { ReportJob } from '../../api/types/ReportJob';
import { Button } from '../../components/Button';
import { CopyButton } from '../../components/CopyButton';
import { ErrorNote } from '../../components/ErrorNote';
import { MiddleTruncate } from '../../components/MiddleTruncate';
import { formatBytes } from '../../lib/format';

/** Progress, result or error of one report, with its actions (cancel, open, download). */
export function ReportStatus({ job, sessionId }: { job: ReportJob; sessionId: string }) {
  const { t, i18n } = useTranslation();
  const cancel = useCancelReport(sessionId);
  const [openFailed, setOpenFailed] = useState<unknown>(null);

  if (job.state === 'running') {
    const share = job.steps_total > 0 ? Math.min(1, job.steps_done / job.steps_total) : 0;
    return (
      <div role="status" className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-meta">
        <div className="flex min-w-0 flex-1 basis-48 flex-col gap-1">
          <p>
            {job.steps_total === 0
              ? t('views.reports.status.starting')
              : t('views.reports.status.running', { done: job.steps_done, total: job.steps_total })}
          </p>
          <div aria-hidden className="h-1.5 overflow-hidden rounded-full bg-subtle">
            <div className="h-full rounded-full bg-accent" style={{ width: `${Math.max(1, share * 100)}%` }} />
          </div>
        </div>
        <Button
          variant="ghost"
          disabled={cancel.isPending}
          onClick={() => {
            cancel.mutate(job.id);
          }}
        >
          <X aria-hidden size={16} strokeWidth={1.75} />
          {t('views.reports.status.cancel')}
        </Button>
      </div>
    );
  }
  if (job.state === 'failed') {
    // The cause stays in the server log: a message of the API is not translated.
    const key = job.error?.status === 404 ? 'failedSession' : 'failed';
    return (
      <p role="alert" className="text-meta text-danger">
        {t(`views.reports.status.${key}`)}
      </p>
    );
  }
  if (job.state === 'cancelled') {
    return (
      <p role="status" className="text-meta text-muted">
        {t('views.reports.status.cancelled')}
      </p>
    );
  }
  const opening = (open: () => Promise<void>) => () => {
    setOpenFailed(null);
    open().catch((e: unknown) => {
      setOpenFailed(e);
    });
  };
  return (
    <div role="status" className="flex min-w-0 flex-col gap-2 text-meta">
      <p className="text-success">
        {t('views.reports.status.done', { count: job.findings ?? 0, size: formatBytes(job.bytes_written, i18n.language) })}
      </p>
      <div className="flex min-w-0 items-center gap-1.5">
        <span className="shrink-0 text-muted">{t('views.reports.status.file')}</span>
        <MiddleTruncate text={job.file_name} className="font-mono" />
        <CopyButton value={job.file_name} name={t('views.reports.status.file')} />
      </div>
      <div className="flex flex-wrap gap-2">
        {deliversByFolder() ? (
          <>
            {job.path !== null && (
              <Button onClick={opening(() => openReportFile(job.path ?? ''))}>
                <ExternalLink aria-hidden size={16} strokeWidth={1.75} />
                {t('views.reports.status.open')}
              </Button>
            )}
            <Button onClick={opening(() => openExportFolder(job.folder))}>
              <FolderOpen aria-hidden size={16} strokeWidth={1.75} />
              {t('views.reports.status.openFolder')}
            </Button>
          </>
        ) : (
          <a
            href={reportFileUrl(job.id)}
            download={job.file_name}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-surface px-3 font-medium text-fg hover:bg-subtle"
          >
            <Download aria-hidden size={16} strokeWidth={1.75} />
            {t('views.reports.status.download')}
          </a>
        )}
      </div>
      {openFailed !== null && <ErrorNote error={openFailed} format={() => t('views.reports.status.openError')} />}
    </div>
  );
}
