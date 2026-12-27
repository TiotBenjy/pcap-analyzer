import { useQueryClient } from '@tanstack/react-query';
import { History, Info, RefreshCw, X } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { useServerInfo } from '../../api/queries';
import { sessionKeys } from '../../api/sessionQueries';
import { reanalyzeSession } from '../../api/sessions';
import type { ReanalyzeSource } from '../../api/types/ReanalyzeSource';
import type { SessionSummary } from '../../api/types/SessionSummary';
import { getImportState, isActive, reopenImportProgress, trackImport, useImportState } from '../../app/importTracker';
import { Button } from '../../components/Button';
import { CaptureText } from '../../components/CaptureText';
import { Dialog } from '../../components/Dialog';
import { ErrorNote } from '../../components/ErrorNote';
import { en } from '../../i18n/en';
import { formatCount } from '../../lib/format';
import { visibleText } from '../../lib/visibleText';
import { bannerKey, canReanalyze, hideBanner, isBannerHidden, missingSummary, reanalyzeSources } from './reanalyze';

/** Follows the re-analysis of `session` in the progress dialog (tracked again if needed). */
function showProgress(session: SessionSummary): void {
  const { current } = getImportState();
  if (current?.sessionId !== session.id || !isActive(current)) trackImport(session.id, session.name, 'reanalyze');
  reopenImportProgress();
}

/** True while this window follows a re-analysis of the session it has not seen end yet. */
function useTrackedRun(sessionId: string): boolean {
  const { current } = useImportState();
  return current?.sessionId === sessionId && current.kind === 'reanalyze' && isActive(current);
}

/**
 * Banner of the session views when an older version analyzed the session (P7.13, ADR-069): what
 * it lacks and the re-analysis, or the re-analysis running. Hidden per session by the user until
 * what it lacks changes; nothing for a session up to date.
 */
export function ReanalyzeBanner({ session }: { session: SessionSummary }) {
  const { t } = useTranslation();
  const info = useServerInfo();
  const readOnly = info.data?.read_only === true;
  const tracked = useTrackedRun(session.id);
  const [confirming, setConfirming] = useState(false);
  const status = session.outdated;
  const key = status === undefined ? null : bannerKey(session.id, status);
  const [hidden, setHidden] = useState(() => key !== null && isBannerHidden(key));
  const [hiddenKey, setHiddenKey] = useState(key);
  // Another session, or a different list of missing analyses: read the preference again.
  if (hiddenKey !== key) {
    setHiddenKey(key);
    setHidden(key !== null && isBannerHidden(key));
  }

  if (session.reanalyzing === true || tracked) {
    return (
      <Frame testId="reanalyze-running" icon={<RefreshCw aria-hidden size={16} strokeWidth={1.75} className="mt-2 shrink-0 text-accent" />}>
        <p className="min-w-0 break-words">{t('views.reanalyze.running')}</p>
        <Button
          onClick={() => {
            showProgress(session);
          }}
        >
          {t('views.reanalyze.showProgress')}
        </Button>
      </Frame>
    );
  }
  if (status === undefined || key === null || hidden) return null;

  const watching = session.watch?.active === true;
  const unavailable = readOnly ? t('views.reanalyze.readOnly') : watching ? t('views.reanalyze.watching') : null;
  const missing = missingSummary(t, status);
  return (
    <>
      <Frame
        testId="reanalyze-banner"
        icon={<Info aria-hidden size={16} strokeWidth={1.75} className="mt-2 shrink-0 text-accent" />}
        onDismiss={() => {
          hideBanner(key);
          setHidden(true);
        }}
      >
        <div className="flex min-w-0 flex-col gap-0.5">
          <p className="break-words">
            {status.version === null
              ? t('views.reanalyze.bannerUnknown')
              : t('views.reanalyze.banner', { version: status.version })}
          </p>
          {missing.text !== '' && (
            <p
              className="break-words text-meta text-muted [overflow-wrap:anywhere]"
              {...(missing.full === missing.text ? {} : { title: missing.full })}
            >
              {t('views.reanalyze.missing', { list: missing.text })}
            </p>
          )}
        </div>
        <Button
          variant="primary"
          disabled={unavailable !== null || !canReanalyze(session)}
          title={unavailable ?? undefined}
          onClick={() => {
            setConfirming(true);
          }}
        >
          {t('views.reanalyze.action')}
        </Button>
      </Frame>
      {confirming && (
        <ReanalyzeDialog
          session={session}
          onClose={() => {
            setConfirming(false);
          }}
        />
      )}
    </>
  );
}

interface FrameProps {
  testId: string;
  icon: ReactNode;
  children: ReactNode;
  onDismiss?: () => void;
}

/** Bordered notice above the view: icon, message and action (wrapping), dismiss button. */
function Frame({ testId, icon, children, onDismiss }: FrameProps) {
  const { t } = useTranslation();
  return (
    <div
      role="status"
      data-testid={testId}
      className="mb-4 flex min-w-0 items-start gap-2 rounded-md border border-line bg-surface py-1.5 pr-1.5 pl-3"
    >
      {icon}
      <div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-x-3 gap-y-1.5 py-1">{children}</div>
      {onDismiss !== undefined && (
        <Button variant="ghost" icon aria-label={t('views.reanalyze.dismiss')} title={t('views.reanalyze.dismiss')} onClick={onDismiss}>
          <X aria-hidden size={16} strokeWidth={1.75} />
        </Button>
      )}
    </div>
  );
}

type RefusalKey = keyof (typeof en)['views']['reanalyze']['refused'];
const PROBLEM_PREFIX = 'urn:netsift:problem:';

/** Message of a refused start: a known refusal in words, else the error as the app shows it. */
function refusalCode(error: unknown): RefusalKey | null {
  if (!(error instanceof ApiError) || !error.kind.startsWith(PROBLEM_PREFIX)) return null;
  const code = error.kind.slice(PROBLEM_PREFIX.length);
  return Object.hasOwn(en.views.reanalyze.refused, code) ? (code as RefusalKey) : null;
}

/**
 * Confirmation of a re-analysis, then its start: the progress dialog follows it. A refusal stays
 * in the dialog: the chunks missing or modified, or why the session cannot be re-analyzed now.
 */
export function ReanalyzeDialog({ session, onClose }: { session: SessionSummary; onClose: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const sources = reanalyzeSources(error);

  const start = () => {
    setPending(true);
    setError(null);
    reanalyzeSession(session.id).then(
      () => {
        setPending(false);
        onClose();
        trackImport(session.id, session.name, 'reanalyze');
        reopenImportProgress();
        void qc.invalidateQueries({ queryKey: sessionKeys.all });
      },
      (e: unknown) => {
        setPending(false);
        setError(e);
      },
    );
  };

  if (sources !== null) {
    return <SourcesDialog chunks={sources.chunks} total={sources.total} onClose={onClose} />;
  }
  const refused = refusalCode(error);
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('views.reanalyze.confirm.title')}
      footer={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" data-autofocus disabled={pending || refused !== null} onClick={start}>
            {t('views.reanalyze.confirm.start')}
          </Button>
        </>
      }
    >
      <div className="flex min-w-0 flex-col gap-2">
        <p className="[overflow-wrap:anywhere]">
          {t('views.reanalyze.confirm.text', { name: visibleText(session.name) })}
        </p>
        <p className="text-muted">{t('views.reanalyze.confirm.keep')}</p>
        {refused !== null && (
          <p role="alert" className="text-meta text-danger">
            {t(`views.reanalyze.refused.${refused}`)}
          </p>
        )}
        {error !== null && refused === null && (
          <ErrorNote error={error} format={(message) => t('views.reanalyze.confirm.error', { message })} />
        )}
      </div>
    </Dialog>
  );
}

/** Refusal of a re-analysis: the chunks missing or modified (file names only), and their total. */
function SourcesDialog({ chunks, total, onClose }: { chunks: ReanalyzeSource[]; total: number; onClose: () => void }) {
  const { t } = useTranslation();
  const more = total - chunks.length;
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('views.reanalyze.sources.title')}
      footer={
        <Button data-autofocus onClick={onClose}>
          {t('common.close')}
        </Button>
      }
    >
      <div className="flex min-w-0 flex-col gap-2" role="alert">
        <p>{t('views.reanalyze.sources.text', { count: total, n: formatCount(total) })}</p>
        <ul
          aria-label={t('views.reanalyze.sources.title')}
          className="flex max-h-48 min-w-0 flex-col gap-1 overflow-y-auto rounded-md border border-line p-2 text-meta"
        >
          {chunks.map((c) => (
            <li key={c.chunk} className="flex min-w-0 items-baseline justify-between gap-3">
              <span data-testid="truncatable" title={visibleText(c.name)} className="min-w-0 truncate font-mono">
                <CaptureText value={c.name} />
              </span>
              <span className="shrink-0 text-muted">
                {c.problem === 'missing' ? t('views.reanalyze.sources.missing') : t('views.reanalyze.sources.modified')}
              </span>
            </li>
          ))}
        </ul>
        {more > 0 && <p className="text-meta text-muted">{t('views.reanalyze.sources.more', { count: more, n: formatCount(more) })}</p>}
      </div>
    </Dialog>
  );
}

/** Mark of the sessions list next to the name: analyzed by an older version, or re-analyzed now. */
export function ReanalyzeMarker({ session }: { session: SessionSummary }) {
  const { t } = useTranslation();
  if (session.reanalyzing === true) {
    const label = t('views.reanalyze.markRunning');
    return (
      <span role="img" aria-label={label} title={label} className="inline-flex shrink-0 text-accent">
        <RefreshCw aria-hidden size={14} strokeWidth={1.75} />
      </span>
    );
  }
  if (session.outdated === undefined) return null;
  const label = t('views.reanalyze.mark');
  return (
    <span role="img" aria-label={label} title={label} className="inline-flex shrink-0 text-muted">
      <History aria-hidden size={14} strokeWidth={1.75} />
    </span>
  );
}
