import { CircleCheck, Eye, Square, TriangleAlert, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useFinishWatch, useStopWatch } from '../../api/sessionQueries';
import type { SessionSummary } from '../../api/types/SessionSummary';
import type { WatchInfo } from '../../api/types/WatchInfo';
import { Badge, type BadgeTone } from '../../components/Badge';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { ErrorNote } from '../../components/ErrorNote';
import { MiddleTruncate } from '../../components/MiddleTruncate';
import { colon, formatCount, formatTimestamp } from '../../lib/format';
import { CaptureText } from '../../components/CaptureText';
import { visibleText } from '../../lib/visibleText';

/** Codes of `WatchProblem` with a message of their own (ADR-041). */
const PROBLEMS = new Set([
  'folder-unavailable',
  'too-many-files',
  'multiple-groups',
  'cancelled',
  'append-failed',
  'session-gone',
  'append-not-appendable',
  'append-modified',
  'append-earlier',
  'append-overlap',
  'append-linktype',
  'start-failed',
] as const);
type Problem = typeof PROBLEMS extends Set<infer S> ? S : never;
const isProblem = (code: string): code is Problem => (PROBLEMS as Set<string>).has(code);

type WatchState = 'appending' | 'active' | 'finishing' | 'finished' | 'failed' | 'stopped';

function watchState(w: WatchInfo): WatchState {
  if (w.active) {
    if (w.finishing) return 'finishing';
    return w.appending ? 'appending' : 'active';
  }
  if (w.error !== null) return 'failed';
  return w.finishing ? 'finished' : 'stopped';
}

const TONES: Record<WatchState, BadgeTone> = {
  appending: 'accent',
  active: 'accent',
  finishing: 'accent',
  finished: 'success',
  failed: 'warning',
  stopped: 'neutral',
};

/** Discreet marker of an active folder watch, next to the session name. */
export function WatchMarker({ session }: { session: SessionSummary }) {
  const { t } = useTranslation();
  if (session.watch?.active !== true) return null;
  const label = t('views.captures.watch.indicator');
  return (
    <span role="img" aria-label={label} title={label} className="inline-flex shrink-0 text-accent">
      <Eye aria-hidden size={14} strokeWidth={1.75} />
    </span>
  );
}

/** Folder watches of the sessions (ADR-041): state, folder, last check, error, stop. */
export function WatchPanel({ sessions, readOnly }: { sessions: readonly SessionSummary[]; readOnly: boolean }) {
  const { t } = useTranslation();
  const watched = sessions.filter((s) => s.watch !== undefined);
  if (watched.length === 0) return null;
  return (
    <Card title={t('views.captures.watch.title')}>
      <ul aria-label={t('views.captures.watch.title')} className="flex flex-col divide-y divide-line">
        {watched.map((s) =>
          s.watch === undefined ? null : <WatchRow key={s.id} session={s} watch={s.watch} readOnly={readOnly} />,
        )}
      </ul>
    </Card>
  );
}

function WatchRow({ session, watch, readOnly }: { session: SessionSummary; watch: WatchInfo; readOnly: boolean }) {
  const { t, i18n } = useTranslation();
  const stop = useStopWatch();
  const finish = useFinishWatch();
  const state = watchState(watch);
  const name = session.name;
  const details: string[] = [];
  if (watch.last_pass_us !== null) {
    details.push(t('views.captures.watch.lastPass', { time: formatTimestamp(watch.last_pass_us) }));
  }
  details.push(t('views.captures.watch.added', { count: watch.chunks_added, n: formatCount(watch.chunks_added) }));
  if (watch.active && watch.pending > 0) {
    details.push(t('views.captures.watch.pending', { count: watch.pending, n: formatCount(watch.pending) }));
  }
  if (state === 'finished' && watch.pending > 0) {
    details.push(t('views.captures.watch.leftOut', { count: watch.pending, n: formatCount(watch.pending) }));
  }
  const problem = watch.error;
  const problemText =
    problem === null
      ? null
      : isProblem(problem.code)
        ? t(`views.captures.watch.error.${problem.code}`, { name: problem.file ?? '' })
        : t('views.captures.watch.error.other', { code: problem.code });
  const action = watch.active ? t('views.captures.watch.stop', { name }) : t('views.captures.watch.dismiss', { name });
  const canFinish = watch.active && !watch.finishing;
  const finishAction = t('views.captures.watch.finish', { name });

  return (
    <li data-testid="watch-row" className="flex min-w-0 flex-col gap-2 py-2.5 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:gap-4">
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <div className="flex min-w-0 items-center gap-2">
          {state === 'failed' ? (
            <TriangleAlert aria-hidden size={16} strokeWidth={1.75} className="shrink-0 text-warning" />
          ) : (
            <Eye aria-hidden size={16} strokeWidth={1.75} className={state === 'stopped' || state === 'finished' ? 'shrink-0 text-muted' : 'shrink-0 text-accent'} />
          )}
          <span data-testid="truncatable" title={visibleText(name)} className="min-w-0 truncate font-medium">
            <CaptureText value={name} />
          </span>
          <Badge tone={TONES[state]}>{t(`views.captures.watch.state.${state}`)}</Badge>
        </div>
        <span data-testid="truncatable" title={visibleText(watch.path)} className="block min-w-0 truncate font-mono text-meta text-muted">
          <CaptureText value={watch.path} />
        </span>
        {problemText !== null && (
          <p role="status" className="min-w-0 text-meta text-warning [overflow-wrap:anywhere]">
            {problemText}
          </p>
        )}
        <div className="num flex min-w-0 flex-wrap gap-x-4 gap-y-0.5 text-meta text-muted">
          {details.map((d) => (
            <span key={d}>{d}</span>
          ))}
        </div>
        {watch.active && watch.open_file !== null && (
          <span className="flex min-w-0 text-meta text-muted">
            <span className="shrink-0 whitespace-pre">{`${t('views.captures.watch.openFile')}${colon(i18n.language)} `}</span>
            <MiddleTruncate text={watch.open_file} />
          </span>
        )}
        {state === 'finishing' && <p className="min-w-0 text-meta text-muted">{t('views.captures.watch.finishingNote')}</p>}
        {stop.isError && (
          <ErrorNote error={stop.error} format={(message) => t('views.captures.watch.stopError', { message })} />
        )}
        {finish.isError && (
          <ErrorNote error={finish.error} format={(message) => t('views.captures.watch.finishError', { message })} />
        )}
      </div>
      <div className="flex shrink-0 flex-wrap justify-end gap-2">
        {canFinish && (
          <Button
            disabled={readOnly || finish.isPending}
            aria-label={finishAction}
            title={readOnly ? t('views.captures.readOnly') : t('views.captures.watch.finishHint')}
            onClick={() => {
              finish.mutate(session.id);
            }}
          >
            <CircleCheck aria-hidden size={16} strokeWidth={1.75} />
            {t('views.captures.watch.finishLabel')}
          </Button>
        )}
        <Button
          disabled={readOnly || stop.isPending}
          aria-label={action}
          title={readOnly ? t('views.captures.readOnly') : action}
          onClick={() => {
            stop.mutate(session.id);
          }}
        >
          {watch.active ? (
            <Square aria-hidden size={14} strokeWidth={1.75} />
          ) : (
            <X aria-hidden size={16} strokeWidth={1.75} />
          )}
          {watch.active ? t('views.captures.watch.stopLabel') : t('views.captures.watch.dismissLabel')}
        </Button>
      </div>
    </li>
  );
}
