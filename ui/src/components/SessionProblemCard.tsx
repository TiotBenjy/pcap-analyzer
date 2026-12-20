import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { PROBLEM, sessionProblemMessage } from '../lib/errors';
import { Card } from './Card';
import { ErrorState } from './ErrorState';

/** Period at which a session being upgraded by another request is read again. */
export const BUSY_RETRY_MS = 5000;

interface SessionProblemCardProps {
  /** `SessionSummary.problem`: why this server cannot read the session. */
  problem: string;
  /** Reads the session again. */
  onRetry: () => void;
}

/**
 * State of an analysis view over a session this server cannot read (created by a newer version,
 * upgrade refused or failed, being upgraded): its reason, instead of the blocks of the view.
 * No retry where it changes nothing (newer version, read-only server); a session being upgraded
 * is read again on its own.
 */
export function SessionProblemCard({ problem, onRetry }: SessionProblemCardProps) {
  const { t } = useTranslation();
  const busy = problem === PROBLEM.sessionBusy;
  const lasting = problem === PROBLEM.sessionTooNew || problem === PROBLEM.sessionUpgradeNeeded;
  // The latest callback, so that a new render does not restart the delay.
  const retry = useRef(onRetry);
  useEffect(() => {
    retry.current = onRetry;
  });
  useEffect(() => {
    if (!busy) return;
    const timer = window.setInterval(() => {
      retry.current();
    }, BUSY_RETRY_MS);
    return () => {
      window.clearInterval(timer);
    };
  }, [busy]);
  return (
    <Card>
      <ErrorState
        message={sessionProblemMessage(t, problem) ?? t('errors.sessionUnreadable')}
        {...(busy || lasting ? {} : { onRetry })}
      />
    </Card>
  );
}
