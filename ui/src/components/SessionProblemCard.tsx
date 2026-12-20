import { useTranslation } from 'react-i18next';
import { sessionProblemMessage } from '../lib/errors';
import { Card } from './Card';
import { ErrorState } from './ErrorState';

interface SessionProblemCardProps {
  /** `SessionSummary.problem`: why this server cannot read the session. */
  problem: string;
  onRetry: () => void;
}

/**
 * State of an analysis view over a session this server cannot read (created by a newer version,
 * upgrade refused or failed, being upgraded): its reason, instead of the blocks of the view.
 */
export function SessionProblemCard({ problem, onRetry }: SessionProblemCardProps) {
  const { t } = useTranslation();
  return (
    <Card>
      <ErrorState message={sessionProblemMessage(t, problem) ?? t('errors.sessionUnreadable')} onRetry={onRetry} />
    </Card>
  );
}
