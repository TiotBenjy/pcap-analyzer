import { useTranslation } from 'react-i18next';
import type { SessionState } from '../../api/types/SessionState';
import { Badge, type BadgeTone } from '../../components/Badge';
import { sessionProblemMessage } from '../../lib/errors';

const TONES: Record<SessionState, BadgeTone> = {
  importing: 'accent',
  ready: 'success',
  incomplete: 'warning',
  failed: 'danger',
};

interface SessionStateBadgeProps {
  state: SessionState;
  /** Tooltip. */
  detail?: string | null;
  /** `SessionSummary.problem`: the session cannot be read by this server, its reason as tooltip. */
  problem?: string | undefined;
  /** `SessionSummary.reanalyzing`: shown instead of the state while it runs (ADR-069). */
  reanalyzing?: boolean | undefined;
}

/** Session state as a badge (text, not color alone); `detail` becomes the tooltip. */
export function SessionStateBadge({ state, detail, problem, reanalyzing }: SessionStateBadgeProps) {
  const { t } = useTranslation();
  const reason = sessionProblemMessage(t, problem);
  if (reason !== null) {
    return (
      <Badge tone="danger" title={reason}>
        {t('views.captures.state.unreadable')}
      </Badge>
    );
  }
  if (reanalyzing === true) {
    return (
      <Badge tone="accent" title={t('views.reanalyze.markRunning')}>
        {t('views.reanalyze.state')}
      </Badge>
    );
  }
  return (
    <Badge tone={TONES[state]} {...(detail === null || detail === undefined ? {} : { title: detail })}>
      {t(`views.captures.state.${state}`)}
    </Badge>
  );
}
